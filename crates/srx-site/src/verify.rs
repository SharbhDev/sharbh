use crate::cli::{BuildMode, SiteTarget};
use crate::error::SiteError;
use crate::theme::sha256_sri;
use crate::{
    MAX_SITE_BINARY_FILE_BYTES, MAX_SITE_TEXT_FILE_BYTES, read_regular_bytes_capped,
    read_regular_utf8_capped,
};
use flate2::Compression;
use flate2::GzBuilder;
use srx_docgen::check::check_public_jargon_text;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;

const MAX_WALK_DEPTH: usize = 64;

pub const TOOLS_GZIP_HARD_CAP: usize = 153_600;
pub const PAGE_GZIP_HARD_CAP: usize = 153_600;
pub const SITE_CSS_GZIP_HARD_CAP: usize = 32_768;
pub const ARCADE_WASM_GZIP_HARD_CAP: usize = 512_000;
pub const ARCADE_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;
pub const ISLAND_WASM_GZIP_HARD_CAP: usize = 122_880;
pub const ISLAND_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;
pub const REPLAY_JS_GZIP_HARD_CAP: usize = 8_192;
pub const GH_PAGES_MAX_BYTES: u64 = 25 * 1024 * 1024;
pub const GH_PAGES_FULL_MAX_BYTES: u64 = 48 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VerifyStats {
    pub js_file_count: usize,
    pub wasm_file_count: usize,
    pub non_arcade_js_file_count: usize,
    pub non_arcade_wasm_file_count: usize,
    pub arcade_js_file_count: usize,
    pub arcade_wasm_file_count: usize,
    pub arcade_wasm_gzip_bytes: usize,
    pub arcade_boot_js_gzip_bytes: usize,
    pub tools_page_gzip_bytes: usize,
    pub total_bytes: u64,
    pub broken_link_count: usize,
}

pub fn deterministic_gzip_len(bytes: &[u8]) -> Result<usize, SiteError> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(0)
        .write(Vec::new(), Compression::best());
    encoder.write_all(bytes)?;
    let out = encoder.finish()?;
    Ok(out.len())
}

pub fn verify_site(
    repo_root: &Path,
    out_dir: &Path,
    target: SiteTarget,
    mode: BuildMode,
    base_path: &str,
    arcade_enabled: bool,
) -> Result<VerifyStats, SiteError> {
    verify_site_full(
        repo_root,
        out_dir,
        target,
        mode,
        base_path,
        arcade_enabled,
        false,
        false,
    )
}

pub fn verify_site_with_replay(
    repo_root: &Path,
    out_dir: &Path,
    target: SiteTarget,
    mode: BuildMode,
    base_path: &str,
    arcade_enabled: bool,
    replay_enabled: bool,
) -> Result<VerifyStats, SiteError> {
    verify_site_full(
        repo_root,
        out_dir,
        target,
        mode,
        base_path,
        arcade_enabled,
        replay_enabled,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_site_full(
    repo_root: &Path,
    out_dir: &Path,
    target: SiteTarget,
    mode: BuildMode,
    base_path: &str,
    arcade_enabled: bool,
    replay_enabled: bool,
    island_enabled: bool,
) -> Result<VerifyStats, SiteError> {
    let repo_js = count_repo_js_files(repo_root)?;
    if repo_js > 0 {
        return Err(SiteError::SecurityViolation(format!(
            "Repository contains {repo_js} tracked .js file(s)."
        )));
    }

    let mut acc = WalkAcc::default();
    walk_out(out_dir, out_dir, 0, &mut acc)?;
    let WalkAcc {
        non_arcade_js,
        non_arcade_wasm,
        arcade_js,
        arcade_wasm,
        replay_js,
        island_js_rels,
        island_wasm_rels,
        font_bytes,
        total_bytes,
        html_files,
    } = acc;

    if font_bytes > crate::webfont::MAX_WEBFONT_TOTAL_BYTES {
        return Err(SiteError::BudgetExceeded(format!(
            "assets/fonts/ size {font_bytes} B exceeds {} B cap.",
            crate::webfont::MAX_WEBFONT_TOTAL_BYTES
        )));
    }

    if non_arcade_js > 0 || non_arcade_wasm > 0 {
        return Err(SiteError::SecurityViolation(format!(
            "Non-arcade output contains {non_arcade_js} .js and {non_arcade_wasm} .wasm file(s); expected 0."
        )));
    }

    let allow_arcade = target == SiteTarget::Website && arcade_enabled;
    if !allow_arcade && (arcade_js > 0 || arcade_wasm > 0) {
        return Err(SiteError::SecurityViolation(format!(
            "Target '{}' must not contain arcade assets (found {arcade_js} .js, {arcade_wasm} .wasm).",
            target.as_str()
        )));
    }

    let allow_replay = target == SiteTarget::Website && replay_enabled;
    if !allow_replay && replay_js > 0 {
        return Err(SiteError::SecurityViolation(format!(
            "Target '{}' must not contain replay JS assets (found {replay_js}).",
            target.as_str()
        )));
    }

    let allow_island = target == SiteTarget::Website && island_enabled;
    if !allow_island && (!island_js_rels.is_empty() || !island_wasm_rels.is_empty()) {
        return Err(SiteError::SecurityViolation(format!(
            "Target '{}' must not contain island studio assets (found {} .js, {} .wasm).",
            target.as_str(),
            island_js_rels.len(),
            island_wasm_rels.len()
        )));
    }

    let mut expected_island_boot_rel: Option<String> = None;
    let mut expected_island_boot_sri: Option<String> = None;
    let mut expected_island_wasm_rel: Option<String> = None;
    let mut expected_island_wasm_sri: Option<String> = None;
    if allow_island {
        if island_js_rels.len() != 1 || island_wasm_rels.len() != 1 {
            return Err(SiteError::SecurityViolation(format!(
                "Island studio requires exactly 1 .js and 1 .wasm under assets/islands/, found {} and {}.",
                island_js_rels.len(),
                island_wasm_rels.len()
            )));
        }
        let boot_rel = &island_js_rels[0];
        let wasm_rel = &island_wasm_rels[0];
        let boot_bytes =
            read_regular_bytes_capped(&out_dir.join(boot_rel), MAX_SITE_BINARY_FILE_BYTES)?;
        let wasm_bytes =
            read_regular_bytes_capped(&out_dir.join(wasm_rel), MAX_SITE_BINARY_FILE_BYTES)?;
        let boot_name = boot_rel.strip_prefix("assets/islands/").unwrap_or("");
        let wasm_name = wasm_rel.strip_prefix("assets/islands/").unwrap_or("");
        let boot_h = crate::theme::sha256_hex12(&boot_bytes);
        let wasm_h = crate::theme::sha256_hex12(&wasm_bytes);
        if boot_name != format!("{boot_h}-srx_island.js") {
            return Err(SiteError::SecurityViolation(format!(
                "Island boot script '{boot_rel}' hash prefix does not match SHA-256 '{boot_h}'."
            )));
        }
        if wasm_name != format!("{wasm_h}-srx_island.wasm") {
            return Err(SiteError::SecurityViolation(format!(
                "Island WASM '{wasm_rel}' hash prefix does not match SHA-256 '{wasm_h}'."
            )));
        }
        let boot_gz = deterministic_gzip_len(&boot_bytes)?;
        if boot_gz > ISLAND_BOOT_JS_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "{boot_rel} gzip size {boot_gz} B exceeds {ISLAND_BOOT_JS_GZIP_HARD_CAP} B cap."
            )));
        }
        let wasm_gz = deterministic_gzip_len(&wasm_bytes)?;
        if wasm_gz > ISLAND_WASM_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "{wasm_rel} gzip size {wasm_gz} B exceeds {ISLAND_WASM_GZIP_HARD_CAP} B cap."
            )));
        }
        expected_island_boot_rel = Some(boot_rel.clone());
        expected_island_boot_sri = Some(sha256_sri(&boot_bytes));
        expected_island_wasm_rel = Some(wasm_rel.clone());
        expected_island_wasm_sri = Some(sha256_sri(&wasm_bytes));
    }

    let mut expected_replay_sri: Option<String> = None;
    if allow_replay {
        let replay_path = out_dir.join(crate::replay::REPLAY_JS_REL);
        if !replay_path.is_file() {
            return Err(SiteError::SecurityViolation(
                "Replay enabled but assets/replay/verify.js is missing.".to_owned(),
            ));
        }
        let bytes = read_regular_bytes_capped(&replay_path, MAX_SITE_BINARY_FILE_BYTES)?;
        let gz = deterministic_gzip_len(&bytes)?;
        if gz > REPLAY_JS_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "assets/replay/verify.js gzip {gz} B exceeds {REPLAY_JS_GZIP_HARD_CAP} B cap."
            )));
        }
        expected_replay_sri = Some(sha256_sri(&bytes));
    }

    let mut expected_boot_sri: Option<String> = None;
    let mut expected_wasm_sri: Option<String> = None;
    let mut arcade_wasm_gzip = 0usize;
    let mut arcade_boot_gzip = 0usize;
    if allow_arcade {
        let boot_path = out_dir.join("assets/arcade/boot.js");
        let wasm_path = out_dir.join("assets/arcade/srx_arcade.wasm");
        if boot_path.is_file() {
            let bytes = read_regular_bytes_capped(&boot_path, MAX_SITE_BINARY_FILE_BYTES)?;
            arcade_boot_gzip = deterministic_gzip_len(&bytes)?;
            if arcade_boot_gzip > ARCADE_BOOT_JS_GZIP_HARD_CAP {
                return Err(SiteError::BudgetExceeded(format!(
                    "assets/arcade/boot.js gzip {arcade_boot_gzip} B exceeds {ARCADE_BOOT_JS_GZIP_HARD_CAP} B cap."
                )));
            }
            expected_boot_sri = Some(sha256_sri(&bytes));
        }
        if wasm_path.is_file() {
            let bytes = read_regular_bytes_capped(&wasm_path, MAX_SITE_BINARY_FILE_BYTES)?;
            arcade_wasm_gzip = deterministic_gzip_len(&bytes)?;
            if arcade_wasm_gzip > ARCADE_WASM_GZIP_HARD_CAP {
                return Err(SiteError::BudgetExceeded(format!(
                    "assets/arcade/srx_arcade.wasm gzip {arcade_wasm_gzip} B exceeds {ARCADE_WASM_GZIP_HARD_CAP} B cap."
                )));
            }
            expected_wasm_sri = Some(sha256_sri(&bytes));
        }
    }

    match target {
        SiteTarget::GhPages => {
            if !out_dir.join(".nojekyll").is_file() {
                return Err(SiteError::SecurityViolation(
                    "gh-pages output missing .nojekyll.".to_owned(),
                ));
            }
            let (limit_bytes, limit_mb) = match mode {
                BuildMode::Slim => (GH_PAGES_MAX_BYTES, 25),
                BuildMode::Full => (GH_PAGES_FULL_MAX_BYTES, 48),
            };
            if total_bytes >= limit_bytes {
                return Err(SiteError::BudgetExceeded(format!(
                    "gh-pages output size {total_bytes} bytes exceeds {limit_mb} MB limit."
                )));
            }
        }
        SiteTarget::Website => {
            let headers_path = out_dir.join("_headers");
            if !headers_path.is_file() {
                return Err(SiteError::SecurityViolation(
                    "website output missing Cloudflare _headers file.".to_owned(),
                ));
            }
            let headers = read_regular_utf8_capped(&headers_path, MAX_SITE_TEXT_FILE_BYTES)?;
            verify_website_headers(&headers, allow_arcade, allow_replay, allow_island)?;
        }
    }

    // Fail on duplicate @keyframes declarations in emitted CSS.
    for css_name in [
        "assets/site.css",
        "assets/studio.css",
        "assets/pitch.css",
        "assets/arcade.css",
    ] {
        let css_path = out_dir.join(css_name);
        if css_path.is_file() {
            let css = read_regular_utf8_capped(&css_path, MAX_SITE_TEXT_FILE_BYTES)?;
            check_duplicate_keyframes(&css_path, &css)?;
            if css_name == "assets/site.css" || css_name == "assets/studio.css" {
                check_css_urls(out_dir, &css_path, &css)?;
            }
            if css_name == "assets/site.css" {
                let gz_len = deterministic_gzip_len(css.as_bytes())?;
                if gz_len > SITE_CSS_GZIP_HARD_CAP {
                    return Err(SiteError::BudgetExceeded(format!(
                        "{css_name} gzip size {gz_len} B exceeds {SITE_CSS_GZIP_HARD_CAP} B cap."
                    )));
                }
            }
        }
    }

    let mut broken = 0usize;
    let mut seen_titles: HashMap<String, String> = HashMap::new();
    for path in &html_files {
        let bytes = read_regular_bytes_capped(path, MAX_SITE_TEXT_FILE_BYTES)?;
        let html = String::from_utf8_lossy(&bytes).into_owned();
        let lower = html.to_ascii_lowercase();
        for banned in [
            "href=\"javascript:",
            "href='javascript:",
            "src=\"javascript:",
            "src='javascript:",
            "action=\"javascript:",
            "formaction=\"javascript:",
            "vbscript:",
            "data:text/html",
            "<iframe",
            "<object",
            "<embed",
            "<base",
            "srcdoc=",
            "onerror=",
            "onload=",
            "onclick=",
            "onmouseover=",
            "onfocus=",
            "onanimationstart=",
            "style=\"",
        ] {
            if lower.contains(banned) {
                return Err(SiteError::SecurityViolation(format!(
                    "{}: forbidden token '{banned}' detected.",
                    path.display()
                )));
            }
        }
        let rel_out = path
            .strip_prefix(out_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        if allow_arcade && is_arcade_route(&rel_out) {
            verify_arcade_script_tag(
                &rel_out,
                &html,
                expected_boot_sri.as_deref(),
                expected_wasm_sri.as_deref(),
            )?;
        } else if allow_replay && rel_out == "contain/replay/index.html" {
            verify_replay_script_tag(&rel_out, &html, expected_replay_sri.as_deref())?;
        } else if allow_island && rel_out == "learn/studio/index.html" {
            if lower.contains("<noscript") {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: forbidden <noscript> tag detected."
                )));
            }
            verify_island_script_tag(
                &rel_out,
                &html,
                expected_island_boot_rel.as_deref(),
                expected_island_boot_sri.as_deref(),
                expected_island_wasm_rel.as_deref(),
                expected_island_wasm_sri.as_deref(),
            )?;
        } else if lower.contains("<script") {
            return Err(SiteError::SecurityViolation(format!(
                "{}: forbidden token '<script' detected.",
                path.display()
            )));
        }

        check_inline_event_handlers(path, &html)?;
        check_external_assets(path, &html)?;
        check_img_dimensions(path, &html)?;
        check_media_elements(&rel_out, &html)?;
        if target == SiteTarget::Website {
            check_unguarded_sharbh_email(&rel_out, &html)?;
        } else if !html.contains("font-src 'self'") {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: gh-pages CSP meta missing font-src 'self'."
            )));
        }
        check_internal_links(out_dir, path, &html, base_path, &mut broken)?;

        let gz_len = deterministic_gzip_len(&bytes)?;
        if gz_len > PAGE_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "{rel_out} gzip size {gz_len} B exceeds {PAGE_GZIP_HARD_CAP} B cap."
            )));
        }

        if rel_out != "404.html"
            && let Some(title) = extract_title(&html)
            && let Some(prev) = seen_titles.insert(title.clone(), rel_out.clone())
        {
            return Err(SiteError::InvalidManifest(format!(
                "Duplicate <title> '{title}' in '{prev}' and '{rel_out}'."
            )));
        }

        let is_raw_corpus_page = rel_out.starts_with("docs/")
            || rel_out.starts_with("specs/")
            || rel_out.starts_with("adr/")
            || rel_out.starts_with("features/")
            || rel_out.starts_with("guides/")
            || rel_out.starts_with("audit/")
            || rel_out.starts_with("tools/")
            || rel_out.starts_with("matrix/")
            || rel_out.starts_with("roadmap/")
            || rel_out.starts_with("research/")
            || rel_out.starts_with("search/");
        if !is_raw_corpus_page {
            let visible = strip_style_and_svg(&html);
            let jargon = check_public_jargon_text(&rel_out, &visible);
            if let Some(first) = jargon.first() {
                return Err(SiteError::SecurityViolation(format!(
                    "{}:{} [{}] {}",
                    first.file, first.line, first.code, first.message
                )));
            }
            if contains_banned_prx_token(&visible) {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: forbidden legacy prefix 'prx' detected in visible text."
                )));
            }
            if contains_standalone_consumer_srx(&visible) {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: standalone consumer token 'SRX' detected in visible text."
                )));
            }
        }
    }

    if broken > 0 {
        return Err(SiteError::BrokenLink(format!(
            "Found {broken} broken internal link(s)."
        )));
    }

    verify_route_og_cards(out_dir, target)?;

    if target == SiteTarget::Website {
        let narrative_path = repo_root.join("brand/narrative.yaml");
        if narrative_path.is_file() {
            let raw = read_regular_utf8_capped(&narrative_path, MAX_SITE_TEXT_FILE_BYTES)?;
            if let Ok(nar) = srx_docgen::narrative::parse_narrative_yaml(&raw) {
                let index_path = out_dir.join("index.html");
                let index_html = read_regular_utf8_capped(&index_path, MAX_SITE_TEXT_FILE_BYTES)?;
                if !index_html.contains(&nar.positioning.headline) {
                    return Err(SiteError::InvalidManifest(
                        "index.html is missing canonical brand/narrative.yaml headline.".to_owned(),
                    ));
                }
                if let Some(hero_start) = index_html.find("<section class=\"apple-hero\">")
                    && let Some(hero_end_rel) = index_html[hero_start..].find("</section>")
                {
                    let hero = &index_html[hero_start..hero_start + hero_end_rel];
                    let is_pre_ga = hero.contains("Pre-GA") || hero.contains("Pre-ADE");
                    if is_pre_ga && hero.contains("btn-primary\" href=\"https://app.sharbh.dev/\"")
                    {
                        return Err(SiteError::SecurityViolation(
                            "Pre-GA hero primary CTA must not point to auth-walled app.sharbh.dev."
                                .to_owned(),
                        ));
                    }
                }
                let llms_path = out_dir.join("llms.txt");
                if llms_path.is_file() {
                    let llms = read_regular_utf8_capped(&llms_path, MAX_SITE_TEXT_FILE_BYTES)?;
                    if !llms.contains(&nar.positioning.tagline) {
                        return Err(SiteError::InvalidManifest(
                            "llms.txt is missing canonical brand/narrative.yaml tagline."
                                .to_owned(),
                        ));
                    }
                }
                const ZONE1_BANNED: &[&str] = &[
                    "Vamacara",
                    "Dakshinacara",
                    "Aghora",
                    "Sharabheshwara",
                    "Kampaharesvara",
                    "Ugra-Shulini",
                    "Maha-Pratyangira",
                    "Mundamala",
                ];
                let visible_home = strip_style_and_svg(&index_html);
                for term in ZONE1_BANNED {
                    if visible_home
                        .to_ascii_lowercase()
                        .contains(&term.to_ascii_lowercase())
                    {
                        return Err(SiteError::SecurityViolation(format!(
                            "index.html contains Zone-1 forbidden esoteric term '{term}'."
                        )));
                    }
                }
            }
        }
    }

    let tools_path = out_dir.join("tools/index.html");
    let tools_gzip = if tools_path.is_file() {
        let bytes = read_regular_bytes_capped(&tools_path, MAX_SITE_TEXT_FILE_BYTES)?;
        let gz = deterministic_gzip_len(&bytes)?;
        if gz > TOOLS_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "/tools/index.html gzip size {gz} B exceeds {TOOLS_GZIP_HARD_CAP} B cap."
            )));
        }
        gz
    } else {
        0
    };

    Ok(VerifyStats {
        js_file_count: repo_js + non_arcade_js + arcade_js + replay_js + island_js_rels.len(),
        wasm_file_count: non_arcade_wasm + arcade_wasm + island_wasm_rels.len(),
        non_arcade_js_file_count: repo_js + non_arcade_js,
        non_arcade_wasm_file_count: non_arcade_wasm,
        arcade_js_file_count: arcade_js,
        arcade_wasm_file_count: arcade_wasm,
        arcade_wasm_gzip_bytes: arcade_wasm_gzip,
        arcade_boot_js_gzip_bytes: arcade_boot_gzip,
        tools_page_gzip_bytes: tools_gzip,
        total_bytes,
        broken_link_count: broken,
    })
}

const OG_CARD_HARD_CAP: usize = 65_536;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn verify_route_og_cards(out_dir: &Path, target: SiteTarget) -> Result<(), SiteError> {
    let og_dir = out_dir.join("assets/og");
    if target == SiteTarget::Website {
        for name in ["studio.png", "tools.png", "docs.png", "investors.png"] {
            let p = og_dir.join(name);
            if !p.is_file() {
                return Err(SiteError::InvalidManifest(format!(
                    "Missing required route OG card 'assets/og/{name}'."
                )));
            }
        }
    }
    if !og_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&og_dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(SiteError::SecurityViolation(format!(
                "OG card '{}' must not be a symlink.",
                path.display()
            )));
        }
        if !ft.is_file() || path.extension().and_then(|s| s.to_str()) != Some("png") {
            continue;
        }
        let bytes = read_regular_bytes_capped(&path, OG_CARD_HARD_CAP as u64)?;
        if bytes.is_empty() || bytes.len() > OG_CARD_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "OG card '{}' size {} B is out of range (1..={OG_CARD_HARD_CAP} B).",
                path.display(),
                bytes.len()
            )));
        }
        if !bytes.starts_with(PNG_MAGIC) {
            return Err(SiteError::InvalidManifest(format!(
                "OG card '{}' does not start with valid PNG signature.",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_arcade_route(rel_out: &str) -> bool {
    matches!(
        rel_out,
        "learn/play/cedar/index.html"
            | "learn/play/undo/index.html"
            | "learn/play/tokens/index.html"
            | "learn/play/lattice/index.html"
            | "learn/play/swarm/index.html"
            | "learn/play/voice/index.html"
    )
}

fn verify_website_headers(
    headers: &str,
    allow_arcade: bool,
    allow_replay: bool,
    allow_island: bool,
) -> Result<(), SiteError> {
    let mut sections: HashMap<String, String> = HashMap::new();
    let mut current_key = String::new();
    for raw in headers.lines() {
        if raw.trim().is_empty() {
            continue;
        }
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            current_key = raw.trim().to_owned();
            sections.entry(current_key.clone()).or_default();
        } else if !current_key.is_empty()
            && let Some(body) = sections.get_mut(&current_key)
        {
            body.push_str(raw.trim());
            body.push('\n');
        }
    }

    let root = sections.get("/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/*' global section.".to_owned())
    })?;
    for required in [
        "script-src 'none'",
        "font-src 'self'",
        "frame-ancestors 'none'",
        "form-action 'none'",
        "X-Frame-Options: DENY",
        "Permissions-Policy:",
    ] {
        if !root.contains(required) {
            return Err(SiteError::SecurityViolation(format!(
                "_headers '/*' missing required directive '{required}'."
            )));
        }
    }
    if allow_arcade {
        for pat in [
            "/learn/play/cedar/*",
            "/learn/play/undo/*",
            "/learn/play/tokens/*",
            "/learn/play/lattice/*",
            "/learn/play/swarm/*",
            "/learn/play/voice/*",
        ] {
            let sec = sections.get(pat).ok_or_else(|| {
                SiteError::SecurityViolation(format!("_headers missing '{pat}' arcade section."))
            })?;
            if !sec.contains("! Content-Security-Policy") {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '{pat}' missing '! Content-Security-Policy' detach."
                )));
            }
            if !sec.contains("script-src 'self' 'wasm-unsafe-eval'")
                || !sec.contains("font-src 'self'")
            {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '{pat}' missing scoped wasm-unsafe-eval or font-src 'self' CSP."
                )));
            }
            for forbidden in [
                "X-Frame-Options:",
                "X-Content-Type-Options:",
                "Referrer-Policy:",
                "blob:",
                "data:",
            ] {
                if sec.contains(forbidden) {
                    return Err(SiteError::SecurityViolation(format!(
                        "_headers '{pat}' must not contain '{forbidden}'."
                    )));
                }
            }
        }
    }
    let inv = sections.get("/investors/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/investors/*' section.".to_owned())
    })?;
    if !inv.contains("! Content-Security-Policy")
        || !inv.contains("media-src 'self'")
        || !inv.contains("font-src 'self'")
        || !inv.contains("script-src 'none'")
    {
        return Err(SiteError::SecurityViolation(
            "_headers '/investors/*' must detach CSP and set script-src 'none' + media-src 'self' + font-src 'self'."
                .to_owned(),
        ));
    }
    let fonts_cache = sections.get("/assets/fonts/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/assets/fonts/*' section.".to_owned())
    })?;
    if !fonts_cache.contains("! Cache-Control") || !fonts_cache.contains("immutable") {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/fonts/*' must detach Cache-Control and set immutable.".to_owned(),
        ));
    }
    let media_cache = sections.get("/assets/pitch/media/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/assets/pitch/media/*' section.".to_owned())
    })?;
    if !media_cache.contains("! Cache-Control")
        || !media_cache.contains("immutable")
        || !media_cache.contains("Access-Control-Allow-Origin: *")
    {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/pitch/media/*' must detach Cache-Control, set immutable, and allow CORS (*)."
                .to_owned(),
        ));
    }
    let islands_cache = sections.get("/assets/islands/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/assets/islands/*' section.".to_owned())
    })?;
    if !islands_cache.contains("! Cache-Control") || !islands_cache.contains("immutable") {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/islands/*' must detach Cache-Control and set immutable.".to_owned(),
        ));
    }
    if allow_replay {
        let rep = sections.get("/contain/replay/*").ok_or_else(|| {
            SiteError::SecurityViolation("_headers missing '/contain/replay/*' section.".to_owned())
        })?;
        for req in [
            "! Content-Security-Policy",
            "default-src 'none'",
            "script-src 'self'",
            "img-src 'self' blob:",
            "font-src 'self'",
            "connect-src 'none'",
            "frame-ancestors 'none'",
            "form-action 'none'",
            "base-uri 'none'",
        ] {
            if !rep.contains(req) {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '/contain/replay/*' missing '{req}'."
                )));
            }
        }
        for forbidden in [
            "'wasm-unsafe-eval'",
            "'unsafe-inline'",
            "connect-src 'self'",
            "data:",
            "X-Frame-Options:",
        ] {
            if rep.contains(forbidden) {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '/contain/replay/*' must not contain '{forbidden}'."
                )));
            }
        }
    }
    if allow_island {
        let isl = sections.get("/learn/studio/*").ok_or_else(|| {
            SiteError::SecurityViolation("_headers missing '/learn/studio/*' section.".to_owned())
        })?;
        for req in [
            "! Content-Security-Policy",
            "default-src 'none'",
            "script-src 'self' 'wasm-unsafe-eval'",
            "style-src 'self'",
            "img-src 'self'",
            "font-src 'self'",
            "connect-src 'self'",
            "worker-src 'none'",
            "frame-ancestors 'none'",
            "form-action 'none'",
            "base-uri 'none'",
            "object-src 'none'",
        ] {
            if !isl.contains(req) {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '/learn/studio/*' missing '{req}'."
                )));
            }
        }
        for forbidden in [
            "blob:",
            "data:",
            "X-Frame-Options:",
            "X-Content-Type-Options:",
            "Referrer-Policy:",
        ] {
            if isl.contains(forbidden) {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '/learn/studio/*' must not contain '{forbidden}'."
                )));
            }
        }
    } else if sections.contains_key("/learn/studio/*") {
        return Err(SiteError::SecurityViolation(
            "_headers must not expose '/learn/studio/*' when island studio is disabled.".to_owned(),
        ));
    }
    Ok(())
}

fn verify_island_script_tag(
    rel_out: &str,
    html: &str,
    boot_rel: Option<&str>,
    boot_sri: Option<&str>,
    wasm_rel: Option<&str>,
    wasm_sri: Option<&str>,
) -> Result<(), SiteError> {
    let lower = html.to_ascii_lowercase();
    let count = lower.matches("<script").count();
    if count != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: expected exactly 1 <script> tag, found {count}."
        )));
    }
    let Some(start) = lower.find("<script") else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing <script> tag."
        )));
    };
    let Some(open_end_rel) = html[start..].find('>') else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: unclosed <script> tag."
        )));
    };
    let tag = &html[start..start + open_end_rel + 1];
    let after = &html[start + open_end_rel + 1..];
    let Some(close_rel) = after.to_ascii_lowercase().find("</script>") else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing </script> tag."
        )));
    };
    if !after[..close_rel].trim().is_empty() {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: inline script body is forbidden."
        )));
    }
    for req in [
        "type=\"module\"",
        "crossorigin=\"anonymous\"",
        "data-island=\"studio\"",
    ] {
        if !tag.contains(req) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: island script tag missing '{req}'."
            )));
        }
    }
    if let Some(expected) = boot_rel {
        let needle = format!("/{expected}");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: island script src does not reference '{needle}'."
            )));
        }
    }
    if let Some(expected) = boot_sri {
        let needle = format!("integrity=\"{expected}\"");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: island boot SRI mismatch or missing."
            )));
        }
    }
    if let Some(expected) = wasm_rel {
        let needle = format!("/{expected}");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: island data-wasm-url does not reference '{needle}'."
            )));
        }
    }
    if let Some(expected) = wasm_sri {
        let needle = format!("data-wasm-integrity=\"{expected}\"");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: island WASM SRI mismatch or missing."
            )));
        }
    }
    Ok(())
}

fn verify_replay_script_tag(
    rel_out: &str,
    html: &str,
    replay_sri: Option<&str>,
) -> Result<(), SiteError> {
    let lower = html.to_ascii_lowercase();
    let count = lower.matches("<script").count();
    if count != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: expected exactly 1 <script> tag, found {count}."
        )));
    }
    let Some(start) = lower.find("<script") else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing <script> tag."
        )));
    };
    let Some(open_end_rel) = html[start..].find('>') else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: unclosed <script> tag."
        )));
    };
    let tag = &html[start..start + open_end_rel + 1];
    let after = &html[start + open_end_rel + 1..];
    let Some(close_rel) = after.to_ascii_lowercase().find("</script>") else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing </script> tag."
        )));
    };
    if !after[..close_rel].trim().is_empty() {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: inline script body is forbidden."
        )));
    }
    if !tag.contains("type=\"module\"") || !tag.contains("crossorigin=\"anonymous\"") {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: replay script tag must use type=\"module\" and crossorigin=\"anonymous\"."
        )));
    }
    if let Some(expected) = replay_sri {
        let needle = format!("integrity=\"{expected}\"");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: verify.js SRI mismatch or missing."
            )));
        }
    }
    Ok(())
}

fn verify_arcade_script_tag(
    rel_out: &str,
    html: &str,
    boot_sri: Option<&str>,
    wasm_sri: Option<&str>,
) -> Result<(), SiteError> {
    let lower = html.to_ascii_lowercase();
    let count = lower.matches("<script").count();
    if count != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: expected exactly 1 <script> tag, found {count}."
        )));
    }
    let Some(start) = lower.find("<script") else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing <script> tag."
        )));
    };
    let Some(open_end_rel) = html[start..].find('>') else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: unclosed <script> tag."
        )));
    };
    let tag = &html[start..start + open_end_rel + 1];
    let after = &html[start + open_end_rel + 1..];
    let Some(close_rel) = after.to_ascii_lowercase().find("</script>") else {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing </script> tag."
        )));
    };
    if !after[..close_rel].trim().is_empty() {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: inline script body is forbidden."
        )));
    }
    if let Some(expected) = boot_sri {
        let needle = format!("integrity=\"{expected}\"");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: boot.js SRI mismatch or missing."
            )));
        }
    }
    if let Some(expected) = wasm_sri {
        let needle = format!("data-wasm-integrity=\"{expected}\"");
        if !tag.contains(&needle) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: srx_arcade.wasm SRI mismatch or missing."
            )));
        }
    }
    if !tag.contains("crossorigin=\"anonymous\"") {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing expected 'crossorigin=\"anonymous\"' attribute."
        )));
    }
    let expected_gid = match rel_out {
        "learn/play/undo/index.html" => "data-game-id=\"2\"",
        "learn/play/tokens/index.html" => "data-game-id=\"3\"",
        "learn/play/lattice/index.html" => "data-game-id=\"4\"",
        "learn/play/swarm/index.html" => "data-game-id=\"5\"",
        "learn/play/voice/index.html" => "data-game-id=\"6\"",
        _ => "data-game-id=\"1\"",
    };
    if !tag.contains(expected_gid) {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: missing expected '{expected_gid}' attribute."
        )));
    }
    Ok(())
}

fn count_repo_js_files(repo_root: &Path) -> Result<usize, SiteError> {
    if repo_root.join(".git").exists() {
        let mut cmd = crate::hardened_git_cmd(repo_root);
        cmd.args(["ls-files", "*.js"]);
        if let Ok(out) = crate::run_command_bounded(
            &mut cmd,
            None,
            crate::GIT_CMD_TIMEOUT,
            crate::MAX_CMD_STDOUT_BYTES,
            crate::MAX_CMD_STDERR_BYTES,
        ) && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return Ok(text.lines().filter(|l| !l.trim().is_empty()).count());
        }
    }
    Ok(0)
}

#[derive(Default)]
struct WalkAcc {
    non_arcade_js: usize,
    non_arcade_wasm: usize,
    arcade_js: usize,
    arcade_wasm: usize,
    replay_js: usize,
    island_js_rels: Vec<String>,
    island_wasm_rels: Vec<String>,
    font_bytes: u64,
    total_bytes: u64,
    html_files: Vec<std::path::PathBuf>,
}

fn check_css_urls(out_dir: &Path, css_path: &Path, css: &str) -> Result<(), SiteError> {
    let assets_dir = out_dir.join("assets");
    let mut rest = css;
    while let Some(idx) = rest.find("url(") {
        let after = &rest[idx + 4..];
        let Some(end) = after.find(')') else {
            return Err(SiteError::InvalidManifest(format!(
                "{}: unclosed url( in CSS.",
                css_path.display()
            )));
        };
        let raw = after[..end].trim().trim_matches('"').trim_matches('\'');
        rest = &after[end + 1..];
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let low = raw.to_ascii_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") || low.starts_with("data:") {
            return Err(SiteError::SecurityViolation(format!(
                "{}: forbidden external or data URI in CSS url('{raw}').",
                css_path.display()
            )));
        }
        let rel = raw.strip_prefix("./").unwrap_or(raw);
        let rel_clean = rel.split('#').next().unwrap_or(rel);
        let rel_clean = rel_clean.split('?').next().unwrap_or(rel_clean);
        if rel_clean.contains("..") || rel_clean.starts_with('/') {
            return Err(SiteError::SecurityViolation(format!(
                "{}: CSS url('{raw}') must be a relative path under assets/.",
                css_path.display()
            )));
        }
        let target = assets_dir.join(rel_clean);
        let meta = fs::symlink_metadata(&target).map_err(|_| {
            SiteError::BrokenLink(format!(
                "{}: CSS url('{raw}') target '{}' does not exist.",
                css_path.display(),
                target.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SiteError::SecurityViolation(format!(
                "{}: CSS url('{raw}') target must be a regular file.",
                css_path.display()
            )));
        }
    }
    Ok(())
}

fn walk_out(root: &Path, dir: &Path, depth: usize, acc: &mut WalkAcc) -> Result<(), SiteError> {
    if depth > MAX_WALK_DEPTH {
        return Err(SiteError::SecurityViolation(format!(
            "{}: site output directory depth exceeds {MAX_WALK_DEPTH}.",
            dir.display()
        )));
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(SiteError::SecurityViolation(format!(
                "{}: symlink detected in generated site output.",
                path.display()
            )));
        }
        if ft.is_dir() {
            walk_out(root, &path, depth + 1, acc)?;
        } else if ft.is_file() {
            let meta = entry.metadata()?;
            acc.total_bytes += meta.len();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let in_arcade = rel.starts_with("assets/arcade/");
            let in_islands = rel.starts_with("assets/islands/");
            let in_fonts = rel.starts_with("assets/fonts/");
            let is_replay_js = rel == crate::replay::REPLAY_JS_REL;
            if in_fonts {
                if path.extension().and_then(|e| e.to_str()) != Some("woff") {
                    return Err(SiteError::SecurityViolation(format!(
                        "{rel}: only .woff files are allowed under assets/fonts/."
                    )));
                }
                let head =
                    read_regular_bytes_capped(&path, crate::webfont::MAX_WEBFONT_TOTAL_BYTES)?;
                if head.len() < 4 || &head[0..4] != b"wOFF" {
                    return Err(SiteError::SecurityViolation(format!(
                        "{rel}: invalid WOFF 1.0 signature under assets/fonts/."
                    )));
                }
                acc.font_bytes = acc.font_bytes.saturating_add(meta.len());
            }
            match path.extension().and_then(|e| e.to_str()) {
                Some("js") | Some("mjs") => {
                    if in_arcade {
                        acc.arcade_js += 1;
                    } else if in_islands && rel.ends_with("-srx_island.js") {
                        acc.island_js_rels.push(rel);
                    } else if is_replay_js {
                        acc.replay_js += 1;
                    } else {
                        acc.non_arcade_js += 1;
                    }
                }
                Some("wasm") => {
                    if in_arcade {
                        acc.arcade_wasm += 1;
                    } else if in_islands && rel.ends_with("-srx_island.wasm") {
                        acc.island_wasm_rels.push(rel);
                    } else {
                        acc.non_arcade_wasm += 1;
                    }
                }
                Some("html") => acc.html_files.push(path),
                _ => {}
            }
        }
    }
    Ok(())
}

fn check_inline_event_handlers(path: &Path, html: &str) -> Result<(), SiteError> {
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = html[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
            break;
        }
        i += 1;
        if i >= bytes.len() || bytes[i] == b'/' || bytes[i] == b'!' || bytes[i] == b'?' {
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        // Skip tag name.
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        // Scan attributes inside opening tag.
        while i < bytes.len() && bytes[i] != b'>' {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] == b'>' {
                break;
            }
            let name_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'='
                && bytes[i] != b'>'
                && bytes[i] != b'/'
            {
                i += 1;
            }
            let attr = &html[name_start..i];
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' {
                let lower = attr.to_ascii_lowercase();
                if lower.len() > 2
                    && lower.starts_with("on")
                    && lower.as_bytes()[2..]
                        .iter()
                        .all(|b| b.is_ascii_alphabetic())
                {
                    return Err(SiteError::SecurityViolation(format!(
                        "{}: forbidden inline event handler '{attr}=' detected.",
                        path.display()
                    )));
                }
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                } else {
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                }
            }
        }
        if i < bytes.len() && bytes[i] == b'>' {
            i += 1;
        }
    }
    Ok(())
}

fn check_external_assets(path: &Path, html: &str) -> Result<(), SiteError> {
    for attr in ["src=\"", "srcset=\"", "poster=\""] {
        let mut rest = html;
        while let Some(pos) = rest.find(attr) {
            let after = &rest[pos + attr.len()..];
            if let Some(end) = after.find('"') {
                let val = &after[..end];
                let lower = val.to_ascii_lowercase();
                if lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("//")
                    || lower.starts_with("data:")
                {
                    return Err(SiteError::SecurityViolation(format!(
                        "{}: external asset reference '{val}'.",
                        path.display()
                    )));
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    Ok(())
}

fn check_internal_links(
    out_dir: &Path,
    page_path: &Path,
    html: &str,
    base_path: &str,
    broken: &mut usize,
) -> Result<(), SiteError> {
    let bp = base_path.trim_end_matches('/');
    let mut checked: HashSet<String> = HashSet::new();
    for attr in ["href=\"", "src=\"", "poster=\""] {
        let mut rest = html;
        while let Some(pos) = rest.find(attr) {
            let after = &rest[pos + attr.len()..];
            let Some(end) = after.find('"') else { break };
            let raw = &after[..end];
            rest = &after[end + 1..];
            if raw.is_empty()
                || raw.starts_with('#')
                || raw.starts_with("http://")
                || raw.starts_with("https://")
                || raw.starts_with("mailto:")
            {
                continue;
            }
            let path_part = raw.split(['#', '?']).next().unwrap_or(raw);
            if !checked.insert(path_part.to_owned()) {
                continue;
            }
            let stripped = if !bp.is_empty() {
                path_part.strip_prefix(bp).unwrap_or(path_part)
            } else {
                path_part
            };
            let rel = stripped.trim_start_matches('/');
            let escapes = rel.split('/').any(|seg| seg == "..") || rel.contains('\\');
            let exists = if escapes {
                false
            } else if rel.is_empty() {
                out_dir.join("index.html").is_file()
            } else if rel == "build-manifest.json" {
                // Emitted immediately after verify_site completes.
                true
            } else if rel.ends_with('/') {
                out_dir.join(rel).join("index.html").is_file()
            } else {
                out_dir.join(rel).is_file() || out_dir.join(rel).join("index.html").is_file()
            };
            if !exists {
                eprintln!("BROKEN LINK in {}: '{raw}'", page_path.display());
                *broken += 1;
            }
        }
    }
    Ok(())
}

fn strip_style_and_svg(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while !rest.is_empty() {
        let next_style = rest.find("<style");
        let next_svg = rest.find("<svg");
        let cut = match (next_style, next_svg) {
            (Some(a), Some(b)) => Some((a.min(b), if a <= b { "</style>" } else { "</svg>" })),
            (Some(a), None) => Some((a, "</style>")),
            (None, Some(b)) => Some((b, "</svg>")),
            (None, None) => None,
        };
        if let Some((start, end_tag)) = cut {
            out.push_str(&rest[..start]);
            if let Some(end_pos) = rest[start..].find(end_tag) {
                rest = &rest[start + end_pos + end_tag.len()..];
            } else {
                break;
            }
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

fn check_duplicate_keyframes(path: &Path, css: &str) -> Result<(), SiteError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut rest = css;
    while let Some(pos) = rest.find("@keyframes ") {
        let after = &rest[pos + 11..];
        let name: String = after
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() && !seen.insert(name.clone()) {
            return Err(SiteError::InvalidManifest(format!(
                "{}: duplicate @keyframes '{name}'.",
                path.display()
            )));
        }
        rest = after;
    }
    Ok(())
}

fn check_img_dimensions(path: &Path, html: &str) -> Result<(), SiteError> {
    let mut rest = html;
    while let Some(pos) = rest.find("<img ") {
        let after = &rest[pos + 5..];
        let Some(gt) = after.find('>') else { break };
        let attrs = &after[..gt];
        let has_w = has_integer_attr(attrs, "width=\"");
        let has_h = has_integer_attr(attrs, "height=\"");
        if !has_w || !has_h {
            return Err(SiteError::InvalidManifest(format!(
                "{}: <img> missing integer width/height attributes: <img {attrs}>",
                path.display()
            )));
        }
        rest = &after[gt + 1..];
    }
    Ok(())
}

fn has_integer_attr(attrs: &str, needle: &str) -> bool {
    let Some(pos) = attrs.find(needle) else {
        return false;
    };
    let rest = &attrs[pos + needle.len()..];
    let Some(end) = rest.find('"') else {
        return false;
    };
    let val = &rest[..end];
    !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit())
}

fn extract_title(html: &str) -> Option<String> {
    let start = html.find("<title>")? + 7;
    let end = html[start..].find("</title>")?;
    Some(html[start..start + end].trim().to_owned())
}

fn contains_banned_prx_token(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while let Some(pos) = lower[i..].find("prx") {
        let abs = i + pos;
        let prev_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let next_idx = abs + 3;
        let next_ok = next_idx >= bytes.len() || !bytes[next_idx].is_ascii_alphanumeric();
        if prev_ok && next_ok {
            return true;
        }
        i = abs + 3;
    }
    false
}

fn check_media_elements(rel_out: &str, html: &str) -> Result<(), SiteError> {
    let mut rest = html;
    while let Some(pos) = rest.find("<video ") {
        let after = &rest[pos..];
        let Some(end_rel) = after.find("</video>") else {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: unclosed <video> tag."
            )));
        };
        let block = &after[..end_rel + 8];
        if !block.contains("preload=\"none\"") {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: <video> must set preload=\"none\"."
            )));
        }
        if !block.contains("poster=\"") {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: <video> must set poster=\"...\"."
            )));
        }
        if !block.contains("<track kind=\"captions\"")
            || !block.contains("srclang=\"en\"")
            || !block.contains("label=\"English\"")
            || !block.contains("default")
        {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: <video> must include default English captions <track>."
            )));
        }
        rest = &after[end_rel + 8..];
    }

    let mut rest_a = html;
    while let Some(pos) = rest_a.find("<audio ") {
        let after = &rest_a[pos..];
        let Some(end_rel) = after.find("</audio>") else {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: unclosed <audio> tag."
            )));
        };
        let block = &after[..end_rel + 8];
        if !block.contains("preload=\"none\"") {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: <audio> must set preload=\"none\"."
            )));
        }
        if let (Some(m4a_pos), Some(opus_pos)) = (block.find(".m4a"), block.find(".opus"))
            && m4a_pos > opus_pos
        {
            return Err(SiteError::InvalidManifest(format!(
                "{rel_out}: <audio> must list .m4a source before .opus source."
            )));
        }
        rest_a = &after[end_rel + 8..];
    }
    Ok(())
}

fn check_unguarded_sharbh_email(rel_out: &str, html: &str) -> Result<(), SiteError> {
    let mut cleaned = strip_style_and_svg(html);
    while let Some(start) = cleaned.find("<!--email_off-->") {
        let end = cleaned[start..]
            .find("<!--/email_off-->")
            .map(|offset| start + offset + "<!--/email_off-->".len())
            .unwrap_or(cleaned.len());
        cleaned.replace_range(start..end, " ");
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("@sharbh.dev") && !rel_out.starts_with("docs/") {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: unguarded @sharbh.dev email outside <!--email_off-->."
        )));
    }
    Ok(())
}

fn contains_standalone_consumer_srx(html: &str) -> bool {
    let mut text = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                text.push(' ');
            }
            '>' => {
                in_tag = false;
                text.push(' ');
            }
            _ if !in_tag => text.push(ch),
            _ => {}
        }
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(pos) = text[i..].find("SRX") {
        let abs = i + pos;
        let prev_ok = abs == 0
            || !matches!(
                bytes[abs - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'/' | b'.'
            );
        let next_idx = abs + 3;
        let next_ok = next_idx >= bytes.len()
            || !matches!(
                bytes[next_idx],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        if prev_ok && next_ok {
            return true;
        }
        i = abs + 3;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{
        check_external_assets, check_inline_event_handlers, check_media_elements,
        contains_standalone_consumer_srx, verify_website_headers,
    };
    use std::path::Path;

    #[test]
    fn standalone_consumer_srx_guard_matches_expected_tokens() {
        assert!(contains_standalone_consumer_srx("Sharbh (SRX) runtime"));
        assert!(contains_standalone_consumer_srx("<p>Use SRX today</p>"));
        assert!(contains_standalone_consumer_srx("<code>SRX</code>"));
        assert!(!contains_standalone_consumer_srx("srx"));
        assert!(!contains_standalone_consumer_srx("srxd"));
        assert!(!contains_standalone_consumer_srx("srx-policy"));
        assert!(!contains_standalone_consumer_srx(".srx/config.toml"));
        assert!(!contains_standalone_consumer_srx("SRX_MOBILE_ABI_VERSION"));
        assert!(!contains_standalone_consumer_srx(
            "<div data-id=\"SRX\">ok</div>"
        ));
    }

    #[test]
    fn media_elements_enforce_preload_poster_captions_and_audio_order() {
        let good = r#"
<video controls preload="none" poster="/assets/pitch/media/p.png">
<source src="/assets/pitch/media/v.mp4" type="video/mp4">
<track kind="captions" src="/assets/pitch/media/c.vtt" srclang="en" label="English" default>
</video>
<audio controls preload="none">
<source src="/assets/pitch/media/a.m4a" type="audio/mp4">
<source src="/assets/pitch/media/a.opus" type="audio/ogg; codecs=opus">
</audio>"#;
        assert!(check_media_elements("investors/index.html", good).is_ok());

        let no_poster = r#"<video controls preload="none"><track kind="captions" srclang="en" label="English" default></video>"#;
        assert!(check_media_elements("investors/index.html", no_poster).is_err());

        let no_track = r#"<video controls preload="none" poster="/a.png"></video>"#;
        assert!(check_media_elements("investors/index.html", no_track).is_err());

        let bad_audio_order =
            r#"<audio controls preload="none"><source src="/a.opus"><source src="/a.m4a"></audio>"#;
        assert!(check_media_elements("investors/index.html", bad_audio_order).is_err());

        assert!(
            check_external_assets(
                Path::new("investors/index.html"),
                r#"<video poster="https://evil.example/p.png"></video>"#,
            )
            .is_err()
        );
    }

    #[test]
    fn website_headers_require_investors_csp_and_immutable_pitch_media() {
        let missing = "/*\n  script-src 'none'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Permissions-Policy: camera=()\n";
        assert!(verify_website_headers(missing, false, false, false).is_err());

        let missing_islands = "/*\n  script-src 'none'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Permissions-Policy: camera=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'none'; media-src 'self'\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n  Access-Control-Allow-Origin: *\n";
        assert!(verify_website_headers(missing_islands, false, false, false).is_err());

        let valid = "/*\n  script-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Permissions-Policy: camera=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'none'; font-src 'self'; media-src 'self'\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n  Access-Control-Allow-Origin: *\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";
        assert!(verify_website_headers(valid, false, false, false).is_ok());
        assert!(verify_website_headers(valid, false, true, false).is_err());
        assert!(verify_website_headers(valid, false, false, true).is_err());

        let valid_replay = format!(
            "{valid}\n/contain/replay/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; font-src 'self'; connect-src 'none'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n"
        );
        assert!(verify_website_headers(&valid_replay, false, true, false).is_ok());

        let valid_island = format!(
            "{valid}\n/learn/studio/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n"
        );
        assert!(verify_website_headers(&valid_island, false, false, true).is_ok());
        assert!(verify_website_headers(&valid_island, false, false, false).is_err());
    }

    #[test]
    fn inline_event_handler_scanner_blocks_all_on_attrs_and_ignores_prose() {
        let p = Path::new("index.html");
        assert!(check_inline_event_handlers(p, r#"<div onpointerenter="x">hi</div>"#).is_err());
        assert!(check_inline_event_handlers(p, r#"<details ontoggle="x"></details>"#).is_err());
        assert!(check_inline_event_handlers(p, r#"<p>Never write onclick= in HTML.</p>"#).is_ok());
        assert!(
            check_inline_event_handlers(p, r#"<meta content="ok" data-action="onclick=1">"#)
                .is_ok()
        );
    }

    #[test]
    fn walk_out_rejects_excessive_depth_and_og_cards_enforce_size_cap() {
        use super::{
            MAX_WALK_DEPTH, OG_CARD_HARD_CAP, PNG_MAGIC, WalkAcc, verify_route_og_cards, walk_out,
        };
        use crate::cli::SiteTarget;
        use crate::error::SiteError;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-site-verify-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let og_dir = dir.join("assets/og");
        let _ = fs::create_dir_all(&og_dir);

        let mut big = Vec::with_capacity(OG_CARD_HARD_CAP + 16);
        big.extend_from_slice(PNG_MAGIC);
        big.resize(OG_CARD_HARD_CAP + 16, 0);
        let _ = fs::write(og_dir.join("big.png"), &big);

        let res_og = verify_route_og_cards(&dir, SiteTarget::GhPages);
        assert!(
            matches!(res_og, Err(SiteError::BudgetExceeded(_))),
            "expected BudgetExceeded for oversized OG PNG, got {res_og:?}"
        );

        let mut acc = WalkAcc::default();
        let res_depth = walk_out(&dir, &dir, MAX_WALK_DEPTH + 1, &mut acc);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res_depth, Err(SiteError::SecurityViolation(_))),
            "expected SecurityViolation for excessive walk depth, got {res_depth:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_route_og_cards_rejects_symlinked_png() {
        use super::{PNG_MAGIC, verify_route_og_cards};
        use crate::cli::SiteTarget;
        use crate::error::SiteError;
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-site-verify-sym-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let og_dir = dir.join("assets/og");
        let _ = fs::create_dir_all(&og_dir);
        let real = dir.join("real.png");
        let _ = fs::write(&real, PNG_MAGIC);
        let _ = symlink(&real, og_dir.join("linked.png"));

        let res = verify_route_og_cards(&dir, SiteTarget::GhPages);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(SiteError::SecurityViolation(_))),
            "expected SecurityViolation for symlinked OG PNG, got {res:?}"
        );
    }
}
