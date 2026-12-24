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
pub const PAGE_GZIP_SOFT_WARN: usize = 61_440;
pub const PAGE_GZIP_HARD_CAP: usize = 153_600;
pub const SITE_CSS_GZIP_HARD_CAP: usize = 32_768;
pub const ARCADE_WASM_GZIP_HARD_CAP: usize = 512_000;
pub const ARCADE_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;
pub const ISLAND_WASM_GZIP_HARD_CAP: usize = 122_880;
pub const ISLAND_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;
pub const FLAGSHIP_WASM_GZIP_HARD_CAP: usize = 512_000;
pub const FLAGSHIP_BOOT_JS_GZIP_HARD_CAP: usize = 12_288;
pub const FLAGSHIP_CSS_GZIP_HARD_CAP: usize = 16_384;
pub const REPLAY_JS_GZIP_HARD_CAP: usize = 8_192;
pub const GH_PAGES_MAX_BYTES: u64 = 25 * 1024 * 1024;
pub const GH_PAGES_FULL_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const PREFS_JS_GZIP_HARD_CAP: usize = 1024;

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
    pub flagship_js_file_count: usize,
    pub flagship_wasm_file_count: usize,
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
    verify_site_all(
        repo_root,
        out_dir,
        target,
        mode,
        base_path,
        arcade_enabled,
        replay_enabled,
        island_enabled,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_site_all(
    repo_root: &Path,
    out_dir: &Path,
    target: SiteTarget,
    mode: BuildMode,
    base_path: &str,
    arcade_enabled: bool,
    replay_enabled: bool,
    island_enabled: bool,
    flagship_enabled: bool,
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
        prefs_js,
        island_js_rels,
        island_wasm_rels,
        flagship_js_rels,
        flagship_wasm_rels,
        font_bytes,
        total_bytes,
        html_files,
        svg_files,
    } = acc;

    if prefs_js != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "Expected exactly 1 assets/prefs.js file, found {prefs_js}."
        )));
    }
    let prefs_bytes = fs::read(out_dir.join(crate::theme::PREFS_JS_REL))?;
    let prefs_gz = deterministic_gzip_len(&prefs_bytes)?;
    if prefs_gz > PREFS_JS_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "assets/prefs.js gzip size {prefs_gz} B exceeds {PREFS_JS_GZIP_HARD_CAP} B cap."
        )));
    }
    let prefs_text = std::str::from_utf8(&prefs_bytes).map_err(|_| {
        SiteError::SecurityViolation("assets/prefs.js must be valid UTF-8.".to_owned())
    })?;
    for forbidden in [
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "eval(",
        "Function(",
        "innerHTML",
        "outerHTML",
        "document.write",
        "http://",
        "https://",
        "document.cookie",
    ] {
        if prefs_text.contains(forbidden) {
            return Err(SiteError::SecurityViolation(format!(
                "assets/prefs.js must not contain forbidden token '{forbidden}'."
            )));
        }
    }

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

    let allow_flagship = target == SiteTarget::Website && flagship_enabled;
    if !allow_flagship && (!flagship_js_rels.is_empty() || !flagship_wasm_rels.is_empty()) {
        return Err(SiteError::SecurityViolation(format!(
            "Target '{}' must not contain flagship assets (found {} .js, {} .wasm).",
            target.as_str(),
            flagship_js_rels.len(),
            flagship_wasm_rels.len()
        )));
    }
    let mut expected_flagship_boot_rel: Option<String> = None;
    let mut expected_flagship_boot_sri: Option<String> = None;
    let mut expected_flagship_wasm_rel: Option<String> = None;
    let mut expected_flagship_wasm_sri: Option<String> = None;
    if allow_flagship {
        if flagship_js_rels.len() != 1 || flagship_wasm_rels.len() != 1 {
            return Err(SiteError::SecurityViolation(format!(
                "Flagship requires exactly 1 .js and 1 .wasm under assets/flagship/, found {} and {}.",
                flagship_js_rels.len(),
                flagship_wasm_rels.len()
            )));
        }
        let boot_rel = &flagship_js_rels[0];
        let wasm_rel = &flagship_wasm_rels[0];
        let boot_bytes = fs::read(out_dir.join(boot_rel))?;
        let wasm_bytes = fs::read(out_dir.join(wasm_rel))?;
        let boot_name = boot_rel.strip_prefix("assets/flagship/").unwrap_or("");
        let wasm_name = wasm_rel.strip_prefix("assets/flagship/").unwrap_or("");
        let boot_h = crate::theme::sha256_hex12(&boot_bytes);
        let wasm_h = crate::theme::sha256_hex12(&wasm_bytes);
        if boot_name != format!("{boot_h}-srx_flagship.js") {
            return Err(SiteError::SecurityViolation(format!(
                "Flagship boot script '{boot_rel}' hash prefix does not match SHA-256 '{boot_h}'."
            )));
        }
        if wasm_name != format!("{wasm_h}-srx_flagship.wasm") {
            return Err(SiteError::SecurityViolation(format!(
                "Flagship WASM '{wasm_rel}' hash prefix does not match SHA-256 '{wasm_h}'."
            )));
        }
        if !wasm_bytes.starts_with(b"\0asm") {
            return Err(SiteError::SecurityViolation(format!(
                "Flagship WASM '{wasm_rel}' does not start with valid WASM magic bytes."
            )));
        }
        let boot_text = std::str::from_utf8(&boot_bytes).map_err(|e| {
            SiteError::SecurityViolation(format!(
                "Flagship boot script '{boot_rel}' is not valid UTF-8: {e}"
            ))
        })?;
        for banned in [
            ".style.",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        ] {
            if boot_text.contains(banned) {
                return Err(SiteError::SecurityViolation(format!(
                    "Flagship boot script '{boot_rel}' contains banned pattern '{banned}'."
                )));
            }
        }
        let boot_gz = deterministic_gzip_len(&boot_bytes)?;
        if boot_gz > FLAGSHIP_BOOT_JS_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "{boot_rel} gzip size {boot_gz} B exceeds {FLAGSHIP_BOOT_JS_GZIP_HARD_CAP} B cap."
            )));
        }
        let wasm_gz = deterministic_gzip_len(&wasm_bytes)?;
        if wasm_gz > FLAGSHIP_WASM_GZIP_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "{wasm_rel} gzip size {wasm_gz} B exceeds {FLAGSHIP_WASM_GZIP_HARD_CAP} B cap."
            )));
        }
        expected_flagship_boot_rel = Some(boot_rel.clone());
        expected_flagship_boot_sri = Some(sha256_sri(&boot_bytes));
        expected_flagship_wasm_rel = Some(wasm_rel.clone());
        expected_flagship_wasm_sri = Some(sha256_sri(&wasm_bytes));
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
                BuildMode::Full => (GH_PAGES_FULL_MAX_BYTES, 64),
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
            verify_website_headers_all(
                &headers,
                allow_arcade,
                allow_replay,
                allow_island,
                allow_flagship,
            )?;
        }
    }

    // Fail on duplicate @keyframes declarations in emitted CSS.
    for css_name in [
        "assets/site.css",
        "assets/studio.css",
        "assets/pitch.css",
        "assets/arcade.css",
        "assets/flagship.css",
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
            if css_name == "assets/flagship.css" {
                let gz_len = deterministic_gzip_len(css.as_bytes())?;
                if gz_len > FLAGSHIP_CSS_GZIP_HARD_CAP {
                    return Err(SiteError::BudgetExceeded(format!(
                        "{css_name} gzip size {gz_len} B exceeds {FLAGSHIP_CSS_GZIP_HARD_CAP} B cap."
                    )));
                }
            }
        }
    }

    for svg_path in &svg_files {
        let rel_out = svg_path
            .strip_prefix(out_dir)
            .unwrap_or(svg_path)
            .to_string_lossy()
            .replace('\\', "/");
        let svg_text = fs::read_to_string(svg_path).map_err(|e| {
            SiteError::SecurityViolation(format!(
                "{rel_out}: cannot read emitted SVG as UTF-8: {e}"
            ))
        })?;
        verify_emitted_svg(&rel_out, svg_path, &svg_text)?;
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
        } else if allow_flagship
            && (rel_out == "learn/play/metro/index.html"
                || rel_out == "learn/play/vault/index.html"
                || rel_out == "learn/play/breaker/index.html"
                || rel_out == "learn/play/bastion/index.html"
                || rel_out == "learn/play/pinball/index.html")
        {
            if lower.contains("<noscript") {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: forbidden <noscript> tag detected."
                )));
            }
            verify_flagship_script_tag(
                &rel_out,
                &html,
                expected_flagship_boot_rel.as_deref(),
                expected_flagship_boot_sri.as_deref(),
                expected_flagship_wasm_rel.as_deref(),
                expected_flagship_wasm_sri.as_deref(),
            )?;
        } else {
            verify_tier1_no_executable_scripts(path, &html)?;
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
        if gz_len > PAGE_GZIP_SOFT_WARN && gz_len <= PAGE_GZIP_HARD_CAP {
            eprintln!(
                "WARN: {rel_out} gzip size {gz_len} B exceeds soft target {PAGE_GZIP_SOFT_WARN} B."
            );
        }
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
    verify_corpus_propagation(repo_root, out_dir, target)?;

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
                let hero_start_opt = index_html
                    .find("<section class=\"home-band\" data-band=\"1\">")
                    .or_else(|| index_html.find("<section class=\"apple-hero\">"));
                if let Some(hero_start) = hero_start_opt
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
                    if nar.maturity.stage == "pre_ga" {
                        check_pre_ga_markdown_links("llms.txt", &llms)?;
                    }
                    let llms_zone1: String = llms
                        .lines()
                        .filter(|line| {
                            !line.contains("/docs/adr/0009-shulini/")
                                && !line.contains("/docs/guides/shulini/")
                                && !line.contains("/adr/0009-shulini/")
                                && !line.contains("/guides/shulini/")
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    check_zone1_terms("llms.txt", &llms_zone1)?;
                }
                if nar.maturity.stage == "pre_ga" {
                    check_pre_ga_html_links(&index_html, "index.html")?;
                }
                check_zone1_terms("index.html", &strip_style_and_svg(&index_html))?;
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
        js_file_count: repo_js
            + non_arcade_js
            + arcade_js
            + replay_js
            + island_js_rels.len()
            + flagship_js_rels.len(),
        wasm_file_count: non_arcade_wasm
            + arcade_wasm
            + island_wasm_rels.len()
            + flagship_wasm_rels.len(),
        non_arcade_js_file_count: repo_js + non_arcade_js,
        non_arcade_wasm_file_count: non_arcade_wasm,
        arcade_js_file_count: arcade_js,
        arcade_wasm_file_count: arcade_wasm,
        arcade_wasm_gzip_bytes: arcade_wasm_gzip,
        arcade_boot_js_gzip_bytes: arcade_boot_gzip,
        flagship_js_file_count: flagship_js_rels.len(),
        flagship_wasm_file_count: flagship_wasm_rels.len(),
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

#[cfg(test)]
fn verify_website_headers(
    headers: &str,
    allow_arcade: bool,
    allow_replay: bool,
    allow_island: bool,
) -> Result<(), SiteError> {
    verify_website_headers_all(headers, allow_arcade, allow_replay, allow_island, false)
}

fn verify_website_headers_all(
    headers: &str,
    allow_arcade: bool,
    allow_replay: bool,
    allow_island: bool,
    allow_flagship: bool,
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
        "script-src 'self'",
        "img-src 'self'",
        "media-src 'none'",
        "font-src 'self'",
        "frame-ancestors 'none'",
        "form-action 'none'",
        "X-Frame-Options: DENY",
        "Cross-Origin-Opener-Policy: same-origin",
        "Strict-Transport-Security: max-age=31536000",
        "Permissions-Policy:",
        "bluetooth=()",
    ] {
        if !root.contains(required) {
            return Err(SiteError::SecurityViolation(format!(
                "_headers '/*' missing required directive '{required}'."
            )));
        }
    }
    for forbidden in ["'unsafe-inline'", "'unsafe-eval'", "'wasm-unsafe-eval'"] {
        if root.contains(forbidden) {
            return Err(SiteError::SecurityViolation(format!(
                "_headers '/*' must not contain '{forbidden}'."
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
        || !inv.contains("script-src 'self'")
        || inv.contains("'unsafe-inline'")
        || inv.contains("'unsafe-eval'")
    {
        return Err(SiteError::SecurityViolation(
            "_headers '/investors/*' must detach CSP and set script-src 'self' + media-src 'self' + font-src 'self' without unsafe-inline/unsafe-eval."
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
    if !media_cache.contains("! Cache-Control") || !media_cache.contains("immutable") {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/pitch/media/*' must detach Cache-Control and set immutable."
                .to_owned(),
        ));
    }
    if media_cache.contains("Access-Control-Allow-Origin: *") {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/pitch/media/*' must not emit wildcard Access-Control-Allow-Origin: *."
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
    let flagship_cache = sections.get("/assets/flagship/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/assets/flagship/*' section.".to_owned())
    })?;
    if !flagship_cache.contains("! Cache-Control") || !flagship_cache.contains("immutable") {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/flagship/*' must detach Cache-Control and set immutable.".to_owned(),
        ));
    }
    if allow_flagship {
        for pat in [
            "/learn/play/metro/*",
            "/learn/play/vault/*",
            "/learn/play/breaker/*",
            "/learn/play/bastion/*",
            "/learn/play/pinball/*",
        ] {
            let sec = sections.get(pat).ok_or_else(|| {
                SiteError::SecurityViolation(format!("_headers missing '{pat}' section."))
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
                if !sec.contains(req) {
                    return Err(SiteError::SecurityViolation(format!(
                        "_headers '{pat}' missing '{req}'."
                    )));
                }
            }
            for forbidden in [
                "'unsafe-inline'",
                "blob:",
                "data:",
                "X-Frame-Options:",
                "X-Content-Type-Options:",
                "Referrer-Policy:",
            ] {
                if sec.contains(forbidden) {
                    return Err(SiteError::SecurityViolation(format!(
                        "_headers '{pat}' must not contain '{forbidden}'."
                    )));
                }
            }
        }
    } else {
        for pat in [
            "/learn/play/metro/*",
            "/learn/play/vault/*",
            "/learn/play/breaker/*",
            "/learn/play/bastion/*",
            "/learn/play/pinball/*",
        ] {
            if sections.contains_key(pat) {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers must not expose '{pat}' when flagship arcade is disabled."
                )));
            }
        }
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

fn strip_exact_prefs_script_tag(html: &str) -> String {
    let expected_sri = crate::theme::prefs_js_sri();
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut offset = 0usize;
    let mut stripped = false;
    while let Some(rel) = lower[offset..].find("<script") {
        let start = offset + rel;
        let rest_raw = &html[start..];
        let rest_low = &lower[start..];
        let Some(open_end) = rest_raw.find('>') else {
            break;
        };
        let Some(close_rel) = rest_low[open_end + 1..].find("</script>") else {
            break;
        };
        let end = start + open_end + 1 + close_rel + "</script>".len();
        let open_tag = &rest_raw[..=open_end];
        let body = rest_raw[open_end + 1..open_end + 1 + close_rel].trim();
        let is_exact_prefs = !stripped
            && body.is_empty()
            && !open_tag.to_ascii_lowercase().contains(" on")
            && open_tag.contains(&format!("integrity=\"{expected_sri}\""))
            && open_tag.contains("crossorigin=\"anonymous\"")
            && open_tag
                .split("src=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .is_some_and(|src| {
                    if src.contains("://") || src.starts_with("//") || src.contains('#') {
                        return false;
                    }
                    let (path_part, query_ok) = match src.split_once('?') {
                        Some((p, q)) => (
                            p,
                            q.strip_prefix("v=").is_some_and(|v| {
                                !v.is_empty()
                                    && v.len() <= 16
                                    && v.bytes().all(|b| b.is_ascii_hexdigit())
                            }),
                        ),
                        None => (src, true),
                    };
                    query_ok
                        && (path_part == "assets/prefs.js"
                            || path_part == "/assets/prefs.js"
                            || path_part.ends_with("/assets/prefs.js"))
                });
        if is_exact_prefs {
            out.push_str(&html[offset..start]);
            stripped = true;
        } else {
            out.push_str(&html[offset..end]);
        }
        offset = end;
    }
    out.push_str(&html[offset..]);
    out
}

fn verify_flagship_script_tag(
    rel_out: &str,
    html: &str,
    boot_rel: Option<&str>,
    boot_sri: Option<&str>,
    wasm_rel: Option<&str>,
    wasm_sri: Option<&str>,
) -> Result<(), SiteError> {
    let cleaned = strip_exact_prefs_script_tag(html);
    let html = cleaned.as_str();
    let lower = html.to_ascii_lowercase();
    if lower.matches("<script").count() != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: expected exactly 1 <script> tag."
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
    for req in ["type=\"module\"", "crossorigin=\"anonymous\""] {
        if !tag.contains(req) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: flagship script tag missing '{req}'."
            )));
        }
    }
    let want_gid = if rel_out.contains("/pinball/") {
        "data-game-id=\"5\""
    } else if rel_out.contains("/bastion/") {
        "data-game-id=\"4\""
    } else if rel_out.contains("/breaker/") {
        "data-game-id=\"3\""
    } else if rel_out.contains("/vault/") {
        "data-game-id=\"2\""
    } else {
        "data-game-id=\"1\""
    };
    if !tag.contains(want_gid) {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: flagship script tag missing '{want_gid}'."
        )));
    }
    if let Some(expected) = boot_rel {
        let needle = format!("/{expected}");
        if !extract_attr_value(tag, "src").is_some_and(|v| url_matches_asset_rel(v, &needle)) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: flagship script src missing '{needle}'."
            )));
        }
    }
    if let Some(expected) = boot_sri
        && extract_attr_value(tag, "integrity") != Some(expected)
    {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: flagship boot SRI mismatch."
        )));
    }
    if let Some(expected) = wasm_rel {
        let needle = format!("/{expected}");
        if !extract_attr_value(tag, "data-wasm").is_some_and(|v| url_matches_asset_rel(v, &needle))
        {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: flagship script data-wasm missing '{needle}'."
            )));
        }
    }
    if let Some(expected) = wasm_sri
        && extract_attr_value(tag, "data-wasm-sri") != Some(expected)
    {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: flagship WASM SRI mismatch."
        )));
    }
    Ok(())
}

fn extract_attr_value<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let mut from = 0usize;
    while let Some(pos_rel) = tag[from..].find(&needle) {
        let pos = from + pos_rel;
        let preceded_by_ws = pos > 0 && tag.as_bytes()[pos - 1].is_ascii_whitespace();
        if preceded_by_ws {
            let val_start = pos + needle.len();
            let val_end_rel = tag[val_start..].find('"')?;
            return Some(&tag[val_start..val_start + val_end_rel]);
        }
        from = pos + needle.len();
    }
    None
}

fn url_matches_asset_rel(url: &str, needle: &str) -> bool {
    let (path, rest) = match url.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (url, None),
    };
    if !path.ends_with(needle) {
        return false;
    }
    match rest {
        None => true,
        Some(q) => q
            .strip_prefix("v=")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit())),
    }
}

fn verify_island_script_tag(
    rel_out: &str,
    html: &str,
    boot_rel: Option<&str>,
    boot_sri: Option<&str>,
    wasm_rel: Option<&str>,
    wasm_sri: Option<&str>,
) -> Result<(), SiteError> {
    let cleaned = strip_exact_prefs_script_tag(html);
    let html = cleaned.as_str();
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
    let cleaned = strip_exact_prefs_script_tag(html);
    let html = cleaned.as_str();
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
    let cleaned = strip_exact_prefs_script_tag(html);
    let html = cleaned.as_str();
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
    prefs_js: usize,
    island_js_rels: Vec<String>,
    island_wasm_rels: Vec<String>,
    flagship_js_rels: Vec<String>,
    flagship_wasm_rels: Vec<String>,
    font_bytes: u64,
    total_bytes: u64,
    html_files: Vec<std::path::PathBuf>,
    svg_files: Vec<std::path::PathBuf>,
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
            let in_flagship = rel.starts_with("assets/flagship/");
            let in_fonts = rel.starts_with("assets/fonts/");
            let is_replay_js = rel == crate::replay::REPLAY_JS_REL;
            let is_prefs_js = rel == crate::theme::PREFS_JS_REL;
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
                    } else if in_flagship && rel.ends_with("-srx_flagship.js") {
                        acc.flagship_js_rels.push(rel);
                    } else if is_replay_js {
                        acc.replay_js += 1;
                    } else if is_prefs_js {
                        acc.prefs_js += 1;
                    } else {
                        acc.non_arcade_js += 1;
                    }
                }
                Some("wasm") => {
                    if in_arcade {
                        acc.arcade_wasm += 1;
                    } else if in_islands && rel.ends_with("-srx_island.wasm") {
                        acc.island_wasm_rels.push(rel);
                    } else if in_flagship && rel.ends_with("-srx_flagship.wasm") {
                        acc.flagship_wasm_rels.push(rel);
                    } else {
                        acc.non_arcade_wasm += 1;
                    }
                }
                Some("html") => acc.html_files.push(path),
                Some(ext) if ext.eq_ignore_ascii_case("svg") => acc.svg_files.push(path),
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

fn verify_corpus_propagation(
    repo_root: &Path,
    out_dir: &Path,
    target: SiteTarget,
) -> Result<(), SiteError> {
    let (
        guides_prefix,
        specs_prefix,
        adr_prefix,
        principles_prefix,
        features_prefix,
        research_prefix,
        games_prefix,
    ) = match target {
        SiteTarget::Website => (
            "docs/guides",
            "docs/specs",
            "docs/adr",
            "docs/principles",
            "docs/features",
            "docs/research",
            "learn/play",
        ),
        SiteTarget::GhPages => (
            "guides",
            "specs",
            "adr",
            "principles",
            "features",
            "research",
            "games",
        ),
    };

    let check_md_dir = |subdir: &str, prefix: &str, only_numbered: bool| -> Result<(), SiteError> {
        let dir = repo_root.join(subdir);
        if !dir.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.ends_with(".md") || name == "README.md" {
                continue;
            }
            if only_numbered && !name.starts_with('0') {
                continue;
            }
            if subdir == "design" && crate::ingest::OVERSIZED_DESIGN_DOCS.contains(&name.as_str()) {
                continue;
            }
            if subdir == "features" && name == "unified.md" {
                continue;
            }
            let slug = name.trim_end_matches(".md");
            let expected =
                if target == SiteTarget::Website && subdir == "features" && slug == "matrix" {
                    out_dir.join("matrix/index.html")
                } else if target == SiteTarget::Website && subdir == "design" && slug == "roadmap" {
                    out_dir.join("roadmap/index.html")
                } else if subdir == "design" && slug == "font" {
                    out_dir.join(format!("{prefix}/font-suite/index.html"))
                } else {
                    out_dir.join(format!("{prefix}/{slug}/index.html"))
                };
            if !expected.is_file() {
                return Err(SiteError::BrokenLink(format!(
                    "Missing propagated page '{}' for source '{subdir}/{name}'.",
                    expected.display()
                )));
            }
        }
        Ok(())
    };

    check_md_dir("design", guides_prefix, false)?;
    check_md_dir("specs", specs_prefix, false)?;
    check_md_dir("adr", adr_prefix, true)?;
    check_md_dir("principles", principles_prefix, false)?;
    check_md_dir("features", features_prefix, false)?;
    check_md_dir("research", research_prefix, false)?;

    let scenarios_dir = repo_root.join("crates/srx-site/scenarios");
    if scenarios_dir.is_dir() {
        for entry in fs::read_dir(&scenarios_dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(slug) = name.strip_suffix(".json") {
                let expected = out_dir.join(format!("{games_prefix}/{slug}/index.html"));
                if !expected.is_file() {
                    return Err(SiteError::BrokenLink(format!(
                        "Missing propagated drill page '{}' for scenario '{name}'.",
                        expected.display()
                    )));
                }
            }
        }
    }

    let journey_svgs = repo_root.join("journeys/generated/svg");
    if journey_svgs.is_dir() {
        if !out_dir.join("journeys/index.html").is_file() {
            return Err(SiteError::BrokenLink(
                "Missing propagated '/journeys/index.html' page.".to_owned(),
            ));
        }
        for entry in fs::read_dir(&journey_svgs)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.ends_with(".svg") {
                let expected = out_dir.join("assets/journeys").join(&name);
                if !expected.is_file() {
                    return Err(SiteError::BrokenLink(format!(
                        "Missing staged journey wireframe SVG 'assets/journeys/{name}'."
                    )));
                }
            }
        }
    }

    Ok(())
}

fn verify_emitted_svg(rel_out: &str, path: &Path, content: &str) -> Result<(), SiteError> {
    let trimmed = content.trim();
    let has_open =
        trimmed.starts_with("<svg") || (trimmed.starts_with("<?xml") && trimmed.contains("<svg"));
    let has_close = trimmed.ends_with("</svg>");
    if !has_open || !has_close {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out}: invalid SVG root wrapper (expected <svg ...>...</svg>)."
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    for banned in [
        "<script",
        "<!doctype",
        "<!entity",
        "<!element",
        "<![cdata[",
        "foreignobject",
        "<?xml-stylesheet",
        "http://",
        "https://",
        "data:",
        "javascript:",
        "vbscript:",
    ] {
        if banned == "http://" {
            let cleaned = lower
                .replace("http://www.w3.org/2000/svg", "")
                .replace("http://www.w3.org/1999/xlink", "");
            if cleaned.contains("http://") {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: forbidden external http:// reference in SVG."
                )));
            }
            continue;
        }
        if lower.contains(banned) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: forbidden SVG construct '{banned}'."
            )));
        }
    }
    check_inline_event_handlers(path, trimmed)?;
    Ok(())
}

fn check_internal_target(
    out_dir: &Path,
    page_path: &Path,
    raw: &str,
    bp: &str,
    checked: &mut HashSet<String>,
    broken: &mut usize,
) {
    if raw.is_empty()
        || raw.starts_with('#')
        || raw.starts_with("http://")
        || raw.starts_with("https://")
        || raw.starts_with("mailto:")
    {
        return;
    }
    let path_part = raw.split(['#', '?']).next().unwrap_or(raw);
    if !checked.insert(path_part.to_owned()) {
        return;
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
            check_internal_target(out_dir, page_path, raw, bp, &mut checked, broken);
        }
    }
    let mut rest = html;
    while let Some(pos) = rest.find("srcset=\"") {
        let after = &rest[pos + "srcset=\"".len()..];
        let Some(end) = after.find('"') else { break };
        let val = &after[..end];
        rest = &after[end + 1..];
        for cand in val.split(',') {
            if let Some(url) = cand.split_whitespace().next() {
                check_internal_target(out_dir, page_path, url, bp, &mut checked, broken);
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

const PRE_GA_BLOCKED_ORIGINS: &[&str] = &["https://app.", "https://sharbh.shop"];

const ZONE1_BANNED: &[&str] = &[
    "vamacara",
    "dakshinacara",
    "aghora",
    "sharabheshwara",
    "kampaharesvara",
    "ugra-shulini",
    "maha-pratyangira",
    "mundamala",
    "pratyangira",
    "shulini",
];

fn contains_word_ci(haystack_lower: &str, needle_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let mut i = 0;
    while let Some(pos) = haystack_lower[i..].find(needle_lower) {
        let abs = i + pos;
        let prev_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let next = abs + needle_lower.len();
        let next_ok = next >= bytes.len() || !bytes[next].is_ascii_alphanumeric();
        if prev_ok && next_ok {
            return true;
        }
        i = abs + needle_lower.len();
    }
    false
}

fn check_zone1_terms(rel_out: &str, text: &str) -> Result<(), SiteError> {
    let lower = text.to_ascii_lowercase();
    for term in ZONE1_BANNED {
        if contains_word_ci(&lower, term) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out} contains Zone-1 forbidden esoteric term '{term}'."
            )));
        }
    }
    Ok(())
}

fn check_pre_ga_html_links(html: &str, rel_out: &str) -> Result<(), SiteError> {
    let mut rest = html;
    while let Some(pos) = rest.find("href=\"") {
        let after = &rest[pos + 6..];
        let Some(end) = after.find('"') else { break };
        let val = after[..end].to_ascii_lowercase();
        for prefix in PRE_GA_BLOCKED_ORIGINS {
            if val.starts_with(prefix) {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: clickable pre-GA staged link '{val}' is forbidden at 0.0.1."
                )));
            }
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

fn check_pre_ga_markdown_links(rel_out: &str, md: &str) -> Result<(), SiteError> {
    let mut rest = md;
    while let Some(pos) = rest.find("](") {
        let after = &rest[pos + 2..];
        let Some(end) = after.find(')') else { break };
        let val = after[..end].trim().to_ascii_lowercase();
        for prefix in PRE_GA_BLOCKED_ORIGINS {
            if val.starts_with(prefix) {
                return Err(SiteError::SecurityViolation(format!(
                    "{rel_out}: clickable pre-GA staged link '{val}' is forbidden at 0.0.1."
                )));
            }
        }
        rest = &after[end + 1..];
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
    if (lower.contains("@sharbh.dev") || lower.contains("&#64;sharbh.dev"))
        && !rel_out.starts_with("docs/")
    {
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

/// Permit `<script>` on Tier-1 routes strictly when it is an inert `application/ld+json` block
/// or the exact SRI-pinned `assets/prefs.js` persistence helper.
pub fn verify_tier1_no_executable_scripts(path: &Path, html: &str) -> Result<(), SiteError> {
    const OPEN: &str = "<script type=\"application/ld+json\">";
    const CLOSE: &str = "</script>";
    let expected_sri = crate::theme::prefs_js_sri();
    let lower = html.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("<script") {
        let start = offset + rel;
        let rest_raw = &html[start..];
        let rest_low = &lower[start..];
        if rest_raw.starts_with(OPEN) {
            let body_start = OPEN.len();
            let Some(close_rel) = rest_low[body_start..].find(CLOSE) else {
                return Err(SiteError::SecurityViolation(format!(
                    "{}: unclosed application/ld+json <script> tag.",
                    path.display()
                )));
            };
            let body = rest_raw[body_start..body_start + close_rel].trim();
            let body_low = body.to_ascii_lowercase();
            let parsed = srx_track::json::JsonValue::parse(body).ok();
            let has_schema_org_ctx = parsed
                .as_ref()
                .and_then(|v| v.get_str("@context"))
                .is_some_and(|ctx| ctx == "https://schema.org");
            if body.is_empty()
                || body.contains('<')
                || body.contains('\u{2028}')
                || body.contains('\u{2029}')
                || !has_schema_org_ctx
                || body_low.contains("javascript:")
                || body_low.contains("vbscript:")
                || body_low.contains("data:text/html")
            {
                return Err(SiteError::SecurityViolation(format!(
                    "{}: invalid application/ld+json payload.",
                    path.display()
                )));
            }
            offset = start + body_start + close_rel + CLOSE.len();
            continue;
        }
        let Some(open_end) = rest_raw.find('>') else {
            return Err(SiteError::SecurityViolation(format!(
                "{}: unclosed <script> open tag.",
                path.display()
            )));
        };
        let open_tag = &rest_raw[..=open_end];
        let open_tag_low = open_tag.to_ascii_lowercase();
        let Some(close_rel) = rest_low[open_end + 1..].find(CLOSE) else {
            return Err(SiteError::SecurityViolation(format!(
                "{}: unclosed <script> tag.",
                path.display()
            )));
        };
        let body = rest_raw[open_end + 1..open_end + 1 + close_rel].trim();
        let valid_src = open_tag
            .split("src=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .is_some_and(|src| {
                if src.contains("://") || src.starts_with("//") || src.contains('#') {
                    return false;
                }
                let (path_part, query_ok) = match src.split_once('?') {
                    Some((p, q)) => (
                        p,
                        q.strip_prefix("v=").is_some_and(|v| {
                            !v.is_empty()
                                && v.len() <= 16
                                && v.bytes().all(|b| b.is_ascii_hexdigit())
                        }),
                    ),
                    None => (src, true),
                };
                query_ok
                    && (path_part == "assets/prefs.js"
                        || path_part == "/assets/prefs.js"
                        || path_part.ends_with("/assets/prefs.js"))
            });
        let valid_sri = open_tag.contains(&format!("integrity=\"{expected_sri}\""));
        let valid_cors = open_tag.contains("crossorigin=\"anonymous\"");
        let no_handlers = !open_tag_low.contains(" on");
        if valid_src && valid_sri && valid_cors && no_handlers && body.is_empty() {
            offset = start + open_end + 1 + close_rel + CLOSE.len();
            continue;
        }
        return Err(SiteError::SecurityViolation(format!(
            "{}: forbidden executable or non-canonical <script> tag detected.",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        check_external_assets, check_inline_event_handlers, check_internal_links,
        check_media_elements, check_pre_ga_html_links, check_pre_ga_markdown_links,
        check_unguarded_sharbh_email, check_zone1_terms, contains_standalone_consumer_srx,
        verify_emitted_svg, verify_flagship_script_tag, verify_website_headers,
        verify_website_headers_all,
    };
    use std::fs;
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
        let missing = "/*\n  script-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Permissions-Policy: camera=()\n";
        assert!(verify_website_headers(missing, false, false, false).is_err());

        let missing_islands = "/*\n  script-src 'self'\n  img-src 'self'\n  media-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), bluetooth=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'self'; font-src 'self'; media-src 'self'\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";
        assert!(verify_website_headers(missing_islands, false, false, false).is_err());

        let valid = "/*\n  script-src 'self'\n  img-src 'self'\n  media-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=(), bluetooth=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'self'; font-src 'self'; media-src 'self'\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/flagship/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";
        assert!(verify_website_headers(valid, false, false, false).is_ok());
        assert!(verify_website_headers(valid, false, true, false).is_err());
        assert!(verify_website_headers(valid, false, false, true).is_err());

        let with_cors = format!(
            "{valid}\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n  Access-Control-Allow-Origin: *\n"
        );
        assert!(verify_website_headers(&with_cors, false, false, false).is_err());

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
    fn website_headers_enforce_flagship_csp_isolation_and_forbid_leaks() {
        let base = "/*\n  script-src 'self'\n  img-src 'self'\n  media-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=(), bluetooth=()\n\n/investors/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'self'; font-src 'self'; media-src 'self'\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/pitch/media/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/flagship/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";
        let csp = "  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";
        let metro_only = format!("{base}\n/learn/play/metro/*\n{csp}");
        let valid_flagship = format!(
            "{metro_only}\n/learn/play/vault/*\n{csp}\n/learn/play/breaker/*\n{csp}\n/learn/play/bastion/*\n{csp}\n/learn/play/pinball/*\n{csp}"
        );

        assert!(verify_website_headers_all(&valid_flagship, false, false, false, true).is_ok());
        assert!(verify_website_headers_all(&metro_only, false, false, false, true).is_err());
        assert!(verify_website_headers_all(&valid_flagship, false, false, false, false).is_err());
        assert!(verify_website_headers_all(&metro_only, false, false, false, false).is_err());

        for bad_tok in [
            "'unsafe-inline'",
            "blob:",
            "data:",
            "X-Frame-Options:",
            "X-Content-Type-Options:",
            "Referrer-Policy:",
        ] {
            let poisoned = format!(
                "{metro_only}  {bad_tok} bad\n\n/learn/play/vault/*\n{csp}\n/learn/play/breaker/*\n{csp}\n/learn/play/bastion/*\n{csp}\n/learn/play/pinball/*\n{csp}"
            );
            assert!(
                verify_website_headers_all(&poisoned, false, false, false, true).is_err(),
                "expected headers verifier to reject '{bad_tok}'"
            );
        }
    }

    #[test]
    fn flagship_script_tag_verifier_enforces_exact_src_wasm_and_sri_bindings() {
        let boot_rel = "assets/flagship/aaaaaaaaaaaa-srx_flagship.js";
        let wasm_rel = "assets/flagship/bbbbbbbbbbbb-srx_flagship.wasm";
        let boot_sri = "sha256-bootok==";
        let wasm_sri = "sha256-wasmok==";

        let metro_ok = format!(
            r#"<script type="module" src="/{boot_rel}" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="1" data-wasm="/{wasm_rel}" data-wasm-sri="{wasm_sri}"></script>"#
        );
        let vault_ok = format!(
            r#"<script type="module" src="/{boot_rel}" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="2" data-wasm="/{wasm_rel}" data-wasm-sri="{wasm_sri}"></script>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/metro/index.html",
                &metro_ok,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/vault/index.html",
                &vault_ok,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let metro_ok_ver = format!(
            r#"<script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="1" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/metro/index.html",
                &metro_ok_ver,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let swapped = format!(
            r#"<script type="module" src="/{wasm_rel}" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="1" data-wasm="/{boot_rel}" data-wasm-sri="{wasm_sri}"></script>"#
        );
        let bad_query = metro_ok.replace(&format!("/{boot_rel}"), &format!("/{boot_rel}?x=1"));
        let wrong_gid = vault_ok.clone();
        let bad_boot_sri = metro_ok.replace(boot_sri, "sha256-bad==");
        let bad_wasm_sri = metro_ok.replace(wasm_sri, "sha256-bad==");
        let inline_body = metro_ok.replace("</script>", "alert(1)</script>");
        let no_module = metro_ok.replace("type=\"module\" ", "");

        for bad in [
            swapped,
            bad_query,
            wrong_gid,
            bad_boot_sri,
            bad_wasm_sri,
            inline_body,
            no_module,
        ] {
            assert!(
                verify_flagship_script_tag(
                    "learn/play/metro/index.html",
                    &bad,
                    Some(boot_rel),
                    Some(boot_sri),
                    Some(wasm_rel),
                    Some(wasm_sri),
                )
                .is_err(),
                "expected flagship script tag verifier to reject: {bad}"
            );
        }
    }

    #[test]
    fn pre_ga_links_zone1_and_entity_email_checks() {
        assert!(
            check_pre_ga_html_links("<a href=\"https://app.sharbh.dev/\">App</a>", "index.html")
                .is_err()
        );
        assert!(
            check_pre_ga_html_links("<a href=\"https://sharbh.shop/\">Shop</a>", "index.html")
                .is_err()
        );
        assert!(
            check_pre_ga_html_links("<p>app.sharbh.dev (Planned)</p>", "roadmap/index.html")
                .is_ok()
        );
        assert!(
            check_pre_ga_markdown_links("llms.txt", "- [App](https://app.sharbh.dev/)").is_err()
        );
        assert!(
            check_pre_ga_html_links("<a href=\"https://hub.sharbh.dev/\">Hub</a>", "index.html")
                .is_ok()
        );
        assert!(
            check_pre_ga_html_links(
                "<a href=\"https://market.sharbh.dev/\">Market</a>",
                "index.html"
            )
            .is_ok()
        );
        assert!(
            check_pre_ga_markdown_links("llms.txt", "- [Hub](https://hub.sharbh.dev/)").is_ok()
        );
        assert!(
            check_pre_ga_markdown_links("llms.txt", "- [Market](https://market.sharbh.dev/)")
                .is_ok()
        );
        assert!(check_zone1_terms("index.html", "Shulini systems").is_err());
        assert!(check_zone1_terms("index.html", "Shulni systems").is_ok());
        assert!(
            check_unguarded_sharbh_email("index.html", "<p>pilots&#64;sharbh.dev</p>").is_err()
        );
        assert!(
            check_unguarded_sharbh_email(
                "index.html",
                "<p><!--email_off-->pilots&#64;sharbh.dev<!--/email_off--></p>"
            )
            .is_ok()
        );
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
    fn emitted_svg_verifier_accepts_clean_svg_and_rejects_active_or_external_content() {
        let p = Path::new("assets/brand/test.svg");
        let clean = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="8" height="8"/></svg>"#;
        assert!(verify_emitted_svg("assets/brand/test.svg", p, clean).is_ok());

        for bad in [
            r#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" onmouseover="alert(1)"></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" onload = "alert(1)"></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><!DOCTYPE svg></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><!ENTITY xxe "x"></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><![CDATA[x]]></svg>"#,
            r#"<?xml-stylesheet href="a.css"?><svg xmlns="http://www.w3.org/2000/svg"></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><a href="vbscript:x">x</a></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="https://example.com/a.png"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="http://example.com/a.png"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/svg+xml;base64,AA=="/></svg>"#,
            r#"<div>not an svg</div>"#,
        ] {
            assert!(
                verify_emitted_svg("assets/brand/test.svg", p, bad).is_err(),
                "expected verify_emitted_svg to reject: {bad}"
            );
        }
    }

    #[test]
    fn internal_link_checker_validates_srcset_candidates() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!(
            "srx-site-srcset-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("assets/brand"))?;
        fs::write(
            dir.join("assets/brand/ok-dark.svg"),
            r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#,
        )?;
        let index = dir.join("index.html");
        fs::write(&index, "<!doctype html><title>Test</title>")?;

        let mut broken = 0usize;
        check_internal_links(
            &dir,
            &index,
            r#"<picture><source srcset="/assets/brand/ok-dark.svg 1x"></picture>"#,
            "/",
            &mut broken,
        )?;
        assert_eq!(broken, 0);

        check_internal_links(
            &dir,
            &index,
            r#"<picture><source srcset="/assets/brand/ok-dark.svg 1x, /assets/brand/missing-light.svg 2x"></picture>"#,
            "/",
            &mut broken,
        )?;
        assert_eq!(broken, 1);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn tier1_script_guard_allows_only_strict_json_ld() {
        let p = Path::new("index.html");
        let ok = r#"<head><script type="application/ld+json">{"@context":"https://schema.org","@type":"SoftwareApplication","name":"Sharbh"}</script></head>"#;
        assert!(super::verify_tier1_no_executable_scripts(p, ok).is_ok());

        for bad in [
            r#"<script>alert(1)</script>"#,
            r#"<script type="module" src="x.js"></script>"#,
            r#"<script type="application/ld+json" src="x.js">{"@context":"https://schema.org"}</script>"#,
            r#"<script type="application/ld+json" onload="x">{"@context":"https://schema.org"}</script>"#,
            r#"<script type="application/ld+json">alert(1)</script>"#,
            r#"<script type="application/ld+json">{"@context":"https://schema.org","a":"</script><script>"}</script>"#,
            r#"<script type="application/ld+json">{"@context":"https://schema.org","u":"javascript:alert(1)"}</script>"#,
            r#"<script type="application/ld+json">{"@context":"https://schema.org"}; alert(1); {}</script>"#,
            r#"<script type="application/ld+json">{"@context":"https://evil.example","note":"https://schema.org"}</script>"#,
            "<script type=\"application/ld+json\">{\"@context\":\"https://schema.org\",\"a\":\"x\u{2028}y\"}</script>",
        ] {
            assert!(
                super::verify_tier1_no_executable_scripts(p, bad).is_err(),
                "must reject: {bad}"
            );
        }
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
