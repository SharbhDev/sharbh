use crate::cli::{BuildMode, SiteTarget};
use crate::error::SiteError;
use crate::theme::sha256_sri;
use flate2::Compression;
use flate2::GzBuilder;
use srx_docgen::check::check_public_jargon_text;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;

pub const TOOLS_GZIP_HARD_CAP: usize = 153_600;
pub const PAGE_GZIP_SOFT_WARN: usize = 61_440;
pub const PAGE_GZIP_HARD_CAP: usize = 153_600;
pub const LANDSCAPE_GZIP_HARD_CAP: usize = 204_800;
pub const INDEX_RAW_HARD_CAP: usize = 131_072;
pub const SITE_CSS_GZIP_HARD_CAP: usize = 20_480;
pub const FEATURES_CSS_GZIP_HARD_CAP: usize = 4_096;
pub const NX_CSS_GZIP_HARD_CAP: usize = 10_240;
pub const EXPECTED_NX_CSS_SHA256: &str =
    "fc5e985af06b58bd106e1c1dae69be2fa21e416f4a43561c60dc3d766fb47478";
pub const ARCADE_WASM_GZIP_HARD_CAP: usize = 512_000;
pub const ARCADE_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;
pub const ISLAND_WASM_GZIP_HARD_CAP: usize = 122_880;
pub const ISLAND_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;
pub const FLAGSHIP_WASM_GZIP_HARD_CAP: usize = 512_000;
pub const FLAGSHIP_BOOT_JS_GZIP_HARD_CAP: usize = 12_288;
pub const FLAGSHIP_CSS_GZIP_HARD_CAP: usize = 16_384;
pub const REPLAY_JS_GZIP_HARD_CAP: usize = 8_192;
pub const GH_PAGES_MAX_BYTES: u64 = 32 * 1024 * 1024;
pub const GH_PAGES_FULL_MAX_BYTES: u64 = 96 * 1024 * 1024;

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
    pub features_page_gzip_bytes: usize,
    pub tier1_js_bytes: u64,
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
        island_js_rels,
        island_wasm_rels,
        flagship_js_rels,
        flagship_wasm_rels,
        font_bytes,
        total_bytes,
        html_files,
        svg_files,
    } = acc;

    let tier1_js_bytes: u64 = 0;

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
        let boot_bytes = crate::read_regular_bytes_capped(
            &out_dir.join(boot_rel),
            crate::MAX_SITE_BINARY_FILE_BYTES,
        )?;
        let wasm_bytes = crate::read_regular_bytes_capped(
            &out_dir.join(wasm_rel),
            crate::MAX_SITE_BINARY_FILE_BYTES,
        )?;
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
        let boot_bytes = crate::read_regular_bytes_capped(
            &out_dir.join(boot_rel),
            crate::MAX_SITE_BINARY_FILE_BYTES,
        )?;
        let wasm_bytes = crate::read_regular_bytes_capped(
            &out_dir.join(wasm_rel),
            crate::MAX_SITE_BINARY_FILE_BYTES,
        )?;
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
        let bytes =
            crate::read_regular_bytes_capped(&replay_path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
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
            let bytes =
                crate::read_regular_bytes_capped(&boot_path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
            arcade_boot_gzip = deterministic_gzip_len(&bytes)?;
            if arcade_boot_gzip > ARCADE_BOOT_JS_GZIP_HARD_CAP {
                return Err(SiteError::BudgetExceeded(format!(
                    "assets/arcade/boot.js gzip {arcade_boot_gzip} B exceeds {ARCADE_BOOT_JS_GZIP_HARD_CAP} B cap."
                )));
            }
            expected_boot_sri = Some(sha256_sri(&bytes));
        }
        if wasm_path.is_file() {
            let bytes =
                crate::read_regular_bytes_capped(&wasm_path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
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
                BuildMode::Slim => (GH_PAGES_MAX_BYTES, 32),
                BuildMode::Full => (GH_PAGES_FULL_MAX_BYTES, 96),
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
            let headers =
                crate::read_regular_utf8_capped(&headers_path, crate::MAX_SITE_TEXT_FILE_BYTES)?;
            verify_website_headers_all(
                &headers,
                allow_arcade,
                allow_replay,
                allow_island,
                allow_flagship,
            )?;
        }
    }

    // Fail on duplicate @keyframes declarations across all emitted top-level CSS,
    // verify CSS url(...) references, and enforce per-file gzip budgets.
    let assets_dir = out_dir.join("assets");
    if assets_dir.is_dir() {
        let mut css_entries: Vec<_> = fs::read_dir(&assets_dir)?.filter_map(Result::ok).collect();
        css_entries.sort_by_key(|e| e.file_name());
        let mut seen_keyframes: HashSet<String> = HashSet::new();
        let mut nx_count = 0usize;
        for entry in css_entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let css_path = entry.path();
            let Some(file_name) = css_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !file_name.ends_with(".css") {
                continue;
            }
            if file_name == "nx.css" {
                return Err(SiteError::SecurityViolation(
                    "Unhashed assets/nx.css is forbidden; emit locked assets/nx.<sha12>.css."
                        .to_owned(),
                ));
            }
            let css = crate::read_regular_utf8_capped(&css_path, crate::MAX_SITE_TEXT_FILE_BYTES)?;
            check_duplicate_keyframes_into(&css_path, &css, &mut seen_keyframes)?;
            check_css_urls(out_dir, &css_path, &css)?;
            let stem = crate::theme::css_logical_stem(file_name);
            if stem == "themes" {
                return Err(SiteError::SecurityViolation(format!(
                    "assets/{file_name} is forbidden; community themes.<sha12>.css was removed in editorial-v2."
                )));
            }
            if stem == "site" {
                check_no_legacy_selectors_css(&css_path, &css)?;
                check_editorial_site_css(&css_path, &css)?;
                let gz_len = deterministic_gzip_len(css.as_bytes())?;
                if gz_len > SITE_CSS_GZIP_HARD_CAP {
                    return Err(SiteError::BudgetExceeded(format!(
                        "assets/{file_name} gzip size {gz_len} B exceeds {SITE_CSS_GZIP_HARD_CAP} B cap."
                    )));
                }
            }
            if stem == "features" {
                let gz_len = deterministic_gzip_len(css.as_bytes())?;
                if gz_len > FEATURES_CSS_GZIP_HARD_CAP {
                    return Err(SiteError::BudgetExceeded(format!(
                        "assets/{file_name} gzip size {gz_len} B exceeds {FEATURES_CSS_GZIP_HARD_CAP} B cap."
                    )));
                }
            }
            if stem == "nx" {
                nx_count += 1;
                let digest = srx_research::sha256::sha256_hex(css.as_bytes());
                let expected_name = format!("nx.{}.css", &digest[..12]);
                if file_name != expected_name {
                    return Err(SiteError::SecurityViolation(format!(
                        "assets/{file_name} hash mismatch: expected '{expected_name}'."
                    )));
                }
                if digest != EXPECTED_NX_CSS_SHA256 {
                    return Err(SiteError::SecurityViolation(format!(
                        "assets/{file_name} SHA-256 mismatch: expected '{EXPECTED_NX_CSS_SHA256}', got '{digest}'."
                    )));
                }
                let gz_len = deterministic_gzip_len(css.as_bytes())?;
                if gz_len > NX_CSS_GZIP_HARD_CAP {
                    return Err(SiteError::BudgetExceeded(format!(
                        "assets/{file_name} gzip size {gz_len} B exceeds {NX_CSS_GZIP_HARD_CAP} B cap."
                    )));
                }
            }
            if stem == "flagship" {
                let gz_len = deterministic_gzip_len(css.as_bytes())?;
                if gz_len > FLAGSHIP_CSS_GZIP_HARD_CAP {
                    return Err(SiteError::BudgetExceeded(format!(
                        "assets/{file_name} gzip size {gz_len} B exceeds {FLAGSHIP_CSS_GZIP_HARD_CAP} B cap."
                    )));
                }
            }
        }
        if nx_count != 1 {
            return Err(SiteError::SecurityViolation(format!(
                "Expected exactly 1 locked assets/nx.<sha12>.css, found {nx_count}."
            )));
        }
    }

    for svg_path in &svg_files {
        let rel_out = svg_path
            .strip_prefix(out_dir)
            .unwrap_or(svg_path)
            .to_string_lossy()
            .replace('\\', "/");
        let svg_text = crate::read_regular_utf8_capped(svg_path, crate::MAX_SITE_TEXT_FILE_BYTES)
            .map_err(|e| {
            SiteError::SecurityViolation(format!(
                "{rel_out}: cannot read emitted SVG as UTF-8: {e}"
            ))
        })?;
        check_no_legacy_org_urls(&rel_out, &svg_text)?;
        verify_emitted_svg(&rel_out, svg_path, &svg_text)?;
    }

    // Fail-closed legacy GitHub org URL scan on emitted .xml and .txt artifacts.
    check_legacy_org_in_text_files(out_dir, out_dir)?;

    let mut broken = 0usize;
    let redirect_sources = load_redirect_sources(out_dir)?;
    let mut seen_titles: HashMap<String, String> = HashMap::new();
    for path in &html_files {
        let bytes = crate::read_regular_bytes_capped(path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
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
        check_no_legacy_org_urls_html(&rel_out, &html)?;
        check_no_legacy_selectors_html(&rel_out, &html)?;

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
                || rel_out == "learn/play/pinball/index.html"
                || rel_out == "learn/play/drift/index.html"
                || rel_out == "learn/play/vanguard/index.html"
                || rel_out == "learn/play/green/index.html"
                || rel_out == "learn/play/billiards/index.html"
                || rel_out == "learn/play/bowling/index.html"
                || rel_out == "learn/play/hockey/index.html"
                || rel_out == "learn/play/stack/index.html"
                || rel_out == "learn/play/maze/index.html"
                || rel_out == "learn/play/cycle/index.html"
                || rel_out == "learn/play/roll/index.html"
                || rel_out == "learn/play/cross/index.html"
                || rel_out == "learn/play/tank/index.html"
                || rel_out == "learn/play/hop/index.html"
                || rel_out == "learn/play/invade/index.html"
                || rel_out == "learn/play/bomber/index.html"
                || rel_out == "learn/play/meteor/index.html"
                || rel_out == "learn/play/missile/index.html"
                || rel_out == "learn/play/lander/index.html"
                || rel_out == "learn/play/viper/index.html"
                || rel_out == "learn/play/vortex/index.html"
                || rel_out == "learn/play/dig/index.html"
                || rel_out == "learn/play/defend/index.html"
                || rel_out == "learn/play/joust/index.html"
                || rel_out == "learn/play/climb/index.html"
                || rel_out == "learn/play/blitz/index.html"
                || rel_out == "learn/play/slice/index.html"
                || rel_out == "learn/play/burst/index.html"
                || rel_out == "learn/play/dash/index.html"
                || rel_out == "learn/play/slide/index.html"
                || rel_out == "learn/play/vial/index.html"
                || rel_out == "learn/play/raid/index.html"
                || rel_out == "learn/play/lode/index.html"
                || rel_out == "learn/play/rover/index.html"
                || rel_out == "learn/play/heli/index.html"
                || rel_out == "learn/play/lift/index.html"
                || rel_out == "learn/play/dive/index.html"
                || rel_out == "learn/play/dome/index.html"
                || rel_out == "learn/play/fort/index.html"
                || rel_out == "learn/play/disc/index.html"
                || rel_out == "learn/play/chef/index.html"
                || rel_out == "learn/play/serve/index.html"
                || rel_out == "learn/play/rally/index.html"
                || rel_out == "learn/play/pipe/index.html"
                || rel_out == "learn/play/sweep/index.html"
                || rel_out == "learn/play/push/index.html"
                || rel_out == "learn/play/flip/index.html"
                || rel_out == "learn/play/lock/index.html"
                || rel_out == "learn/play/beam/index.html"
                || rel_out == "learn/play/sort/index.html"
                || rel_out == "learn/play/peg/index.html"
                || rel_out == "learn/play/pair/index.html")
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
        check_redirect_source_links(&rel_out, &html, base_path, &redirect_sources)?;

        if rel_out == "index.html" && bytes.len() > INDEX_RAW_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "index.html raw size {} B exceeds {INDEX_RAW_HARD_CAP} B cap.",
                bytes.len()
            )));
        }
        let gz_len = deterministic_gzip_len(&bytes)?;
        if rel_out == "reference/index.html" && gz_len > 61_440 {
            return Err(SiteError::BudgetExceeded(format!(
                "{rel_out} gzip size {gz_len} B exceeds 61440 B (60 KiB) cap."
            )));
        }
        if rel_out == "docs/search/index.html" && gz_len > 122_880 {
            return Err(SiteError::BudgetExceeded(format!(
                "{rel_out} gzip size {gz_len} B exceeds 122880 B (120 KiB) cap."
            )));
        }
        let page_hard_cap = if matches!(
            rel_out.as_str(),
            "docs/guides/landscape/index.html" | "guides/landscape/index.html"
        ) {
            LANDSCAPE_GZIP_HARD_CAP
        } else {
            PAGE_GZIP_HARD_CAP
        };
        if gz_len > PAGE_GZIP_SOFT_WARN && gz_len <= page_hard_cap {
            eprintln!(
                "WARN: {rel_out} gzip size {gz_len} B exceeds soft target {PAGE_GZIP_SOFT_WARN} B."
            );
        }
        if gz_len > page_hard_cap {
            return Err(SiteError::BudgetExceeded(format!(
                "{rel_out} gzip size {gz_len} B exceeds {page_hard_cap} B cap."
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
            || (rel_out.starts_with("features/")
                && (target == SiteTarget::GhPages || rel_out != "features/index.html"))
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
    verify_favicons(out_dir)?;
    verify_corpus_propagation(repo_root, out_dir, target)?;

    if target == SiteTarget::Website {
        let narrative_path = repo_root.join("brand/narrative.yaml");
        if narrative_path.is_file() {
            let raw =
                crate::read_regular_utf8_capped(&narrative_path, crate::MAX_SITE_TEXT_FILE_BYTES)?;
            let nar = srx_docgen::narrative::parse_narrative_yaml(&raw).map_err(|e| {
                SiteError::InvalidManifest(format!("Invalid brand/narrative.yaml: {e:?}"))
            })?;
            {
                let index_html = crate::read_regular_utf8_capped(
                    &out_dir.join("index.html"),
                    crate::MAX_SITE_TEXT_FILE_BYTES,
                )?;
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
                    let llms = crate::read_regular_utf8_capped(
                        &llms_path,
                        crate::MAX_SITE_TEXT_FILE_BYTES,
                    )?;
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
                check_front_door_internal_ids("index.html", &strip_style_and_svg(&index_html))?;
                let features_path = out_dir.join("features/index.html");
                match fs::symlink_metadata(&features_path) {
                    Ok(_) => {
                        let features_html = crate::read_regular_utf8_capped(
                            &features_path,
                            crate::MAX_SITE_TEXT_FILE_BYTES,
                        )?;
                        let features_visible = strip_style_and_svg(&features_html);
                        check_zone1_terms("features/index.html", &features_visible)?;
                        check_front_door_internal_ids("features/index.html", &features_visible)?;
                        check_no_legacy_org_urls("features/index.html", &features_html)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(SiteError::Io(e)),
                }
            }
        }
    }
    check_editorial_home_and_marks(out_dir)?;

    let tools_path = out_dir.join("tools/index.html");
    let tools_gzip = if tools_path.is_file() {
        let bytes =
            crate::read_regular_bytes_capped(&tools_path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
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
    let features_path = out_dir.join("features/index.html");
    let features_gzip = if features_path.is_file() {
        let bytes =
            crate::read_regular_bytes_capped(&features_path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
        let html = std::str::from_utf8(&bytes).map_err(|e| {
            SiteError::InvalidManifest(format!("features/index.html is not valid UTF-8: {e}"))
        })?;
        let has_features_css_link = html.lines().any(|line| {
            line.contains("<link rel=\"stylesheet\"") && line.contains("/assets/features.")
        });
        if html.contains("class=\"feat-wrap\"") && !has_features_css_link {
            return Err(SiteError::InvalidManifest(
                "features/index.html renders .feat-wrap without linking a hashed /assets/features.<sha12>.css stylesheet."
                    .to_owned(),
            ));
        }
        let gz = deterministic_gzip_len(&bytes)?;
        if gz > PAGE_GZIP_SOFT_WARN {
            eprintln!(
                "WARN: /features/index.html gzip size {gz} B exceeds soft target {PAGE_GZIP_SOFT_WARN} B."
            );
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
        features_page_gzip_bytes: features_gzip,
        tier1_js_bytes,
        total_bytes,
        broken_link_count: broken,
    })
}

const OG_CARD_HARD_CAP: usize = 65_536;

fn check_editorial_site_css(css_path: &Path, css: &str) -> Result<(), SiteError> {
    for banned in [
        "Sharbh Mono Nerd Font",
        "Sharbh Nerd Font",
        "backdrop-filter",
        "foundry-hero.jpg",
    ] {
        if css.contains(banned) {
            return Err(SiteError::SecurityViolation(format!(
                "{} contains banned editorial Tier-1 token '{banned}'.",
                css_path.display()
            )));
        }
    }
    for decl in css.split(';') {
        if let Some((_, val)) = decl.split_once(':') {
            let trimmed = decl.trim_start();
            if (trimmed.contains("--srx-font-sans") || trimmed.contains("--srx-font-mono"))
                && val
                    .replace("sans-serif", "")
                    .to_ascii_lowercase()
                    .contains("serif")
            {
                return Err(SiteError::SecurityViolation(format!(
                    "{} sets serif font family on Tier-1 token: {}",
                    css_path.display(),
                    trimmed
                )));
            }
        }
    }
    Ok(())
}

fn extract_svg_attr<'a>(open_tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = open_tag.find(&needle)? + needle.len();
    let rest = &open_tag[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn check_editorial_home_and_marks(out_dir: &Path) -> Result<(), SiteError> {
    let index_path = out_dir.join("index.html");
    if !index_path.is_file() {
        return Ok(());
    }
    let html = crate::read_regular_utf8_capped(&index_path, crate::MAX_SITE_TEXT_FILE_BYTES)?;
    if !html.contains("class=\"site-header\"") {
        return Ok(());
    }
    let band_count = html.matches("<section class=\"home-band\"").count()
        + html
            .matches("<section id=\"verify-locally\" class=\"home-band\"")
            .count();
    if !(5..=6).contains(&band_count) {
        return Err(SiteError::InvalidManifest(format!(
            "index.html must contain 5..=6 editorial home bands, found {band_count}."
        )));
    }
    for required in [
        "appearance-popover",
        "id=\"morph-auto\" checked",
        "id=\"density-normal\" checked",
        "id=\"theme-auto\" checked",
        "class=\"ed-stage\"",
    ] {
        if !html.contains(required) {
            return Err(SiteError::InvalidManifest(format!(
                "index.html is missing required editorial-v3 marker '{required}'."
            )));
        }
    }
    for banned in [
        "foundry-hero.jpg",
        "icon.jpg",
        "gradient-text",
        "nx-stepper",
        "nx-compare",
        "nx-gauges",
        "forge-beam",
        "themes.",
        "assets/interactive.",
    ] {
        if html.contains(banned) {
            return Err(SiteError::SecurityViolation(format!(
                "index.html contains banned legacy token '{banned}'."
            )));
        }
    }
    let mut cursor = html.as_str();
    while let Some(pos) = cursor.find("<svg") {
        let after = &cursor[pos..];
        let Some(end_svg) = after.find("</svg>") else {
            return Err(SiteError::InvalidManifest(
                "index.html contains unclosed <svg> tag.".to_owned(),
            ));
        };
        let svg_block = &after[..end_svg + 6];
        if svg_block.len() > 8_192 {
            return Err(SiteError::BudgetExceeded(format!(
                "index.html inline <svg> is {} B (> 8192 B cap).",
                svg_block.len()
            )));
        }
        if svg_block.contains("style=\"") {
            return Err(SiteError::SecurityViolation(
                "index.html inline <svg> must not contain inline style=\"\".".to_owned(),
            ));
        }
        let open_end = svg_block.find('>').unwrap_or(svg_block.len());
        let open_tag = &svg_block[..open_end];
        let aria_hidden = open_tag.contains("aria-hidden=\"true\"");
        if !aria_hidden
            && (!open_tag.contains("role=\"img\"") || !open_tag.contains("aria-label=\""))
        {
            return Err(SiteError::InvalidManifest(format!(
                "index.html non-decorative inline <svg> missing role=\"img\" or aria-label: {open_tag}"
            )));
        }
        cursor = &after[end_svg + 6..];
    }
    let dark_mark = out_dir.join("assets/print/mark-dark.svg");
    let light_mark = out_dir.join("assets/print/mark-light.svg");
    if dark_mark.is_file() && light_mark.is_file() {
        let dark_svg =
            crate::read_regular_utf8_capped(&dark_mark, crate::MAX_SITE_TEXT_FILE_BYTES)?;
        let light_svg =
            crate::read_regular_utf8_capped(&light_mark, crate::MAX_SITE_TEXT_FILE_BYTES)?;
        let dark_vb = extract_svg_attr(&dark_svg, "viewBox");
        let light_vb = extract_svg_attr(&light_svg, "viewBox");
        if dark_vb.is_none() || dark_vb != light_vb {
            return Err(SiteError::InvalidManifest(format!(
                "print mark viewBox mismatch: dark={dark_vb:?}, light={light_vb:?}."
            )));
        }
    }
    Ok(())
}
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn verify_route_og_cards(out_dir: &Path, target: SiteTarget) -> Result<(), SiteError> {
    let og_dir = out_dir.join("assets/og");
    if target == SiteTarget::Website {
        for name in ["studio.png", "tools.png", "docs.png"] {
            let p = og_dir.join(name);
            if !p.is_file() {
                return Err(SiteError::InvalidManifest(format!(
                    "Missing required route OG card 'assets/og/{name}'."
                )));
            }
        }
    }
    match fs::symlink_metadata(&og_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if target == SiteTarget::Website {
                return Err(SiteError::InvalidManifest(
                    "Missing required route OG directory 'assets/og'.".to_owned(),
                ));
            }
            return Ok(());
        }
        Err(e) => return Err(SiteError::Io(e)),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SiteError::SecurityViolation(format!(
                "OG card directory '{}' must not be a symlink.",
                og_dir.display()
            )));
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(SiteError::SecurityViolation(format!(
                "OG card directory '{}' must be a regular directory.",
                og_dir.display()
            )));
        }
        Ok(_) => {}
    }
    for entry in fs::read_dir(&og_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("png") {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(SiteError::SecurityViolation(format!(
                "OG card '{}' must not be a symlink.",
                path.display()
            )));
        }
        if !ft.is_file() {
            continue;
        }
        let bytes = crate::read_regular_bytes_capped(&path, OG_CARD_HARD_CAP as u64)?;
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

fn verify_favicons(out_dir: &Path) -> Result<(), SiteError> {
    let cap = crate::contain_og::FAVICON_HARD_CAP;
    for rel in [
        "favicon.ico",
        "assets/favicon-32x32.png",
        "assets/apple-touch-icon.png",
    ] {
        let path = out_dir.join(rel);
        let meta = fs::symlink_metadata(&path).map_err(|_| {
            SiteError::InvalidManifest(format!("Missing required favicon artifact '{rel}'."))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SiteError::SecurityViolation(format!(
                "Favicon '{rel}' must be a regular non-symlink file."
            )));
        }
        let bytes = crate::read_regular_bytes_capped(&path, cap as u64)?;
        if bytes.is_empty() || bytes.len() > cap {
            return Err(SiteError::BudgetExceeded(format!(
                "Favicon '{rel}' size {} B out of range (1..={cap} B).",
                bytes.len()
            )));
        }
        if rel.ends_with(".ico") {
            if bytes.len() <= 22
                || bytes[..8] != [0, 0, 1, 0, 1, 0, 32, 32]
                || !bytes[22..].starts_with(PNG_MAGIC)
            {
                return Err(SiteError::InvalidManifest(format!(
                    "Favicon '{rel}' missing valid PNG-in-ICO header."
                )));
            }
        } else if !bytes.starts_with(PNG_MAGIC) {
            return Err(SiteError::InvalidManifest(format!(
                "Favicon '{rel}' does not start with valid PNG signature."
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

pub const MAX_CLOUDFLARE_HEADER_RULES: usize = 100;

fn verify_website_headers_all(
    headers: &str,
    allow_arcade: bool,
    allow_replay: bool,
    allow_island: bool,
    allow_flagship: bool,
) -> Result<(), SiteError> {
    let mut sections: HashMap<String, String> = HashMap::new();
    let mut current_key = String::new();
    let mut rule_count = 0usize;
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
            rule_count += 1;
            body.push_str(raw.trim());
            body.push('\n');
        }
    }
    if rule_count > MAX_CLOUDFLARE_HEADER_RULES {
        return Err(SiteError::SecurityViolation(format!(
            "_headers has {rule_count} rules, exceeding Cloudflare Pages {MAX_CLOUDFLARE_HEADER_RULES}-rule limit."
        )));
    }

    let root = sections.get("/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/*' global section.".to_owned())
    })?;
    for required in [
        "script-src 'none'",
        "img-src 'self'",
        "media-src 'none'",
        "font-src 'self'",
        "frame-ancestors 'none'",
        "form-action 'none'",
        "Cache-Control: no-cache, must-revalidate",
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
    for forbidden in [
        "script-src 'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'wasm-unsafe-eval'",
    ] {
        if root.contains(forbidden) {
            return Err(SiteError::SecurityViolation(format!(
                "_headers '/*' must not contain '{forbidden}'."
            )));
        }
    }
    let fonts_cache = sections.get("/assets/fonts/*").ok_or_else(|| {
        SiteError::SecurityViolation("_headers missing '/assets/fonts/*' section.".to_owned())
    })?;
    if !fonts_cache.contains("! Cache-Control") || !fonts_cache.contains("immutable") {
        return Err(SiteError::SecurityViolation(
            "_headers '/assets/fonts/*' must detach Cache-Control and set immutable.".to_owned(),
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
    let play_game_pat = "/learn/play/:game/*";
    if allow_arcade || allow_flagship {
        for key in sections.keys() {
            if key.starts_with("/learn/play") && key != play_game_pat {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers must consolidate game CSP under '{play_game_pat}', found '{key}'."
                )));
            }
        }
        let sec = sections.get(play_game_pat).ok_or_else(|| {
            SiteError::SecurityViolation(format!("_headers missing '{play_game_pat}' section."))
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
                    "_headers '{play_game_pat}' missing '{req}'."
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
                    "_headers '{play_game_pat}' must not contain '{forbidden}'."
                )));
            }
        }
    } else {
        for key in sections.keys() {
            if key.starts_with("/learn/play") {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers must not expose '{key}' when arcade and flagship are disabled."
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

fn verify_flagship_script_tag(
    rel_out: &str,
    html: &str,
    boot_rel: Option<&str>,
    boot_sri: Option<&str>,
    wasm_rel: Option<&str>,
    wasm_sri: Option<&str>,
) -> Result<(), SiteError> {
    let cleaned = strip_and_verify_json_ld(Path::new(rel_out), html)?;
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
    let want_gid = if rel_out.contains("/pair/") {
        "data-game-id=\"56\""
    } else if rel_out.contains("/peg/") {
        "data-game-id=\"55\""
    } else if rel_out.contains("/sort/") {
        "data-game-id=\"54\""
    } else if rel_out.contains("/beam/") {
        "data-game-id=\"53\""
    } else if rel_out.contains("/lock/") {
        "data-game-id=\"52\""
    } else if rel_out.contains("/flip/") {
        "data-game-id=\"51\""
    } else if rel_out.contains("/push/") {
        "data-game-id=\"50\""
    } else if rel_out.contains("/sweep/") {
        "data-game-id=\"49\""
    } else if rel_out.contains("/pipe/") {
        "data-game-id=\"48\""
    } else if rel_out.contains("/rally/") {
        "data-game-id=\"47\""
    } else if rel_out.contains("/serve/") {
        "data-game-id=\"46\""
    } else if rel_out.contains("/chef/") {
        "data-game-id=\"45\""
    } else if rel_out.contains("/disc/") {
        "data-game-id=\"44\""
    } else if rel_out.contains("/fort/") {
        "data-game-id=\"43\""
    } else if rel_out.contains("/dome/") {
        "data-game-id=\"42\""
    } else if rel_out.contains("/dive/") {
        "data-game-id=\"41\""
    } else if rel_out.contains("/lift/") {
        "data-game-id=\"40\""
    } else if rel_out.contains("/heli/") {
        "data-game-id=\"39\""
    } else if rel_out.contains("/rover/") {
        "data-game-id=\"38\""
    } else if rel_out.contains("/lode/") {
        "data-game-id=\"37\""
    } else if rel_out.contains("/raid/") {
        "data-game-id=\"36\""
    } else if rel_out.contains("/vial/") {
        "data-game-id=\"35\""
    } else if rel_out.contains("/slide/") {
        "data-game-id=\"34\""
    } else if rel_out.contains("/dash/") {
        "data-game-id=\"33\""
    } else if rel_out.contains("/burst/") {
        "data-game-id=\"32\""
    } else if rel_out.contains("/slice/") {
        "data-game-id=\"31\""
    } else if rel_out.contains("/blitz/") {
        "data-game-id=\"30\""
    } else if rel_out.contains("/climb/") {
        "data-game-id=\"29\""
    } else if rel_out.contains("/joust/") {
        "data-game-id=\"28\""
    } else if rel_out.contains("/defend/") {
        "data-game-id=\"27\""
    } else if rel_out.contains("/dig/") {
        "data-game-id=\"26\""
    } else if rel_out.contains("/vortex/") {
        "data-game-id=\"25\""
    } else if rel_out.contains("/viper/") {
        "data-game-id=\"24\""
    } else if rel_out.contains("/lander/") {
        "data-game-id=\"23\""
    } else if rel_out.contains("/missile/") {
        "data-game-id=\"22\""
    } else if rel_out.contains("/meteor/") {
        "data-game-id=\"21\""
    } else if rel_out.contains("/bomber/") {
        "data-game-id=\"20\""
    } else if rel_out.contains("/invade/") {
        "data-game-id=\"19\""
    } else if rel_out.contains("/hop/") {
        "data-game-id=\"18\""
    } else if rel_out.contains("/tank/") {
        "data-game-id=\"17\""
    } else if rel_out.contains("/cross/") {
        "data-game-id=\"16\""
    } else if rel_out.contains("/roll/") {
        "data-game-id=\"15\""
    } else if rel_out.contains("/cycle/") {
        "data-game-id=\"14\""
    } else if rel_out.contains("/maze/") {
        "data-game-id=\"13\""
    } else if rel_out.contains("/stack/") {
        "data-game-id=\"12\""
    } else if rel_out.contains("/hockey/") {
        "data-game-id=\"11\""
    } else if rel_out.contains("/bowling/") {
        "data-game-id=\"10\""
    } else if rel_out.contains("/billiards/") {
        "data-game-id=\"9\""
    } else if rel_out.contains("/green/") {
        "data-game-id=\"8\""
    } else if rel_out.contains("/vanguard/") {
        "data-game-id=\"7\""
    } else if rel_out.contains("/drift/") {
        "data-game-id=\"6\""
    } else if rel_out.contains("/pinball/") {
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
    let cleaned = strip_and_verify_json_ld(Path::new(rel_out), html)?;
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
    let cleaned = strip_and_verify_json_ld(Path::new(rel_out), html)?;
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
    let cleaned = strip_and_verify_json_ld(Path::new(rel_out), html)?;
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

const MAX_WALK_DEPTH: usize = 64;

fn walk_out(root: &Path, dir: &Path, depth: usize, acc: &mut WalkAcc) -> Result<(), SiteError> {
    if depth > MAX_WALK_DEPTH {
        return Err(SiteError::BudgetExceeded(format!(
            "Output walk depth {depth} exceeds limit {MAX_WALK_DEPTH}."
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
            if in_fonts {
                if path.extension().and_then(|e| e.to_str()) != Some("woff") {
                    return Err(SiteError::SecurityViolation(format!(
                        "{rel}: only .woff files are allowed under assets/fonts/."
                    )));
                }
                let head =
                    crate::read_regular_bytes_capped(&path, crate::MAX_SITE_BINARY_FILE_BYTES)?;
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

    let scenarios_dir = repo_root.join("tools/srx-site/scenarios");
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

fn load_redirect_sources(out_dir: &Path) -> Result<Vec<(String, bool)>, SiteError> {
    let path = out_dir.join("_redirects");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let body = crate::read_regular_utf8_capped(&path, crate::MAX_SITE_TEXT_FILE_BYTES)?;
    let mut out = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3 && parts[2] == "301" {
            let src = parts[0];
            if let Some(prefix) = src.strip_suffix('*') {
                out.push((prefix.to_owned(), true));
            } else {
                out.push((src.to_owned(), false));
            }
        }
    }
    Ok(out)
}

fn check_redirect_source_links(
    rel_out: &str,
    html: &str,
    base_path: &str,
    redirect_sources: &[(String, bool)],
) -> Result<(), SiteError> {
    if redirect_sources.is_empty() {
        return Ok(());
    }
    let bp = base_path.trim_end_matches('/');
    let mut rest = html;
    while let Some(pos) = rest.find("href=\"") {
        let after = &rest[pos + 6..];
        let Some(end) = after.find('"') else { break };
        let raw = &after[..end];
        rest = &after[end + 1..];
        if !raw.starts_with('/') || raw.starts_with("//") {
            continue;
        }
        let path_only = raw.split(['#', '?']).next().unwrap_or(raw);
        let clean = if bp.is_empty() {
            path_only
        } else {
            path_only.strip_prefix(bp).unwrap_or(path_only)
        };
        for (src, is_prefix) in redirect_sources {
            let hit = if *is_prefix {
                clean.starts_with(src.as_str())
            } else {
                clean == src.as_str()
            };
            if hit {
                return Err(SiteError::InvalidManifest(format!(
                    "{rel_out}: internal link '{raw}' points to 301 redirect source '{src}'."
                )));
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

fn check_duplicate_keyframes_into(
    path: &Path,
    css: &str,
    seen: &mut HashSet<String>,
) -> Result<(), SiteError> {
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

fn check_front_door_internal_ids(rel_out: &str, text: &str) -> Result<(), SiteError> {
    if let Some(tok) = srx_docgen::features::find_front_door_internal_id(text) {
        return Err(SiteError::SecurityViolation(format!(
            "{rel_out} contains internal identifier '{tok}' in visible front-door text."
        )));
    }
    Ok(())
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

fn contains_css_selector_token(css: &str, selector: &str) -> bool {
    let bytes = css.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = css[offset..].find(selector) {
        let start = offset + rel;
        let end = start + selector.len();
        let next_is_ident = bytes
            .get(end)
            .is_some_and(|b| matches!(b, b'-' | b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'));
        if !next_is_ident {
            return true;
        }
        offset = end;
    }
    false
}

fn check_no_legacy_selectors_css(css_path: &Path, css: &str) -> Result<(), SiteError> {
    for legacy in [
        ".btn--primary",
        ".ade-stage",
        ".ade-topbar",
        ".ade-tabs",
        ".ade-tab",
        ".ade-panes",
        ".ade-pane",
        ".ade-dots",
        ".ade-dot",
        ".ade-maturity",
        ".stage-frame",
        ".cli-strip-lbl",
        ".cli-label",
        ".morph-popover",
        ".density-popover",
        ".morph-trigger",
        ".density-trigger",
    ] {
        if contains_css_selector_token(css, legacy) {
            return Err(SiteError::SecurityViolation(format!(
                "{}: dangling legacy selector '{legacy}' detected.",
                css_path.display()
            )));
        }
    }
    Ok(())
}

fn check_no_legacy_selectors_html(rel_out: &str, html: &str) -> Result<(), SiteError> {
    for legacy in [
        "id=\"main\"",
        "href=\"#main\"",
        "class=\"btn--primary\"",
        "class=\"btn btn--primary\"",
        "class=\"ade-stage\"",
        "class=\"ade-topbar\"",
        "class=\"ade-tab\"",
        "class=\"ade-tabs\"",
        "class=\"ade-panes\"",
        "class=\"ade-pane",
        "class=\"ade-dots\"",
        "class=\"ade-dot",
        "class=\"stage-frame\"",
        "class=\"cli-strip-lbl\"",
        "class=\"cli-label\"",
        "id=\"morph-popover\"",
        "id=\"density-popover\"",
        "id=\"pal-popover\"",
    ] {
        if html.contains(legacy) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: dangling legacy selector/id '{legacy}' detected."
            )));
        }
    }
    Ok(())
}

fn check_no_legacy_org_urls(rel_out: &str, content: &str) -> Result<(), SiteError> {
    let lower = content.to_ascii_lowercase();
    for legacy in ["sharbhdev.github.io", "github.com/sharbhdev"] {
        if lower.contains(legacy) {
            return Err(SiteError::SecurityViolation(format!(
                "{rel_out}: forbidden legacy org URL '{legacy}' detected."
            )));
        }
    }
    Ok(())
}

/// Fail-closed check for legacy org URLs across emitted HTML chrome, canonical/og:url/JSON-LD,
/// and homepage (Markdown-derived doc titles/descriptions and immutable ADR/dossier bodies
/// are handled separately so historical records stay intact).
fn check_no_legacy_org_urls_html(rel_out: &str, html: &str) -> Result<(), SiteError> {
    if rel_out == "index.html" {
        return check_no_legacy_org_urls(rel_out, html);
    }
    let is_doc_page = [
        "docs/",
        "tools/",
        "audit/",
        "adr/",
        "specs/",
        "features/",
        "research/",
        "principles/",
        "guides/",
        "learn/",
    ]
    .iter()
    .any(|p| rel_out.starts_with(p));
    if !is_doc_page {
        if let (Some(ms), Some(me)) = (html.find("<main"), html.rfind("</main>"))
            && ms < me
        {
            check_no_legacy_org_urls(rel_out, &html[..ms])?;
            return check_no_legacy_org_urls(rel_out, &html[me + "</main>".len()..]);
        }
        return check_no_legacy_org_urls(rel_out, html);
    }
    // On Markdown-rendered doc/ADR/dossier pages, still enforce strictly on header/footer/nav chrome
    // and canonical/og:url/JSON-LD tags.
    for tag_prefix in [
        "<link rel=\"canonical\"",
        "<meta property=\"og:url\"",
        "<script type=\"application/ld+json\">",
    ] {
        if let Some(s) = html.find(tag_prefix)
            && let Some(e_rel) = html[s..].find('>')
        {
            check_no_legacy_org_urls(rel_out, &html[s..=s + e_rel])?;
        }
    }
    if let (Some(hs), Some(ms)) = (html.find("<header"), html.find("<main"))
        && hs < ms
    {
        check_no_legacy_org_urls(rel_out, &html[hs..ms])?;
    }
    if let Some(me) = html.rfind("</main>") {
        check_no_legacy_org_urls(rel_out, &html[me + "</main>".len()..])?;
    }
    Ok(())
}

fn check_legacy_org_in_text_files(root: &Path, dir: &Path) -> Result<(), SiteError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            check_legacy_org_in_text_files(root, &path)?;
        } else if ft.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "xml" | "txt") {
                let rel_out = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel_out == "llms-full.txt" {
                    continue;
                }
                if let Ok(content) =
                    crate::read_regular_utf8_capped(&path, crate::MAX_SITE_TEXT_FILE_BYTES)
                {
                    check_no_legacy_org_urls(&rel_out, &content)?;
                }
            }
        }
    }
    Ok(())
}

/// Strip and validate all inert `<script type="application/ld+json">` blocks strictly inside `<head>`.
pub fn strip_and_verify_json_ld(path: &Path, html: &str) -> Result<String, SiteError> {
    const OPEN: &str = "<script type=\"application/ld+json\">";
    const CLOSE: &str = "</script>";
    let lower = html.to_ascii_lowercase();
    let head_end = lower.find("</head>");
    let mut out = String::with_capacity(html.len());
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("<script") {
        let start = offset + rel;
        let rest_raw = &html[start..];
        let rest_low = &lower[start..];
        if !rest_raw.starts_with(OPEN) {
            let Some(open_end) = rest_raw.find('>') else {
                out.push_str(&html[offset..]);
                return Ok(out);
            };
            let next_pos = start + open_end + 1;
            out.push_str(&html[offset..next_pos]);
            offset = next_pos;
            continue;
        }
        if let Some(end_of_head) = head_end
            && start >= end_of_head
        {
            return Err(SiteError::SecurityViolation(format!(
                "{}: application/ld+json <script> tag must be inside <head>.",
                path.display()
            )));
        }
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
        out.push_str(&html[offset..start]);
        offset = start + body_start + close_rel + CLOSE.len();
    }
    out.push_str(&html[offset..]);
    Ok(out)
}

/// Permit `<script>` on Tier-1 routes strictly when it is an inert `application/ld+json` block
/// inside `<head>`. Reject all executable `<script>` tags.
pub fn verify_tier1_no_executable_scripts(path: &Path, html: &str) -> Result<(), SiteError> {
    let html = strip_and_verify_json_ld(path, html)?;
    let lower = html.to_ascii_lowercase();
    if lower.contains("<script") {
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
    fn website_headers_enforce_strict_csp_and_immutable_assets() {
        let missing = "/*\n  script-src 'none'\n  frame-ancestors 'none'\n  form-action 'none'\n  X-Frame-Options: DENY\n  Permissions-Policy: camera=()\n";
        assert!(verify_website_headers(missing, false, false, false).is_err());

        let missing_islands = "/*\n  script-src 'none'\n  img-src 'self'\n  media-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  Cache-Control: no-cache, must-revalidate\n  X-Frame-Options: DENY\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), bluetooth=()\n";
        assert!(verify_website_headers(missing_islands, false, false, false).is_err());

        let valid = "/*\n  script-src 'none'\n  img-src 'self'\n  media-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  Cache-Control: no-cache, must-revalidate\n  X-Frame-Options: DENY\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=(), bluetooth=()\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/flagship/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";
        assert!(verify_website_headers(valid, false, false, false).is_ok());
        assert!(
            verify_website_headers(
                &valid.replace("script-src 'none'", "script-src 'self'"),
                false,
                false,
                false
            )
            .is_err()
        );
        assert!(
            verify_website_headers(
                &valid.replace("Cache-Control: no-cache, must-revalidate\n", ""),
                false,
                false,
                false
            )
            .is_err()
        );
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
    fn website_headers_enforce_flagship_csp_isolation_and_forbid_leaks() {
        let base = "/*\n  script-src 'none'\n  img-src 'self'\n  media-src 'none'\n  font-src 'self'\n  frame-ancestors 'none'\n  form-action 'none'\n  Cache-Control: no-cache, must-revalidate\n  X-Frame-Options: DENY\n  Cross-Origin-Opener-Policy: same-origin\n  Strict-Transport-Security: max-age=31536000\n  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=(), bluetooth=()\n\n/assets/fonts/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/islands/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/flagship/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";
        let csp = "  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\n";
        let valid_play = format!("{base}\n/learn/play/:game/*\n{csp}");
        assert!(verify_website_headers_all(&valid_play, false, false, false, true).is_ok());
        assert!(verify_website_headers_all(&valid_play, true, false, false, false).is_ok());
        assert!(verify_website_headers_all(&valid_play, true, false, false, true).is_ok());
        assert!(verify_website_headers_all(base, false, false, false, true).is_err());
        assert!(verify_website_headers_all(base, true, false, false, false).is_err());
        assert!(verify_website_headers_all(&valid_play, false, false, false, false).is_err());

        for bad_path in ["/learn/play/*", "/learn/play/", "/learn/play/metro/*"] {
            let bad = format!("{valid_play}\n{bad_path}\n{csp}");
            assert!(
                verify_website_headers_all(&bad, false, false, false, true).is_err(),
                "expected headers verifier to reject '{bad_path}'"
            );
            assert!(
                verify_website_headers_all(
                    &format!("{base}\n{bad_path}\n{csp}"),
                    false,
                    false,
                    false,
                    false
                )
                .is_err(),
                "expected headers verifier to reject '{bad_path}' when disabled"
            );
        }

        let mut over_100 = base.to_owned();
        for i in 0..90 {
            over_100.push_str(&format!("\n/extra/{i}/*\n  X-Test: {i}\n"));
        }
        assert!(
            verify_website_headers_all(&over_100, false, false, false, false).is_err(),
            "expected headers verifier to reject > 100 header rules"
        );

        for bad_tok in [
            "'unsafe-inline'",
            "blob:",
            "data:",
            "X-Frame-Options:",
            "X-Content-Type-Options:",
            "Referrer-Policy:",
        ] {
            let poisoned = format!("{valid_play}  {bad_tok} bad\n");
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

        let bowling_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="10" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/bowling/index.html",
                &bowling_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let hockey_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="11" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/hockey/index.html",
                &hockey_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let stack_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="12" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/stack/index.html",
                &stack_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let maze_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="13" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/maze/index.html",
                &maze_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let cycle_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="14" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/cycle/index.html",
                &cycle_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let roll_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="15" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/roll/index.html",
                &roll_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let cross_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="16" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/cross/index.html",
                &cross_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let tank_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="17" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/tank/index.html",
                &tank_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let hop_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="18" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/hop/index.html",
                &hop_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let invade_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="19" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/invade/index.html",
                &invade_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let bomber_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="20" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/bomber/index.html",
                &bomber_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let meteor_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="21" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/meteor/index.html",
                &meteor_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let missile_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="22" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/missile/index.html",
                &missile_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let lander_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="23" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/lander/index.html",
                &lander_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let viper_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="24" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/viper/index.html",
                &viper_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let vortex_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="25" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/vortex/index.html",
                &vortex_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let dig_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="26" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/dig/index.html",
                &dig_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let defend_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="27" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/defend/index.html",
                &defend_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let joust_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="28" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/joust/index.html",
                &joust_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let climb_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="29" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/climb/index.html",
                &climb_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let blitz_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="30" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/blitz/index.html",
                &blitz_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let slice_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="31" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/slice/index.html",
                &slice_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let burst_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="32" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/burst/index.html",
                &burst_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let dash_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="33" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/dash/index.html",
                &dash_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let slide_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="34" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/slide/index.html",
                &slide_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let vial_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="35" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/vial/index.html",
                &vial_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let raid_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="36" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/raid/index.html",
                &raid_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let lode_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="37" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/lode/index.html",
                &lode_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let rover_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="38" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/rover/index.html",
                &rover_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let heli_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="39" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/heli/index.html",
                &heli_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let lift_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="40" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/lift/index.html",
                &lift_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );
        let dive_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="41" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/dive/index.html",
                &dive_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let dome_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="42" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/dome/index.html",
                &dome_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let fort_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="43" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/fort/index.html",
                &fort_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let disc_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="44" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/disc/index.html",
                &disc_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let chef_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="45" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/chef/index.html",
                &chef_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let serve_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="46" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/serve/index.html",
                &serve_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let rally_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="47" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/rally/index.html",
                &rally_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let pipe_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="48" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/pipe/index.html",
                &pipe_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let sweep_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="49" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/sweep/index.html",
                &sweep_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let push_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="50" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/push/index.html",
                &push_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let flip_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="51" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/flip/index.html",
                &flip_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let lock_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="52" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/lock/index.html",
                &lock_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let beam_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="53" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/beam/index.html",
                &beam_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let sort_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="54" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/sort/index.html",
                &sort_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let peg_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="55" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/peg/index.html",
                &peg_html,
                Some(boot_rel),
                Some(boot_sri),
                Some(wasm_rel),
                Some(wasm_sri),
            )
            .is_ok()
        );

        let pair_html = format!(
            r#"<!doctype html><html><head><script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script></head><body><script type="module" src="/{boot_rel}?v=012345abcdef" integrity="{boot_sri}" crossorigin="anonymous" data-game-id="56" data-wasm="/{wasm_rel}?v=fedcba987654" data-wasm-sri="{wasm_sri}"></script></body></html>"#
        );
        assert!(
            verify_flagship_script_tag(
                "learn/play/pair/index.html",
                &pair_html,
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
            r#"<script src="/assets/prefs.js" crossorigin="anonymous"></script>"#,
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
    fn duplicate_keyframes_check_spans_multiple_css_files() {
        let mut seen = std::collections::HashSet::new();
        assert!(
            super::check_duplicate_keyframes_into(
                Path::new("assets/site.0123456789ab.css"),
                "@keyframes pulse { from { opacity: 0; } to { opacity: 1; } }",
                &mut seen
            )
            .is_ok()
        );
        assert!(
            super::check_duplicate_keyframes_into(
                Path::new("assets/themes.abcdef012345.css"),
                "@keyframes spin { from { transform: rotate(0); } to { transform: rotate(360deg); } }",
                &mut seen
            )
            .is_ok()
        );
        assert!(
            super::check_duplicate_keyframes_into(
                Path::new("assets/studio.fedcba987654.css"),
                "@keyframes pulse { from { opacity: 1; } to { opacity: 0; } }",
                &mut seen
            )
            .is_err()
        );
        assert_eq!(
            crate::theme::css_logical_stem("site.0123456789ab.css"),
            "site"
        );
        assert_eq!(crate::theme::css_logical_stem("site.css"), "site");
        assert_eq!(
            crate::theme::css_logical_stem("flagship.abcdef012345.css"),
            "flagship"
        );
    }

    #[test]
    fn dangling_legacy_selector_checks_reject_old_names() {
        assert!(
            super::check_no_legacy_selectors_css(
                Path::new("assets/site.css"),
                ".stage-shell{display:block}.btn-primary{color:red}.cli-strip-label{font-size:12px}"
            )
            .is_ok()
        );
        for bad_css in [
            ".btn--primary{color:red}",
            ".ade-stage{display:block}",
            ".ade-topbar{display:flex}",
            ".ade-tab{padding:4px}",
            ".stage-frame{border:0}",
            ".cli-strip-lbl{color:gray}",
            ".cli-label{color:gray}",
        ] {
            assert!(
                super::check_no_legacy_selectors_css(Path::new("assets/site.css"), bad_css)
                    .is_err(),
                "expected legacy CSS selector rejection for: {bad_css}"
            );
        }
        assert!(
            super::check_no_legacy_selectors_html(
                "index.html",
                r#"<main id="content"><div class="stage-shell"><div class="stage-topbar"><span class="cli-strip-label">CLI</span></div></div></main>"#
            )
            .is_ok()
        );
        for bad_html in [
            r#"<main id="main"></main>"#,
            r##"<a href="#main">Skip</a>"##,
            r#"<a class="btn btn--primary">Go</a>"#,
            r#"<div class="ade-stage"></div>"#,
            r#"<div class="stage-frame"></div>"#,
            r#"<span class="cli-strip-lbl">CLI</span>"#,
            r#"<span class="cli-label">CLI</span>"#,
            r#"<div id="morph-popover"></div>"#,
        ] {
            assert!(
                super::check_no_legacy_selectors_html("index.html", bad_html).is_err(),
                "expected legacy HTML selector rejection for: {bad_html}"
            );
        }
    }

    #[test]
    fn walk_out_bounds_depth_and_og_cards_reject_symlinks_and_oversize() {
        let base =
            std::env::temp_dir().join(format!("srx-verify-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));

        let mut acc = super::WalkAcc::default();
        assert!(matches!(
            super::walk_out(&base, &base, super::MAX_WALK_DEPTH + 1, &mut acc),
            Err(crate::error::SiteError::BudgetExceeded(_))
        ));

        let og_dir = base.join("assets/og");
        std::fs::create_dir_all(&og_dir).unwrap_or_else(|e| panic!("mkdir og: {e}"));
        let big = vec![0u8; super::OG_CARD_HARD_CAP + 1];
        std::fs::write(og_dir.join("big.png"), big)
            .unwrap_or_else(|e| panic!("write big.png: {e}"));
        assert!(matches!(
            super::verify_route_og_cards(&base, crate::cli::SiteTarget::GhPages),
            Err(crate::error::SiteError::BudgetExceeded(_))
        ));
        let _ = std::fs::remove_file(og_dir.join("big.png"));

        #[cfg(unix)]
        {
            let target = base.join("real.png");
            std::fs::write(&target, super::PNG_MAGIC)
                .unwrap_or_else(|e| panic!("write real.png: {e}"));
            std::os::unix::fs::symlink(&target, og_dir.join("link.png"))
                .unwrap_or_else(|e| panic!("symlink link.png: {e}"));
            assert!(matches!(
                super::verify_route_og_cards(&base, crate::cli::SiteTarget::GhPages),
                Err(crate::error::SiteError::SecurityViolation(_))
            ));
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
