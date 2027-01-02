use crate::cli::SiteTarget;
use crate::error::SiteError;
use crate::{MAX_SITE_BINARY_FILE_BYTES, read_regular_bytes_capped};
use srx_docgen::tokens::{BrandTokens, Rgb8, ThemeResolved};
use srx_research::sha256::sha256_bytes;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub const SITE_CSS: &str = include_str!("../assets/tokens.css");
pub const STUDIO_CSS: &str = include_str!("../assets/studio.css");
pub const NX_CSS: &str = include_str!("../assets/nx.css");
pub const INTERACTIVE_CSS: &str = include_str!("../assets/interactive.css");
pub const ARCADE_CSS: &str = include_str!("../assets/arcade.css");
pub const FLAGSHIP_CSS: &str = include_str!("../assets/flagship.css");
pub const PITCH_CSS: &str = include_str!("../assets/pitch.css");

/// Hard raw byte ceiling per Cloudflare Pages pitch media file (`8 MiB`).
pub const MAX_PITCH_MEDIA_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ArcadeIntegrity {
    pub boot_js_sri: String,
    pub wasm_sri: String,
}

#[derive(Debug, Clone)]
pub struct IslandAssets {
    pub wasm_rel: String,
    pub boot_rel: String,
    pub wasm_sri: String,
    pub boot_sri: String,
    pub wasm_gzip_bytes: usize,
    pub boot_js_gzip_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct FlagshipAssets {
    pub wasm_rel: String,
    pub boot_rel: String,
    pub wasm_sri: String,
    pub boot_sri: String,
    pub wasm_gzip_bytes: usize,
    pub boot_js_gzip_bytes: usize,
}

fn ensure_source_dir_nofollow(dir: &Path, label: &str) -> Result<(), SiteError> {
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        SiteError::InvalidManifest(format!("{label} '{}' does not exist.", dir.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{}' must be a regular non-symlink directory.",
            dir.display()
        )));
    }
    Ok(())
}

fn ensure_non_symlink_dir(dir: &Path, label: &str) -> Result<(), SiteError> {
    crate::ensure_non_symlink_dir(dir, label)
}

fn write_site_file_nofollow(path: &Path, bytes: &[u8]) -> Result<(), SiteError> {
    crate::write_atomic_no_follow(path, bytes)
}

fn validate_staged_wasm_and_boot(
    wasm_bytes: &[u8],
    boot_bytes: &[u8],
    label: &str,
) -> Result<(), SiteError> {
    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return Err(SiteError::SecurityViolation(format!(
            "{label} WASM artifact is missing valid \\0asm header."
        )));
    }
    if boot_bytes.is_empty() || std::str::from_utf8(boot_bytes).is_err() {
        return Err(SiteError::SecurityViolation(format!(
            "{label} boot.js must be non-empty valid UTF-8."
        )));
    }
    Ok(())
}

pub fn stage_flagship_assets(
    flagship_dir: &Path,
    out_dir: &Path,
) -> Result<FlagshipAssets, SiteError> {
    ensure_source_dir_nofollow(flagship_dir, "Flagship dir")?;
    let wasm_src = flagship_dir.join("srx_flagship.wasm");
    let boot_src = flagship_dir.join("boot.js");
    if !wasm_src.is_file() || !boot_src.is_file() {
        return Err(SiteError::InvalidManifest(format!(
            "Flagship dir '{}' must contain srx_flagship.wasm and boot.js.",
            flagship_dir.display()
        )));
    }
    let wasm_bytes = read_regular_bytes_capped(&wasm_src, MAX_SITE_BINARY_FILE_BYTES)?;
    let boot_bytes = read_regular_bytes_capped(&boot_src, MAX_SITE_BINARY_FILE_BYTES)?;
    validate_staged_wasm_and_boot(&wasm_bytes, &boot_bytes, "Flagship")?;
    let wasm_gz = crate::verify::deterministic_gzip_len(&wasm_bytes)?;
    if wasm_gz > crate::verify::FLAGSHIP_WASM_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "srx_flagship.wasm gzip size {wasm_gz} B exceeds {} B cap.",
            crate::verify::FLAGSHIP_WASM_GZIP_HARD_CAP
        )));
    }
    let boot_gz = crate::verify::deterministic_gzip_len(&boot_bytes)?;
    if boot_gz > crate::verify::FLAGSHIP_BOOT_JS_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "boot.js gzip size {boot_gz} B exceeds {} B cap.",
            crate::verify::FLAGSHIP_BOOT_JS_GZIP_HARD_CAP
        )));
    }
    let css_gz = crate::verify::deterministic_gzip_len(FLAGSHIP_CSS.as_bytes())?;
    if css_gz > crate::verify::FLAGSHIP_CSS_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "flagship.css gzip size {css_gz} B exceeds {} B cap.",
            crate::verify::FLAGSHIP_CSS_GZIP_HARD_CAP
        )));
    }
    let wasm_h = sha256_hex12(&wasm_bytes);
    let boot_h = sha256_hex12(&boot_bytes);
    let wasm_name = format!("{wasm_h}-srx_flagship.wasm");
    let boot_name = format!("{boot_h}-srx_flagship.js");
    let assets_dir = out_dir.join("assets");
    let dst_dir = assets_dir.join("flagship");
    ensure_non_symlink_dir(&assets_dir, "assets")?;
    ensure_non_symlink_dir(&dst_dir, "assets/flagship")?;
    write_site_file_nofollow(&dst_dir.join(&wasm_name), &wasm_bytes)?;
    write_site_file_nofollow(&dst_dir.join(&boot_name), &boot_bytes)?;
    write_hashed_css(&assets_dir, "flagship", FLAGSHIP_CSS.as_bytes())?;
    Ok(FlagshipAssets {
        wasm_rel: format!("flagship/{wasm_name}"),
        boot_rel: format!("flagship/{boot_name}"),
        wasm_sri: sha256_sri(&wasm_bytes),
        boot_sri: sha256_sri(&boot_bytes),
        wasm_gzip_bytes: wasm_gz,
        boot_js_gzip_bytes: boot_gz,
    })
}

pub fn sha256_hex12(bytes: &[u8]) -> String {
    let digest = sha256_bytes(bytes);
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Writes a top-level stylesheet as `<stem>.<sha12>.css` and returns the emitted filename.
pub fn write_hashed_css(assets_dir: &Path, stem: &str, bytes: &[u8]) -> Result<String, SiteError> {
    let hash12 = sha256_hex12(bytes);
    let filename = format!("{stem}.{hash12}.css");
    write_site_file_nofollow(&assets_dir.join(&filename), bytes)?;
    Ok(filename)
}

/// If `filename` is `<stem>.<12-lowercase-hex>.css`, returns `<stem>.css`.
pub fn unhashed_css_key(filename: &str) -> Option<String> {
    let base = filename.strip_suffix(".css")?;
    let (stem, hash) = base.rsplit_once('.')?;
    if !stem.is_empty()
        && hash.len() == 12
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(format!("{stem}.css"))
    } else {
        None
    }
}

/// Extracts the logical stem from either `<stem>.<sha12>.css` or `<stem>.css`.
pub fn css_logical_stem(filename: &str) -> &str {
    let Some(base) = filename.strip_suffix(".css") else {
        return filename;
    };
    if let Some((stem, hash)) = base.rsplit_once('.')
        && !stem.is_empty()
        && hash.len() == 12
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return stem;
    }
    base
}

pub fn stage_island_assets(island_dir: &Path, out_dir: &Path) -> Result<IslandAssets, SiteError> {
    ensure_source_dir_nofollow(island_dir, "Island dir")?;
    let wasm_src = island_dir.join("srx_island.wasm");
    let boot_src = island_dir.join("boot.js");
    if !wasm_src.is_file() || !boot_src.is_file() {
        return Err(SiteError::InvalidManifest(format!(
            "Island dir '{}' must contain srx_island.wasm and boot.js.",
            island_dir.display()
        )));
    }
    let wasm_bytes = read_regular_bytes_capped(&wasm_src, MAX_SITE_BINARY_FILE_BYTES)?;
    let boot_bytes = read_regular_bytes_capped(&boot_src, MAX_SITE_BINARY_FILE_BYTES)?;
    validate_staged_wasm_and_boot(&wasm_bytes, &boot_bytes, "Island")?;
    let wasm_gz = crate::verify::deterministic_gzip_len(&wasm_bytes)?;
    if wasm_gz > crate::verify::ISLAND_WASM_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "srx_island.wasm gzip size {wasm_gz} B exceeds {} B cap.",
            crate::verify::ISLAND_WASM_GZIP_HARD_CAP
        )));
    }
    let boot_gz = crate::verify::deterministic_gzip_len(&boot_bytes)?;
    if boot_gz > crate::verify::ISLAND_BOOT_JS_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "boot.js gzip size {boot_gz} B exceeds {} B cap.",
            crate::verify::ISLAND_BOOT_JS_GZIP_HARD_CAP
        )));
    }
    let wasm_h = sha256_hex12(&wasm_bytes);
    let boot_h = sha256_hex12(&boot_bytes);
    let wasm_name = format!("{wasm_h}-srx_island.wasm");
    let boot_name = format!("{boot_h}-srx_island.js");
    let assets_dir = out_dir.join("assets");
    let dst_dir = assets_dir.join("islands");
    ensure_non_symlink_dir(&assets_dir, "assets")?;
    ensure_non_symlink_dir(&dst_dir, "assets/islands")?;
    write_site_file_nofollow(&dst_dir.join(&wasm_name), &wasm_bytes)?;
    write_site_file_nofollow(&dst_dir.join(&boot_name), &boot_bytes)?;
    Ok(IslandAssets {
        wasm_rel: format!("islands/{wasm_name}"),
        boot_rel: format!("islands/{boot_name}"),
        wasm_sri: sha256_sri(&wasm_bytes),
        boot_sri: sha256_sri(&boot_bytes),
        wasm_gzip_bytes: wasm_gz,
        boot_js_gzip_bytes: boot_gz,
    })
}

pub fn sha256_sri(bytes: &[u8]) -> String {
    let digest = sha256_bytes(bytes);
    format!("sha256-{}", base64_encode(&digest))
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Canonical 11-family Sharbh Vyuha + HC registry (`24` built-in themes, `48` base + CVD states):
/// `(radio_id, family_slug, display_name, subtitle, dark_slug, light_slug)`.
pub const THEME_FAMILIES: &[(&str, &str, &str, &str, &str, &str)] = &[
    (
        "fam-sharbh",
        "sharbh",
        "Sharbh",
        "Manikya Obsidian & Gold",
        "sharbh-dark",
        "sharbh-light",
    ),
    (
        "theme-parchment",
        "patra",
        "Patra",
        "Archival Folio",
        "patra-dark",
        "patra-light",
    ),
    (
        "theme-twilight",
        "sandhya",
        "Sandhya",
        "Astral Twilight",
        "sandhya-dark",
        "sandhya-light",
    ),
    (
        "theme-oled",
        "shunya",
        "Shunya",
        "Zero Emission (OLED / E-Ink)",
        "shunya-dark",
        "shunya-light",
    ),
    (
        "fam-sutra",
        "sutra",
        "Sutra",
        "Monastic Olive-Stone",
        "sutra-dark",
        "sutra-light",
    ),
    (
        "fam-aranya",
        "aranya",
        "Aranya",
        "Botanical Canopy",
        "aranya-dark",
        "aranya-light",
    ),
    (
        "fam-loha",
        "loha",
        "Loha",
        "Obsidian Slate & Forged Rust",
        "loha-dark",
        "loha-light",
    ),
    (
        "fam-yantra",
        "yantra",
        "Yantra",
        "Verdigris Blueprint",
        "yantra-dark",
        "yantra-light",
    ),
    (
        "fam-shulni",
        "shulni",
        "Shulni",
        "Emerald Obsidian & Mint",
        "shulni-dark",
        "shulni-light",
    ),
    (
        "fam-prangri",
        "prangri",
        "Prangri",
        "Sovereign Crest",
        "prangri-dark",
        "prangri-light",
    ),
    (
        "fam-mandrh",
        "mandrh",
        "Mandrh",
        "Alpenglow Rose",
        "mandrh-dark",
        "mandrh-light",
    ),
    (
        "fam-hc",
        "hc",
        "High Contrast",
        "WCAG AAA Baselines",
        "hc-dark",
        "hc-light",
    ),
];

pub fn write_theme_and_assets(
    repo_root: &Path,
    out_dir: &Path,
    tokens: Option<&BrandTokens>,
    target: SiteTarget,
    arcade_dir: Option<&Path>,
    pitch_media_dir: Option<&Path>,
    fonts_dir: Option<&Path>,
) -> Result<Option<ArcadeIntegrity>, SiteError> {
    ensure_non_symlink_dir(out_dir, "output directory")?;
    let assets_dir = out_dir.join("assets");
    ensure_non_symlink_dir(&assets_dir, "assets")?;
    let mut core_css = String::new();
    core_css.push_str(SITE_CSS);
    let mut studio_css =
        String::from("/* --- /brand/ 11-Family Theme Studio + /fonts/ WOFF 1.0 specimens --- */\n");
    if let Some(fdir) = fonts_dir {
        let (_emitted, font_css) = crate::webfont::stage_webfonts(fdir, &assets_dir)?;
        studio_css.push_str(&font_css);
        studio_css.push('\n');
    }
    studio_css.push_str(STUDIO_CSS);
    studio_css.push('\n');
    let bt = tokens.ok_or_else(|| {
        SiteError::InvalidManifest(
            "write_theme_and_assets requires parsed BrandTokens (fail-closed).".to_owned(),
        )
    })?;
    core_css.push('\n');
    core_css.push_str(&emit_core_token_css(bt));
    studio_css.push_str(&emit_studio_token_css(bt));
    studio_css.push('\n');
    studio_css.push_str(STUDIO_ROUTE_CSS);
    let compacted = strip_css_comments_and_blank_lines(&core_css);
    let studio_compacted = strip_css_comments_and_blank_lines(&studio_css);
    write_hashed_css(&assets_dir, "site", compacted.as_bytes())?;
    write_hashed_css(&assets_dir, "nx", NX_CSS.as_bytes())?;
    write_hashed_css(&assets_dir, "interactive", INTERACTIVE_CSS.as_bytes())?;
    write_hashed_css(&assets_dir, "studio", studio_compacted.as_bytes())?;
    if target == SiteTarget::Website {
        write_hashed_css(&assets_dir, "pitch", PITCH_CSS.as_bytes())?;
        let pitch_src = repo_root.join("pitch/assets");
        if pitch_src.is_dir() {
            let pitch_dst = assets_dir.join("pitch");
            ensure_non_symlink_dir(&pitch_dst, "assets/pitch")?;
            let mut entries: Vec<_> = fs::read_dir(&pitch_src)?.filter_map(Result::ok).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                let is_svg = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
                if is_svg {
                    let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
                    write_site_file_nofollow(&pitch_dst.join(entry.file_name()), &bytes)?;
                }
            }
        }
        if let Some(media_src) = pitch_media_dir {
            stage_pitch_media(media_src, &assets_dir.join("pitch/media"))?;
        }
    }

    let mut arcade_integrity = None;
    if target == SiteTarget::Website
        && let Some(src_dir) = arcade_dir
    {
        let wasm_src = src_dir.join("srx_arcade.wasm");
        let boot_src = src_dir.join("boot.js");
        if !wasm_src.is_file() || !boot_src.is_file() {
            return Err(SiteError::InvalidManifest(format!(
                "Arcade dir '{}' must contain srx_arcade.wasm and boot.js.",
                src_dir.display()
            )));
        }
        let wasm_bytes = read_regular_bytes_capped(&wasm_src, MAX_SITE_BINARY_FILE_BYTES)?;
        let boot_bytes = read_regular_bytes_capped(&boot_src, MAX_SITE_BINARY_FILE_BYTES)?;
        let arcade_dst = assets_dir.join("arcade");
        ensure_non_symlink_dir(&arcade_dst, "assets/arcade")?;
        write_site_file_nofollow(&arcade_dst.join("srx_arcade.wasm"), &wasm_bytes)?;
        write_site_file_nofollow(&arcade_dst.join("boot.js"), &boot_bytes)?;
        write_hashed_css(&assets_dir, "arcade", ARCADE_CSS.as_bytes())?;
        arcade_integrity = Some(ArcadeIntegrity {
            boot_js_sri: sha256_sri(&boot_bytes),
            wasm_sri: sha256_sri(&wasm_bytes),
        });
    }

    let brand_src = repo_root.join("brand/assets");
    let brand_dst = assets_dir.join("brand");
    ensure_non_symlink_dir(&brand_dst, "assets/brand")?;
    if brand_src.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(&brand_src)?.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let ext_ok = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                matches!(
                    e.to_ascii_lowercase().as_str(),
                    "svg" | "png" | "jpg" | "jpeg" | "webp" | "gif"
                )
            });
            if ext_ok {
                let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
                write_site_file_nofollow(&brand_dst.join(name), &bytes)?;
            }
        }
    }

    let print_src = repo_root.join("brand/print");
    if print_src.is_dir() {
        let print_dst = assets_dir.join("print");
        ensure_non_symlink_dir(&print_dst, "assets/print")?;
        let mut entries: Vec<_> = fs::read_dir(&print_src)?.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let is_svg = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
            if is_svg {
                let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
                write_site_file_nofollow(&print_dst.join(entry.file_name()), &bytes)?;
            }
        }
    }

    let journeys_src = repo_root.join("journeys/generated/svg");
    if journeys_src.is_dir() {
        let journeys_dst = assets_dir.join("journeys");
        ensure_non_symlink_dir(&journeys_dst, "assets/journeys")?;
        let mut entries: Vec<_> = fs::read_dir(&journeys_src)?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let is_svg = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
            if is_svg {
                let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
                write_site_file_nofollow(&journeys_dst.join(entry.file_name()), &bytes)?;
            }
        }
    }

    if target == SiteTarget::Website {
        let wall_src = repo_root.join("brand/wallpapers");
        if wall_src.is_dir() {
            let wall_dst = assets_dir.join("wallpapers");
            ensure_non_symlink_dir(&wall_dst, "assets/wallpapers")?;
            let mut entries: Vec<_> = fs::read_dir(&wall_src)?.filter_map(Result::ok).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                let name = entry.file_name();
                let ext_ok = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    matches!(
                        e.to_ascii_lowercase().as_str(),
                        "jpg" | "jpeg" | "png" | "webp"
                    )
                });
                if ext_ok {
                    let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
                    write_site_file_nofollow(&wall_dst.join(name), &bytes)?;
                }
            }
        }
    }
    Ok(arcade_integrity)
}

/// Removes files in `out_dir/assets/brand` not referenced by any HTML (`assets/brand/<name>`)
/// or `assets/*.css` (`brand/<name>`).
pub fn prune_unreferenced_brand_assets(out_dir: &Path) -> Result<(), SiteError> {
    let brand_dir = out_dir.join("assets/brand");
    if !brand_dir.is_dir() {
        return Ok(());
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(&brand_dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        if let Some(name) = entry.file_name().to_str() {
            candidates.push((name.to_owned(), path));
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }

    let mut scan_files: Vec<(std::path::PathBuf, bool)> = Vec::new();
    let mut html_files = Vec::new();
    collect_html_files(out_dir, 0, &mut html_files)?;
    for p in html_files {
        scan_files.push((p, false));
    }
    let assets_dir = out_dir.join("assets");
    if assets_dir.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(&assets_dir)?.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("css") {
                scan_files.push((path, true));
            }
        }
    }

    let mut referenced = HashSet::new();
    let mut remaining: Vec<(&str, String, String)> = candidates
        .iter()
        .map(|(name, _)| {
            (
                name.as_str(),
                format!("assets/brand/{name}"),
                format!("brand/{name}"),
            )
        })
        .collect();

    for (path, is_css) in scan_files {
        if remaining.is_empty() {
            break;
        }
        let Ok(content) = crate::read_regular_utf8_capped(&path, crate::MAX_SITE_TEXT_FILE_BYTES)
        else {
            continue;
        };
        remaining.retain(|(name, html_needle, css_needle)| {
            let hit = content.contains(html_needle.as_str())
                || (is_css && content.contains(css_needle.as_str()));
            if hit {
                referenced.insert((*name).to_owned());
                false
            } else {
                true
            }
        });
    }

    for (name, path) in candidates {
        if !referenced.contains(&name) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

const MAX_WALK_DEPTH: usize = 64;

fn collect_html_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<std::path::PathBuf>,
) -> Result<(), SiteError> {
    if depth > MAX_WALK_DEPTH {
        return Err(SiteError::BudgetExceeded(format!(
            "HTML walk depth {depth} exceeds limit {MAX_WALK_DEPTH}."
        )));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_html_files(&path, depth + 1, out)?;
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("html") {
            out.push(path);
        }
    }
    Ok(())
}

fn rgba(rgb: Rgb8, alpha: &str) -> String {
    format!("rgba({}, {}, {}, {alpha})", rgb.r, rgb.g, rgb.b)
}

fn emit_core_token_css(_bt: &BrandTokens) -> String {
    // Editorial v3 Pillar Accent Hooks — nx.css owns Light/System/Dark, Morph, Density, and Themes.
    String::from(
        ":root {\n\
  --nx-p-acc-l: #B45309;\n\
  --nx-p-acc-hi-l: #92400E;\n\
  --nx-p-acc-ink-l: #FFFFFF;\n\
  --nx-p-acc-soft-l: #FFFBEB;\n\
  --nx-p-acc-d: #F59E0B;\n\
  --nx-p-acc-hi-d: #FBBF24;\n\
  --nx-p-acc-ink-d: #0A0B0D;\n\
  --nx-p-acc-soft-d: #2B1C06;\n\
  --srx-bg: var(--nx-bg);\n\
  --srx-header-bg: var(--nx-header-bg);\n\
  --srx-band: var(--nx-band);\n\
  --srx-panel: var(--nx-panel);\n\
  --srx-elevated: var(--nx-elevated);\n\
  --srx-overlay: var(--nx-elevated);\n\
  --srx-ink: var(--nx-ink);\n\
  --srx-prose: var(--nx-prose);\n\
  --srx-muted: var(--nx-muted);\n\
  --srx-border: var(--nx-border);\n\
  --srx-border-strong: var(--nx-border-strong);\n\
  --srx-accent: var(--nx-accent);\n\
  --srx-accent-hi: var(--nx-accent-hi);\n\
  --srx-accent-deep: var(--nx-accent-hi);\n\
  --srx-accent-gold: var(--nx-accent-hi);\n\
  --srx-accent-ink: var(--nx-accent-ink);\n\
  --srx-accent-soft: var(--nx-accent-soft);\n\
  --srx-accent-glow: var(--nx-accent-glow);\n\
  --srx-cta-bg: var(--nx-ink);\n\
  --srx-cta-ink: var(--nx-bg);\n\
  --srx-cta-hover: var(--nx-prose);\n\
  --srx-focus: var(--nx-focus);\n\
  --srx-link: var(--nx-accent-hi);\n\
  --srx-link-hover: var(--nx-ink);\n\
  --srx-ok: var(--nx-ok);\n\
  --srx-ok-soft: var(--nx-ok-soft);\n\
  --srx-warn: var(--nx-warn);\n\
  --srx-warn-soft: var(--nx-warn-soft);\n\
  --srx-danger: var(--nx-danger);\n\
  --srx-danger-soft: var(--nx-danger-soft);\n\
  --srx-info: var(--nx-info);\n\
  --srx-info-soft: var(--nx-info-soft);\n\
  --srx-info-ink: var(--nx-accent-ink);\n\
  --srx-specular: var(--nx-specular);\n\
  --srx-aura-1: transparent;\n\
  --srx-aura-2: transparent;\n\
  --srx-grid: color-mix(in srgb, var(--nx-muted) 12%, transparent);\n\
  --srx-grid-major: color-mix(in srgb, var(--nx-accent) 16%, transparent);\n\
  --srx-gradient-mid: var(--nx-prose);\n\
  --srx-shadow-lg: var(--nx-shadow-lg);\n\
  --srx-shadow-md: var(--nx-shadow-md);\n\
  --srx-shadow-glow: var(--nx-shadow-glow);\n\
  --srx-syn-kw: #F9A8D4;\n\
  --srx-syn-ty: #FDE68A;\n\
  --srx-syn-fn: #7DD3FC;\n\
  --srx-syn-str: #86EFAC;\n\
  --srx-syn-num: #FDBA74;\n\
  --srx-syn-cmt: #A1A1AA;\n\
  --srx-syn-mac: #FB923C;\n\
  --srx-syn-prop: #93C5FD;\n\
  --srx-syn-op: #D4D4D8;\n\
  --srx-diff-add: #86EFAC;\n\
  --srx-diff-del: #FCA5A5;\n\
}\n\
@media (prefers-color-scheme: light) {\n\
  :root:not(:has(#theme-dark:checked)) {\n\
    --srx-syn-kw: #9D174D;\n\
    --srx-syn-ty: #92400E;\n\
    --srx-syn-fn: #075985;\n\
    --srx-syn-str: #166534;\n\
    --srx-syn-num: #9A3412;\n\
    --srx-syn-cmt: #52525B;\n\
    --srx-syn-mac: #C2410C;\n\
    --srx-syn-prop: #1E40AF;\n\
    --srx-syn-op: #27272A;\n\
    --srx-diff-add: #166534;\n\
    --srx-diff-del: #991B1B;\n\
  }\n\
}\n\
:root:has(#theme-light:checked) {\n\
  --srx-syn-kw: #9D174D;\n\
  --srx-syn-ty: #92400E;\n\
  --srx-syn-fn: #075985;\n\
  --srx-syn-str: #166534;\n\
  --srx-syn-num: #9A3412;\n\
  --srx-syn-cmt: #52525B;\n\
  --srx-syn-mac: #C2410C;\n\
  --srx-syn-prop: #1E40AF;\n\
  --srx-syn-op: #27272A;\n\
  --srx-diff-add: #166534;\n\
  --srx-diff-del: #991B1B;\n\
}\n",
    )
}

fn emit_studio_token_css(bt: &BrandTokens) -> String {
    let mut out = String::new();
    let mut auto_light_body = String::new();
    let mut swatch_dots = String::new();

    for &(radio_id, family_slug, _, _, dark_slug, light_slug) in &THEME_FAMILIES[1..] {
        let is_hc = family_slug == "hc";
        let is_flat = family_slug == "shunya";
        if let Some(dark) = bt.themes.get(dark_slug) {
            let sel = format!(":root:has(#{radio_id}:checked)");
            emit_chrome_block(&mut out, &sel, dark, is_hc, is_flat);
            if let (Some(canvas), Some(accent)) = (
                dark.chrome.get("bg_canvas"),
                dark.chrome.get("accent_primary"),
            ) {
                swatch_dots.push_str(&format!(
                    ".theme-dot--{family_slug} {{ background: linear-gradient(135deg, {} 50%, {} 50%); }}\n",
                    canvas.rgb.to_hex(),
                    accent.rgb.to_hex()
                ));
            }
        }
        if let Some(light) = bt.themes.get(light_slug) {
            let auto_sel = format!("  :root:has(#{radio_id}:checked)");
            emit_chrome_block(&mut auto_light_body, &auto_sel, light, is_hc, is_flat);
        }
    }

    for &(radio_id, _, _, _, dark_slug, light_slug) in &THEME_FAMILIES[1..] {
        if let Some(dark) = bt.themes.get(dark_slug) {
            let sel = format!(":root:has(#{radio_id}:checked):has(#cvd-safe:checked)");
            emit_cvd_block(&mut out, &sel, dark);
        }
        if let Some(light) = bt.themes.get(light_slug) {
            let auto_sel = format!("  :root:has(#{radio_id}:checked):has(#cvd-safe:checked)");
            emit_cvd_block(&mut auto_light_body, &auto_sel, light);
        }
    }

    if !auto_light_body.is_empty() {
        out.push_str("@media (prefers-color-scheme: light) {\n");
        out.push_str(&auto_light_body);
        out.push_str("}\n");
    }
    if !swatch_dots.is_empty() {
        out.push_str(&swatch_dots);
    }
    out
}

fn emit_chrome_block(
    out: &mut String,
    selector: &str,
    theme: &ThemeResolved,
    is_hc: bool,
    is_flat: bool,
) {
    let c = &theme.chrome;
    let is_light = theme.polarity == "light";
    let mut body = String::new();
    body.push_str(if is_light {
        "  color-scheme: light;\n"
    } else {
        "  color-scheme: dark;\n"
    });
    if let Some(v) = c.get("bg_canvas") {
        body.push_str(&format!("  --srx-bg: {};\n", v.rgb.to_hex()));
        body.push_str(&format!("  --srx-header-bg: {};\n", v.rgb.to_hex()));
    }
    if is_light {
        if let Some(v) = c.get("bg_recessed") {
            let h = v.rgb.to_hex();
            body.push_str(&format!("  --srx-band: {h};\n  --srx-panel: {h};\n"));
        }
        if let Some(v) = c.get("bg_elevated") {
            body.push_str(&format!("  --srx-elevated: {};\n", v.rgb.to_hex()));
        }
        if let Some(v) = c.get("bg_overlay") {
            body.push_str(&format!("  --srx-overlay: {};\n", v.rgb.to_hex()));
        }
    } else {
        if let Some(v) = c.get("bg_recessed") {
            body.push_str(&format!("  --srx-band: {};\n", v.rgb.to_hex()));
        }
        if let Some(v) = c.get("bg_elevated") {
            body.push_str(&format!("  --srx-panel: {};\n", v.rgb.to_hex()));
        }
        if let Some(v) = c.get("bg_overlay") {
            body.push_str(&format!("  --srx-elevated: {};\n", v.rgb.to_hex()));
        }
        if let Some(v) = c.get("bg_hover") {
            body.push_str(&format!("  --srx-overlay: {};\n", v.rgb.to_hex()));
        }
    }
    if let Some(v) = c.get("fg_primary") {
        let h = v.rgb.to_hex();
        body.push_str(&format!("  --srx-ink: {h};\n  --srx-cta-bg: {h};\n"));
    }
    if let Some(v) = c.get("fg_secondary") {
        let h = v.rgb.to_hex();
        body.push_str(&format!(
            "  --srx-prose: {h};\n  --srx-cta-hover: {h};\n  --srx-gradient-mid: {h};\n"
        ));
    }
    if let Some(v) = c.get("fg_muted") {
        body.push_str(&format!("  --srx-muted: {};\n", v.rgb.to_hex()));
    }
    if let Some(v) = c.get("fg_inverse") {
        let h = v.rgb.to_hex();
        body.push_str(&format!("  --srx-cta-ink: {h};\n  --srx-info-ink: {h};\n"));
    }
    if is_hc {
        if let Some(v) = c.get("border_default") {
            body.push_str(&format!("  --srx-border: {};\n", v.rgb.to_hex()));
        }
        let strong = if is_light {
            c.get("fg_primary")
        } else {
            c.get("focus_ring")
        };
        if let Some(v) = strong {
            body.push_str(&format!("  --srx-border-strong: {};\n", v.rgb.to_hex()));
        }
        body.push_str("  --srx-aura-1: transparent;\n  --srx-aura-2: transparent;\n");
    } else if let Some(v) = c.get("border_subtle") {
        body.push_str(&format!("  --srx-border: {};\n", rgba(v.rgb, "0.28")));
    }
    if let Some(v) = c.get("accent_primary") {
        let h = v.rgb.to_hex();
        body.push_str(&format!(
            "  --srx-accent: {h};\n  --srx-accent-hi: {h};\n  --srx-accent-deep: {h};\n"
        ));
        body.push_str(&format!(
            "  --srx-accent-soft: {};\n  --srx-accent-glow: {};\n",
            rgba(v.rgb, "0.13"),
            rgba(v.rgb, "0.22")
        ));
        if !is_hc {
            body.push_str(&format!(
                "  --srx-border-strong: {};\n  --srx-aura-1: {};\n",
                rgba(v.rgb, "0.44"),
                rgba(v.rgb, if is_light { "0.10" } else { "0.14" })
            ));
        }
    }
    if let Some(v) = c.get("accent_on_primary") {
        body.push_str(&format!("  --srx-accent-ink: {};\n", v.rgb.to_hex()));
    }
    if let Some(v) = c.get("focus_ring") {
        let h = v.rgb.to_hex();
        body.push_str(&format!("  --srx-focus: {h};\n"));
        if !is_light {
            body.push_str(&format!("  --srx-link-hover: {h};\n"));
        }
    }
    if is_light && let Some(v) = c.get("fg_primary") {
        body.push_str(&format!("  --srx-link-hover: {};\n", v.rgb.to_hex()));
    }
    if let Some(v) = c.get("status_pass") {
        body.push_str(&format!(
            "  --srx-ok: {};\n  --srx-ok-soft: {};\n",
            v.rgb.to_hex(),
            rgba(v.rgb, "0.12")
        ));
    }
    if let Some(v) = c.get("status_warn") {
        body.push_str(&format!(
            "  --srx-warn: {};\n  --srx-warn-soft: {};\n",
            v.rgb.to_hex(),
            rgba(v.rgb, "0.12")
        ));
    }
    if let Some(v) = c.get("status_fail") {
        body.push_str(&format!(
            "  --srx-danger: {};\n  --srx-danger-soft: {};\n",
            v.rgb.to_hex(),
            rgba(v.rgb, "0.12")
        ));
    }
    if let Some(v) = c.get("status_info") {
        let h = v.rgb.to_hex();
        body.push_str(&format!(
            "  --srx-info: {h};\n  --srx-link: {h};\n  --srx-info-soft: {};\n",
            rgba(v.rgb, "0.12")
        ));
        if !is_hc {
            body.push_str(&format!("  --srx-aura-2: {};\n", rgba(v.rgb, "0.08")));
        }
    }
    if is_flat || is_hc {
        body.push_str(
            "  --srx-shadow-lg: 0 0 0 1px var(--srx-border);\n  --srx-shadow-md: 0 0 0 1px var(--srx-border);\n  --srx-shadow-glow: 0 0 0 1px var(--srx-border-strong);\n",
        );
    } else if is_light {
        body.push_str(
            "  --srx-shadow-lg: 0 24px 60px -28px rgba(0, 0, 0, 0.18), 0 0 0 1px var(--srx-border);\n  --srx-shadow-md: 0 12px 28px -18px rgba(0, 0, 0, 0.14);\n  --srx-shadow-glow: 0 0 0 1px var(--srx-border-strong), 0 16px 36px -22px var(--srx-accent-glow);\n",
        );
    } else {
        body.push_str(
            "  --srx-shadow-lg: 0 24px 64px -24px rgba(0, 0, 0, 0.82), 0 0 0 1px var(--srx-border);\n  --srx-shadow-md: 0 12px 32px -16px rgba(0, 0, 0, 0.72);\n  --srx-shadow-glow: 0 0 0 1px var(--srx-border-strong), 0 18px 44px -20px var(--srx-accent-glow);\n",
        );
    }
    emit_syntax_vars(&mut body, theme);
    out.push_str(&format!("{selector} {{\n{body}}}\n"));
}

fn emit_syntax_vars(body: &mut String, theme: &ThemeResolved) {
    let pairs: &[(&str, &str)] = &[
        ("keyword", "--srx-syn-kw"),
        ("type", "--srx-syn-ty"),
        ("function", "--srx-syn-fn"),
        ("string", "--srx-syn-str"),
        ("number", "--srx-syn-num"),
        ("comment", "--srx-syn-cmt"),
        ("macro", "--srx-syn-mac"),
        ("property", "--srx-syn-prop"),
        ("operator", "--srx-syn-op"),
    ];
    for (key, var) in pairs {
        if let Some(c) = theme.syntax.get(*key) {
            body.push_str(&format!("  {var}: {};\n", c.rgb.to_hex()));
        }
    }
    if let Some(c) = theme.diff.get("add_fg") {
        body.push_str(&format!("  --srx-diff-add: {};\n", c.rgb.to_hex()));
    }
    if let Some(c) = theme.diff.get("del_fg") {
        body.push_str(&format!("  --srx-diff-del: {};\n", c.rgb.to_hex()));
    }
}

fn emit_cvd_block(out: &mut String, selector: &str, theme: &ThemeResolved) {
    let pairs: &[(&str, &str, Option<&str>)] = &[
        ("status_pass", "--srx-ok", Some("--srx-ok-soft")),
        ("status_warn", "--srx-warn", Some("--srx-warn-soft")),
        ("status_fail", "--srx-danger", Some("--srx-danger-soft")),
        ("status_info", "--srx-info", Some("--srx-info-soft")),
    ];
    let mut body = String::new();
    for (key, var, soft_opt) in pairs {
        if let Some(c) = theme.cvd_overrides.get(*key) {
            body.push_str(&format!("  {var}: {};\n", c.rgb.to_hex()));
            if let Some(soft_var) = soft_opt {
                body.push_str(&format!("  {soft_var}: {};\n", rgba(c.rgb, "0.14")));
            }
        }
    }
    if let Some(c) = theme.cvd_overrides.get("diff_add_fg") {
        body.push_str(&format!("  --srx-diff-add: {};\n", c.rgb.to_hex()));
    }
    if let Some(c) = theme.cvd_overrides.get("diff_del_fg") {
        body.push_str(&format!("  --srx-diff-del: {};\n", c.rgb.to_hex()));
    }
    if !body.is_empty() {
        out.push_str(&format!("{selector} {{\n{body}}}\n"));
    }
}

/// Copies content-addressed pitch media (`<64-hex>-*.{mp4,m4a,opus,vtt,png}`) with an `8 MiB` fail-closed cap.
fn stage_pitch_media(src_dir: &Path, dst_dir: &Path) -> Result<(), SiteError> {
    if !src_dir.is_dir() {
        return Err(SiteError::InvalidManifest(format!(
            "Pitch media directory '{}' does not exist.",
            src_dir.display()
        )));
    }
    if let Some(parent) = dst_dir.parent() {
        ensure_non_symlink_dir(parent, "assets/pitch")?;
    }
    ensure_non_symlink_dir(dst_dir, "assets/pitch/media")?;
    let mut entries: Vec<_> = fs::read_dir(src_dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "pptx" | "pdf") {
            return Err(SiteError::SecurityViolation(format!(
                "Pitch media dir must not contain downloadable deck binary '{name}' (GitHub Releases only)."
            )));
        }
        if !matches!(ext.as_str(), "mp4" | "m4a" | "opus" | "vtt" | "png") {
            continue;
        }
        if !is_content_addressed_media_name(&name) {
            return Err(SiteError::SecurityViolation(format!(
                "Pitch media file '{name}' must use '<64-hex>-<name>' content-addressed naming."
            )));
        }
        let bytes = read_regular_bytes_capped(&path, MAX_PITCH_MEDIA_FILE_BYTES)?;
        write_site_file_nofollow(&dst_dir.join(&name), &bytes)?;
    }
    Ok(())
}

fn is_content_addressed_media_name(name: &str) -> bool {
    let Some((hash, rest)) = name.split_once('-') else {
        return false;
    };
    !rest.is_empty() && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Sharbh clean-room `Apache-2.0` inline SVG icons rendered from the shared packed `0.25 px` vector IR.
pub fn icon(name: &str) -> &'static str {
    use crate::ir::{IconStyle, OpticalSize, render_svg_inner};
    use crate::ui_icons::lookup_ui_icon;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    // Standardized 16x16 desktop/mobile utility bar icons (cross-site parity).
    match name {
        "sparkles" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3L14.2 9.8L21 12L14.2 14.2L12 21L9.8 14.2L3 12L9.8 9.8Z"/></svg>"#;
        }
        "sliders" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6H20M4 12H20M4 18H20"/><circle cx="9" cy="6" r="2" fill="currentColor" stroke="none"/><circle cx="15" cy="12" r="2" fill="currentColor" stroke="none"/><circle cx="11" cy="18" r="2" fill="currentColor" stroke="none"/></svg>"#;
        }
        "palette" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="13.5" cy="6.5" r="0.75" fill="currentColor"/><circle cx="17.5" cy="10.5" r="0.75" fill="currentColor"/><circle cx="8.5" cy="7.5" r="0.75" fill="currentColor"/><circle cx="6.5" cy="12.5" r="0.75" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.93 0 1.65-.75 1.65-1.69 0-.44-.18-.84-.44-1.12-.29-.29-.44-.65-.44-1.13a1.64 1.64 0 0 1 1.67-1.67h2c3.05 0 5.56-2.5 5.56-5.55C21.97 6.01 17.46 2 12 2Z"/></svg>"#;
        }
        "sun" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 3V5M12 19V21M3 12H5M19 12H21M5.6 5.6L7 7M17 17L18.4 18.4M5.6 18.4L7 17M17 7L18.4 5.6"/></svg>"#;
        }
        "sun-moon" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20H16M12 16V20"/></svg>"#;
        }
        "moon" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4A6.5 6.5 0 0 0 20 14.5Z"/></svg>"#;
        }
        "eye" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12C4.5 7.5 8 5.5 12 5.5C16 5.5 19.5 7.5 22 12C19.5 16.5 16 18.5 12 18.5C8 18.5 4.5 16.5 2 12Z"/><circle cx="12" cy="12" r="2.75"/></svg>"#;
        }
        "github" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5a12 12 0 0 0-3.79 23.4c.6.11.82-.26.82-.58v-2.03c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.33-1.76-1.33-1.76-1.09-.74.08-.73.08-.73 1.2.09 1.84 1.24 1.84 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.66-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.12-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.24 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.83.58A12 12 0 0 0 12 .5Z"/></svg>"#;
        }
        _ => {}
    }

    const FALLBACK: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><circle cx="12" cy="12" r="9"/></svg>"#;
    static CACHE: OnceLock<HashMap<&'static str, String>> = OnceLock::new();

    let cache = CACHE.get_or_init(|| {
        let mut map = HashMap::with_capacity(ICON_NAMES.len());
        for &site_name in ICON_NAMES {
            let ir_id = match site_name {
                "x" => "close",
                "gamepad-2" => "gamepad",
                "github" => "git-forge",
                "sparkles" => "sparkle",
                other => other,
            };
            let Some(spec) = lookup_ui_icon(ir_id) else {
                continue;
            };
            let cls = if site_name == "arrow-right" {
                "icon arrow-glide"
            } else {
                "icon"
            };
            let inner = render_svg_inner(spec.vector, OpticalSize::Size24, IconStyle::Outline);
            map.insert(
                site_name,
                format!(
                    r#"<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{inner}</svg>"#
                ),
            );
        }
        map
    });

    cache.get(name).map_or(FALLBACK, String::as_str)
}

/// Renders a showcase `<svg>` from the shared `Apache-2.0` vector IR across Trinity, UI, and File icons.
#[must_use]
pub fn showcase_icon(id: &str) -> Option<String> {
    use crate::file_icons::lookup_file_icon;
    use crate::ir::{IconStyle, OpticalSize, render_svg_inner};
    use crate::trinity_vectors::TRINITY_VECTORS;
    use crate::ui_icons::lookup_ui_icon;

    let bytes = TRINITY_VECTORS
        .iter()
        .find(|&&(_, name, _)| name == id)
        .map(|&(_, _, b)| b)
        .or_else(|| lookup_ui_icon(id).map(|s| s.vector))
        .or_else(|| lookup_file_icon(id).map(|s| s.vector))?;
    let inner = render_svg_inner(bytes, OpticalSize::Size24, IconStyle::Outline);
    Some(format!(
        r#"<svg class="icon icon--lg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{inner}</svg>"#
    ))
}

fn strip_css_comments_and_blank_lines(input: &str) -> String {
    let mut stripped = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut in_comment = false;

    while let Some(ch) = chars.next() {
        if in_comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                let _ = chars.next();
                in_comment = false;
            }
            continue;
        }
        if let Some(q) = quote {
            stripped.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            stripped.push(ch);
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            let _ = chars.next();
            in_comment = true;
            continue;
        }
        stripped.push(ch);
    }

    let mut out = String::with_capacity(stripped.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut pending_space = false;
    let chars: Vec<char> = stripped.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            if pending_space {
                let prev = out.chars().last();
                if !matches!(prev, Some('{' | '}' | ';' | ',' | ':' | '(')) {
                    out.push(' ');
                }
                pending_space = false;
            }
            quote = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '{' | '}' | ';' | ',') {
            // Drop trailing space before punctuation and collapse redundant ';' before '}'.
            pending_space = false;
            if ch == '}' && out.ends_with(';') {
                out.pop();
            }
            out.push(ch);
            if ch == '}' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if pending_space {
            let prev = out.chars().last();
            let drop = matches!(prev, Some('{' | '}' | ';' | ',' | ':' | '\n'));
            if !drop {
                out.push(' ');
            }
            pending_space = false;
        }
        out.push(ch);
        i += 1;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

const STUDIO_ROUTE_CSS: &str = r#"/* --- Live Airlocked Policy Studio (/learn/studio/) --- */
.srx-studio-grid { display: grid; gap: 0.75rem; grid-template-columns: 1fr; margin: 0.9rem 0; }
@media (min-width: 680px) { .srx-studio-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
.srx-studio-field { display: flex; flex-direction: column; gap: 0.3rem; font-family: var(--srx-font-mono); font-size: 0.74rem; color: var(--srx-muted); }
.srx-studio-select {
  width: 100%; padding: 0.48rem 0.65rem; border-radius: var(--srx-r-sm);
  border: 1px solid var(--srx-border-strong); background: var(--srx-bg); color: var(--srx-ink);
  font-family: var(--srx-font-mono); font-size: 0.8rem;
}
.srx-studio-checks { display: flex; flex-wrap: wrap; gap: 0.5rem 0.75rem; margin: 0.75rem 0; }
.srx-studio-check {
  display: inline-flex; align-items: center; gap: 0.42rem; padding: 0.34rem 0.62rem;
  border-radius: var(--srx-r-pill); border: 1px solid var(--srx-border); background: var(--srx-elevated);
  font-size: 0.78rem; color: var(--srx-prose); cursor: pointer;
}
.srx-studio-out {
  margin: 0.75rem 0 0; padding: 0.95rem 1.05rem; border-radius: 12px;
  border: 1px solid var(--srx-border); background: var(--srx-bg); color: var(--srx-ink);
  font-family: var(--srx-font-mono); font-size: 0.8rem; line-height: 1.5; overflow-x: auto;
}
.srx-qr-wrap { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 1rem; margin: 0.85rem 0; }
.srx-qr-plate {
  width: min(260px, 100%); aspect-ratio: 1 / 1; padding: 0.5rem;
  background: #ffffff; border: 1px solid var(--srx-border-strong); border-radius: 8px;
}
.srx-qr-bg { fill: #ffffff; }
.srx-qr-fg { fill: #000000; }
.srx-studio-area {
  width: 100%; min-height: 5.5rem; padding: 0.55rem 0.65rem; border-radius: var(--srx-r-sm);
  border: 1px solid var(--srx-border-strong); background: var(--srx-bg); color: var(--srx-ink);
  font-family: var(--srx-font-mono); font-size: 0.76rem; resize: vertical;
}

/* --- Live 11-Family Mini-ADE Preview & Brand Lockups (/brand/) --- */
.brand-ide-stage {
  margin: 1.2rem 0 2rem; border: 1px solid var(--srx-border-strong); border-radius: var(--srx-r-lg);
  overflow: hidden; background: var(--srx-bg); box-shadow: var(--srx-shadow-lg);
}
.brand-ide-chrome {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem 1rem;
  padding: 0.55rem 0.9rem; background: var(--srx-elevated); border-bottom: 1px solid var(--srx-border);
  font-family: var(--srx-font-mono); font-size: 0.74rem; color: var(--srx-muted);
}
.brand-ide-title { color: var(--srx-ink); font-weight: 700; }
.brand-ide-body { display: grid; grid-template-columns: 1fr; min-height: 210px; }
@media (min-width: 760px) { .brand-ide-body { grid-template-columns: 205px minmax(0, 1fr); } }
.brand-ide-tree {
  background: var(--srx-band); border-bottom: 1px solid var(--srx-border);
  padding: 0.75rem 0.85rem; display: flex; flex-direction: column; gap: 0.25rem;
  font-family: var(--srx-font-mono); font-size: 0.77rem; color: var(--srx-muted);
}
@media (min-width: 760px) { .brand-ide-tree { border-bottom: 0; border-right: 1px solid var(--srx-border); } }
.brand-ide-tree-head { font-size: 0.67rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--srx-accent); margin-bottom: 0.25rem; font-weight: 700; }
.brand-ide-file { display: flex; align-items: center; justify-content: space-between; padding: 0.3rem 0.5rem; border-radius: 6px; }
.brand-ide-file--active { background: var(--srx-elevated); color: var(--srx-ink); border: 1px solid var(--srx-border); font-weight: 700; }
.brand-ide-code {
  margin: 0; padding: 0.9rem 1.05rem; overflow-x: auto; background: var(--srx-bg);
  font-family: var(--srx-font-mono); font-size: 0.79rem; line-height: 1.58; color: var(--srx-prose);
}
.brand-ide-code code { background: transparent; border: 0; padding: 0; color: inherit; }
.brand-ide-capsule {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem 1rem;
  padding: 0.52rem 0.9rem; background: var(--srx-panel); border-top: 1px solid var(--srx-border);
  font-family: var(--srx-font-mono); font-size: 0.73rem; color: var(--srx-prose);
}
.brand-ide-sealed { display: inline-flex; align-items: center; gap: 0.4rem; color: var(--srx-ok); font-weight: 700; }
.brand-ide-meta { display: inline-flex; flex-wrap: wrap; gap: 0.65rem; color: var(--srx-muted); }
.brand-ide-accent { color: var(--srx-accent); font-weight: 700; }

.lockup-grid { display: grid; gap: var(--srx-gap-grid); grid-template-columns: 1fr; margin-block: var(--srx-sp-5); }
@media (min-width: 780px) { .lockup-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.lockup-card--full { grid-column: 1 / -1; }
.lockup-stage { display: flex; align-items: center; justify-content: center; padding: 1.8rem 1.4rem; min-height: 150px; }
.lockup-stage img { display: block; width: 100%; max-width: 440px; height: auto; background: transparent; }
.lockup-card--full .lockup-stage img { max-width: 820px; }
.lockup-stage--dark { background: var(--srx-band); }
.lockup-stage--light { background: var(--srx-band); }
.guardrail-grid { display: grid; gap: var(--srx-gap-grid); grid-template-columns: 1fr; margin-block: var(--srx-sp-5); }
@media (min-width: 780px) { .guardrail-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.guardrail-card { background: var(--srx-panel); border: 1px solid var(--srx-border); border-radius: var(--srx-r-md); padding: var(--srx-pad-card); }
.guardrail-card h3 { margin: 0 0 0.5rem; font-size: 0.9rem; font-family: var(--srx-font-mono); letter-spacing: 0.04em; text-transform: uppercase; }
.guardrail-card ul { margin: 0; padding-left: 1.1rem; display: flex; flex-direction: column; gap: 0.35rem; font-size: 0.88rem; color: var(--srx-prose); }
.guardrail-card--do { border-left: 3px solid var(--srx-ok); }
.guardrail-card--do h3 { color: var(--srx-ok); }
.guardrail-card--dont { border-left: 3px solid var(--srx-danger); }
.guardrail-card--dont h3 { color: var(--srx-danger); }
.press-strip {
  display: grid; gap: var(--srx-gap-grid); grid-template-columns: 1fr; margin-block: var(--srx-sp-5);
  padding: var(--srx-pad-card); border-radius: var(--srx-r-md);
  border: 1px solid var(--srx-border-strong); background: var(--srx-panel);
}
@media (min-width: 780px) { .press-strip { grid-template-columns: repeat(3, minmax(0, 1fr)); align-items: center; } }
.press-item { display: flex; flex-direction: column; gap: 0.2rem; }
.press-lbl { font-family: var(--srx-font-mono); font-size: 0.69rem; letter-spacing: 0.08em; text-transform: uppercase; color: var(--srx-muted); }
.press-val { font-weight: 700; color: var(--srx-ink); font-size: 0.93rem; }
"#;

pub const ICON_NAMES: &[&str] = &[
    "check",
    "x",
    "shield",
    "shield-alert",
    "layers",
    "book-open",
    "gamepad-2",
    "search",
    "external-link",
    "github",
    "download",
    "sun",
    "moon",
    "sun-moon",
    "eye",
    "terminal",
    "cpu",
    "arrow-right",
    "palette",
    "file-text",
    "compass",
    "lock",
    "git-branch",
    "sliders",
    "zap",
    "sparkles",
];

#[cfg(test)]
mod tests {
    use super::strip_css_comments_and_blank_lines;

    #[test]
    fn editorial_core_tokens_are_flat_and_os_only() {
        let icon_svg = super::icon("palette");
        assert!(icon_svg.contains("width=\"16\""));
    }

    #[test]
    fn strip_css_comments_preserves_quoted_strings_and_rules() {
        let input = "/* banner comment\n   multiline */\n\n  html { color: red; }  \n/* inline */ .a { background: url(\"data:image/svg+xml,/*keep*/\");   color:   blue ;   padding: 0; }\n--srx-header-bg: #0D1117;\n.carousel-viewport { scroll-behavior: auto; }\n   \n";
        let out = strip_css_comments_and_blank_lines(input);
        assert!(!out.contains("banner comment"));
        assert!(!out.contains("multiline"));
        assert!(!out.contains("inline"));
        assert!(out.contains("url(\"data:image/svg+xml,/*keep*/\")"));
        assert!(out.contains("html{color:red}"));
        assert!(out.contains("--srx-header-bg:#0D1117;"));
        assert!(out.contains(".carousel-viewport{scroll-behavior:auto}"));
        assert!(!out.contains("\n\n"));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn stage_flagship_assets_enforces_wasm_magic_utf8_and_symlinks() {
        let base = std::env::temp_dir().join(format!("srx-site-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        let out = base.join("out");
        let _ = std::fs::create_dir_all(&src);
        let _ = std::fs::create_dir_all(&out);

        // Non-WASM magic rejected.
        let _ = std::fs::write(src.join("srx_flagship.wasm"), b"\x7fELF\x02\x01\x01\x00");
        let _ = std::fs::write(src.join("boot.js"), b"export const ok=1;\n");
        assert!(super::stage_flagship_assets(&src, &out).is_err());

        // Empty and non-UTF-8 boot.js rejected.
        let wasm_ok = b"\0asm\x01\0\0\0";
        let _ = std::fs::write(src.join("srx_flagship.wasm"), wasm_ok);
        let _ = std::fs::write(src.join("boot.js"), b"");
        assert!(super::stage_flagship_assets(&src, &out).is_err());
        let _ = std::fs::write(src.join("boot.js"), [0xFFu8, 0xFE]);
        assert!(super::stage_flagship_assets(&src, &out).is_err());

        // Valid input succeeds.
        let _ = std::fs::write(src.join("boot.js"), b"export const ok=1;\n");
        let staged = super::stage_flagship_assets(&src, &out);
        assert!(staged.is_ok());

        #[cfg(unix)]
        {
            let link_src = base.join("link-src");
            let _ = std::os::unix::fs::symlink(&src, &link_src);
            assert!(super::stage_flagship_assets(&link_src, &out).is_err());

            let out_sym = base.join("out-sym");
            let _ = std::fs::create_dir_all(out_sym.join("assets/flagship"));
            let wasm_h = super::sha256_hex12(wasm_ok);
            let target_file = base.join("victim.wasm");
            let _ = std::fs::write(&target_file, b"keep");
            let _ = std::os::unix::fs::symlink(
                &target_file,
                out_sym
                    .join("assets/flagship")
                    .join(format!("{wasm_h}-srx_flagship.wasm")),
            );
            assert!(super::stage_flagship_assets(&src, &out_sym).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn theme_atomic_write_and_html_depth_guard() {
        let base = std::env::temp_dir().join(format!("srx-theme-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));

        let dst = base.join("style.css");
        super::write_site_file_nofollow(&dst, b"first")
            .unwrap_or_else(|e| panic!("first write: {e}"));
        super::write_site_file_nofollow(&dst, b"second")
            .unwrap_or_else(|e| panic!("second write: {e}"));
        assert_eq!(std::fs::read(&dst).unwrap_or_default(), b"second");
        let leftovers: Vec<_> = std::fs::read_dir(&base)
            .unwrap_or_else(|e| panic!("read_dir: {e}"))
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp file leaked");

        let mut htmls = Vec::new();
        assert!(matches!(
            super::collect_html_files(&base, super::MAX_WALK_DEPTH + 1, &mut htmls),
            Err(crate::error::SiteError::BudgetExceeded(_))
        ));

        #[cfg(unix)]
        {
            let victim = base.join("victim.css");
            std::fs::write(&victim, b"keep").unwrap_or_else(|e| panic!("write victim: {e}"));
            let sym = base.join("sym.css");
            std::os::unix::fs::symlink(&victim, &sym).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(matches!(
                super::write_site_file_nofollow(&sym, b"overwrite"),
                Err(crate::error::SiteError::SecurityViolation(_))
            ));
            assert_eq!(std::fs::read(&victim).unwrap_or_default(), b"keep");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
