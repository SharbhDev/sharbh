use crate::cli::SiteTarget;
use crate::error::SiteError;
use crate::{
    MAX_SITE_BINARY_FILE_BYTES, MAX_SITE_TEXT_FILE_BYTES, read_regular_bytes_capped,
    read_regular_utf8_capped,
};
use srx_docgen::tokens::{BrandTokens, Rgb8, ThemeResolved};
use srx_research::sha256::sha256_bytes;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WALK_DEPTH: usize = 64;
static TEMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_regular_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), SiteError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(SiteError::SecurityViolation(format!(
                "Refusing to overwrite non-regular or symlink destination '{}'.",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(SiteError::Io(e)),
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "Destination parent '{}' must be a regular non-symlink directory.",
            parent.display()
        )));
    }
    let seq = TEMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".srx-site-tmp-{}-{nanos}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SiteError::Io(e));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SiteError::Io(e));
    }
    Ok(())
}

pub const SITE_CSS: &str = include_str!("../assets/tokens.css");
pub const NX_CSS: &str = include_str!("../assets/nx.css");
pub const ARCADE_CSS: &str = include_str!("../assets/arcade.css");
pub const FLAGSHIP_CSS: &str = include_str!("../assets/flagship.css");
pub const PITCH_CSS: &str = include_str!("../assets/pitch.css");
pub const PREFS_JS_REL: &str = "assets/prefs.js";
pub const PREFS_JS: &str = "(()=>{try{const s=localStorage,g=[[\"srx-morph\",\"srx_morph\"],[\"srx-theme\",\"srx_theme\"],[\"srx-density\",\"srx_density\"]];g.forEach(([n,k])=>{const r=s.getItem(k),v=k===\"srx_theme\"&&r===\"fam-nalanda\"?\"theme-parchment\":r,e=v&&document.getElementById(v);if(e&&e.name===n)e.checked=true;});const c=document.getElementById(\"cvd-safe\");if(c&&s.getItem(\"srx_cvd\")===\"1\")c.checked=true;document.addEventListener(\"change\",ev=>{const t=ev.target;if(!t||!t.id)return;for(const[n,k]of g){if(t.name===n&&t.checked){s.setItem(k,t.id);return;}}if(t.id===\"cvd-safe\")s.setItem(\"srx_cvd\",t.checked?\"1\":\"0\");});}catch(_){}})();";

/// Returns the deterministic SHA-256 SRI hash for `assets/prefs.js`.
pub fn prefs_js_sri() -> String {
    sha256_sri(PREFS_JS.as_bytes())
}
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
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{}' must be a regular non-symlink directory.",
            dir.display()
        )));
    }
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{}' must be a regular non-symlink directory.",
            dir.display()
        )));
    }
    Ok(())
}

fn write_site_file_nofollow(path: &Path, bytes: &[u8]) -> Result<(), SiteError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SiteError::SecurityViolation(format!(
            "destination '{}' must not be a symlink or non-regular file.",
            path.display()
        )));
    }
    fs::write(path, bytes)?;
    Ok(())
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
    write_site_file_nofollow(&assets_dir.join("flagship.css"), FLAGSHIP_CSS.as_bytes())?;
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
    write_regular_atomic_nofollow(&dst_dir.join(&wasm_name), &wasm_bytes)?;
    write_regular_atomic_nofollow(&dst_dir.join(&boot_name), &boot_bytes)?;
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

/// Canonical 11-family Sharbh Trinity registry:
/// `(radio_id, family_slug, display_name, subtitle, dark_slug, light_slug)`.
pub const THEME_FAMILIES: &[(&str, &str, &str, &str, &str, &str)] = &[
    (
        "fam-sharbh",
        "sharbh",
        "Sharbh",
        "Sovereign Forge",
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
        "fam-nalanda",
        "nalanda",
        "Nalanda",
        "Fired Terracotta",
        "nalanda-dark",
        "nalanda-light",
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
    let assets_dir = out_dir.join("assets");
    fs::create_dir_all(&assets_dir)?;
    let mut core_css = String::new();
    if let Some(fdir) = fonts_dir {
        let (_emitted, font_css) = crate::webfont::stage_webfonts(fdir, &assets_dir)?;
        core_css.push_str(&font_css);
        core_css.push('\n');
    }
    core_css.push_str(SITE_CSS);
    core_css.push('\n');
    core_css.push_str(NX_CSS);
    let mut studio_css = String::from(
        "/* --- /brand/ 10-Family Trinity Studio + High Contrast + 44 CVD States --- */\n",
    );
    let bt = tokens.ok_or_else(|| {
        SiteError::InvalidManifest(
            "write_theme_and_assets requires parsed BrandTokens (fail-closed).".to_owned(),
        )
    })?;
    core_css.push('\n');
    core_css.push_str(&emit_core_token_css(bt));
    studio_css.push_str(&emit_studio_token_css(bt));
    let compacted = strip_css_comments_and_blank_lines(&core_css);
    write_regular_atomic_nofollow(&assets_dir.join("site.css"), compacted.as_bytes())?;
    write_regular_atomic_nofollow(&assets_dir.join("studio.css"), studio_css.as_bytes())?;
    write_regular_atomic_nofollow(&assets_dir.join("prefs.js"), PREFS_JS.as_bytes())?;
    if target == SiteTarget::Website {
        write_regular_atomic_nofollow(&assets_dir.join("pitch.css"), PITCH_CSS.as_bytes())?;
        let pitch_src = repo_root.join("pitch/assets");
        if pitch_src.is_dir() {
            let pitch_dst = assets_dir.join("pitch");
            fs::create_dir_all(&pitch_dst)?;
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
                    write_regular_atomic_nofollow(&pitch_dst.join(entry.file_name()), &bytes)?;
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
        fs::create_dir_all(&arcade_dst)?;
        write_regular_atomic_nofollow(&arcade_dst.join("srx_arcade.wasm"), &wasm_bytes)?;
        write_regular_atomic_nofollow(&arcade_dst.join("boot.js"), &boot_bytes)?;
        write_regular_atomic_nofollow(&assets_dir.join("arcade.css"), ARCADE_CSS.as_bytes())?;
        arcade_integrity = Some(ArcadeIntegrity {
            boot_js_sri: sha256_sri(&boot_bytes),
            wasm_sri: sha256_sri(&wasm_bytes),
        });
    }

    let brand_src = repo_root.join("brand/assets");
    let brand_dst = assets_dir.join("brand");
    fs::create_dir_all(&brand_dst)?;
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
                write_regular_atomic_nofollow(&brand_dst.join(name), &bytes)?;
            }
        }
    }

    let print_src = repo_root.join("brand/print");
    if print_src.is_dir() {
        let print_dst = assets_dir.join("print");
        fs::create_dir_all(&print_dst)?;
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
                write_regular_atomic_nofollow(&print_dst.join(entry.file_name()), &bytes)?;
            }
        }
    }

    let journeys_src = repo_root.join("journeys/generated/svg");
    if journeys_src.is_dir() {
        let journeys_dst = assets_dir.join("journeys");
        fs::create_dir_all(&journeys_dst)?;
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
                fs::write(journeys_dst.join(entry.file_name()), bytes)?;
            }
        }
    }

    if target == SiteTarget::Website {
        let wall_src = repo_root.join("brand/wallpapers");
        if wall_src.is_dir() {
            let wall_dst = assets_dir.join("wallpapers");
            fs::create_dir_all(&wall_dst)?;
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
                    write_regular_atomic_nofollow(&wall_dst.join(name), &bytes)?;
                }
            }
        }
    }
    Ok(arcade_integrity)
}

/// Removes files in `out_dir/assets/brand` not referenced by any HTML or `assets/site.css`.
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

    let mut scan_files = Vec::new();
    collect_html_files(out_dir, 0, &mut scan_files)?;
    for css_name in [
        "assets/site.css",
        "assets/studio.css",
        "assets/arcade.css",
        "assets/flagship.css",
    ] {
        let css_path = out_dir.join(css_name);
        if fs::symlink_metadata(&css_path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        {
            scan_files.push(css_path);
        }
    }

    let mut referenced = HashSet::new();
    let mut remaining: Vec<(&str, String)> = candidates
        .iter()
        .map(|(name, _)| (name.as_str(), format!("assets/brand/{name}")))
        .collect();

    for path in scan_files {
        if remaining.is_empty() {
            break;
        }
        let Ok(content) = read_regular_utf8_capped(&path, MAX_SITE_TEXT_FILE_BYTES) else {
            continue;
        };
        remaining.retain(|(name, needle)| {
            if content.contains(needle.as_str()) {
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

fn collect_html_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<std::path::PathBuf>,
) -> Result<(), SiteError> {
    if depth > MAX_WALK_DEPTH {
        return Err(SiteError::SecurityViolation(format!(
            "HTML asset scan depth exceeds {MAX_WALK_DEPTH} at '{}'.",
            dir.display()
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

fn emit_core_token_css(bt: &BrandTokens) -> String {
    let mut out = String::from(
        "/* --- Default Sharbh Precision Foundry chrome, syntax, diff & CVD tokens from brand/tokens.toml --- */\n",
    );
    let mut auto_light_body = String::new();
    let mut swatch_dot = String::new();

    if let Some(theme) = bt.themes.get("sharbh-dark") {
        emit_chrome_block(&mut out, ":root", theme, false, false);
        emit_sharbh_extras(&mut out, ":root", theme, false);
        emit_cvd_block(&mut out, ":root:has(#cvd-safe:checked)", theme);
        if let (Some(canvas), Some(accent)) = (
            theme.chrome.get("bg_canvas"),
            theme.chrome.get("accent_primary"),
        ) {
            swatch_dot = format!(
                ".theme-dot--sharbh {{ background: linear-gradient(135deg, {} 50%, {} 50%); }}\n",
                canvas.rgb.to_hex(),
                accent.rgb.to_hex()
            );
        }
    }
    if let Some(theme) = bt.themes.get("sharbh-light") {
        let auto_sel = "  :root:has(#theme-auto:checked), :root:not(:has(.theme-radio))";
        emit_chrome_block(&mut auto_light_body, auto_sel, theme, false, false);
        emit_sharbh_extras(&mut auto_light_body, auto_sel, theme, true);
        emit_cvd_block(
            &mut auto_light_body,
            "  :root:has(#theme-auto:checked):has(#cvd-safe:checked)",
            theme,
        );
        let light_sel = ":root:has(#theme-light:checked)";
        emit_chrome_block(&mut out, light_sel, theme, false, false);
        emit_sharbh_extras(&mut out, light_sel, theme, true);
        emit_cvd_block(
            &mut out,
            ":root:has(#theme-light:checked):has(#cvd-safe:checked)",
            theme,
        );
    }

    if !auto_light_body.is_empty() {
        out.push_str("@media (prefers-color-scheme: light) {\n");
        out.push_str(&auto_light_body);
        out.push_str("}\n");
    }
    if !swatch_dot.is_empty() {
        out.push_str(&swatch_dot);
    }
    out
}

fn emit_sharbh_extras(out: &mut String, selector: &str, theme: &ThemeResolved, is_light: bool) {
    let mut body = String::new();
    if let Some(v) = theme.chrome.get("bg_overlay") {
        body.push_str(&format!("  --srx-overlay: {};\n", v.rgb.to_hex()));
    }
    if let Some(v) = theme.chrome.get("fg_inverse") {
        body.push_str(&format!("  --srx-info-ink: {};\n", v.rgb.to_hex()));
    }
    if is_light {
        body.push_str(
            "  --srx-aura-1: transparent;\n  --srx-aura-2: transparent;\n  --srx-accent-hi: #9A3412;\n  --srx-accent-gold: #92400E;\n  --srx-accent-deep: #7C2D12;\n  --srx-specular: rgba(255, 255, 255, 0.9);\n  --srx-grid: rgba(15, 23, 42, 0.04);\n  --srx-grid-major: rgba(194, 65, 12, 0.055);\n",
        );
    } else {
        body.push_str(
            "  --srx-accent-hi: #F59E0B;\n  --srx-accent-gold: #FDE68A;\n  --srx-accent-deep: #C2410C;\n  --srx-specular: rgba(248, 250, 252, 0.08);\n  --srx-grid: rgba(148, 163, 184, 0.045);\n  --srx-grid-major: rgba(253, 230, 138, 0.06);\n",
        );
    }
    out.push_str(&format!("{selector} {{\n{body}}}\n"));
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
            let explicit_sel = format!(":root:has(#{radio_id}:checked):has(#theme-light:checked)");
            emit_chrome_block(&mut out, &explicit_sel, light, is_hc, is_flat);
            let auto_sel = format!("  :root:has(#{radio_id}:checked):has(#theme-auto:checked)");
            emit_chrome_block(&mut auto_light_body, &auto_sel, light, is_hc, is_flat);
        }
    }

    for &(radio_id, _, _, _, dark_slug, light_slug) in &THEME_FAMILIES[1..] {
        if let Some(dark) = bt.themes.get(dark_slug) {
            let sel = format!(":root:has(#{radio_id}:checked):has(#cvd-safe:checked)");
            emit_cvd_block(&mut out, &sel, dark);
        }
        if let Some(light) = bt.themes.get(light_slug) {
            let explicit_sel = format!(
                ":root:has(#{radio_id}:checked):has(#theme-light:checked):has(#cvd-safe:checked)"
            );
            emit_cvd_block(&mut out, &explicit_sel, light);
            let auto_sel = format!(
                "  :root:has(#{radio_id}:checked):has(#theme-auto:checked):has(#cvd-safe:checked)"
            );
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
    fs::create_dir_all(dst_dir)?;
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
        write_regular_atomic_nofollow(&dst_dir.join(&name), &bytes)?;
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
    for line in stripped.split('\n') {
        let trimmed = line.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.is_empty() {
            continue;
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    out
}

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
    "zap",
    "sparkles",
];

#[cfg(test)]
mod tests {
    use super::strip_css_comments_and_blank_lines;

    #[test]
    fn strip_css_comments_preserves_quoted_strings_and_rules() {
        let input = "/* banner comment\n   multiline */\n\n  html { color: red; }  \n/* inline */ .a { background: url(\"data:image/svg+xml,/*keep*/\"); }\n--srx-header-bg: #0D1117;\n.carousel-viewport { scroll-behavior: auto; }\n   \n";
        let out = strip_css_comments_and_blank_lines(input);
        assert!(!out.contains("banner comment"));
        assert!(!out.contains("multiline"));
        assert!(!out.contains("inline"));
        assert!(out.contains("url(\"data:image/svg+xml,/*keep*/\")"));
        assert!(out.contains("html { color: red; }"));
        assert!(out.contains("--srx-header-bg: #0D1117;"));
        assert!(out.contains(".carousel-viewport { scroll-behavior: auto; }"));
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

    use super::*;

    fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-site-theme-{label}-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn write_regular_atomic_nofollow_and_depth_guard() {
        let dir = unique_tmp_dir("atomic");
        let dst = dir.join("site.css");
        let first = write_regular_atomic_nofollow(&dst, b"body {}");
        assert!(first.is_ok(), "expected initial write ok: {first:?}");
        let second = write_regular_atomic_nofollow(&dst, b"body { color: red; }");
        assert!(second.is_ok(), "expected overwrite ok: {second:?}");
        assert_eq!(
            fs::read(&dst).ok().as_deref(),
            Some(b"body { color: red; }".as_slice())
        );

        let mut out = Vec::new();
        let depth_res = collect_html_files(&dir, MAX_WALK_DEPTH + 1, &mut out);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(depth_res, Err(SiteError::SecurityViolation(_))),
            "expected depth guard rejection, got {depth_res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_regular_atomic_nofollow_rejects_symlink_target() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let real = dir.join("real.css");
        let _ = fs::write(&real, b"original");
        let link = dir.join("site.css");
        let _ = symlink(&real, &link);

        let res = write_regular_atomic_nofollow(&link, b"tampered");
        let preserved = fs::read(&real).ok();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(SiteError::SecurityViolation(_))),
            "expected symlink target rejection, got {res:?}"
        );
        assert_eq!(preserved.as_deref(), Some(b"original".as_slice()));
    }
}
