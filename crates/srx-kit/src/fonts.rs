//! On-demand sidecar font verifier and resolver (`VER-SURF-64`, `INV-SURF-02`).
//!
//! Carries `0 B` of embedded font binaries. Verifies SFNT structure, checksums, and
//! clean-room license metadata (failing closed on `OFL` or `Open Font License`), plus
//! optional `MANIFEST.toml` SHA-256 parity before exposing sidecar font paths.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum size accepted for `MANIFEST.toml` (`1 MiB`).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Maximum size accepted for user-global `config.toml` (`64 KiB`).
pub const MAX_USER_CONFIG_BYTES: u64 = 64 * 1024;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0o4000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_safe_font_profile_slug(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_control() || is_invisible_or_bidi(c))
}

pub(crate) fn read_regular_nofollow_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(unix_o_nofollow() | unix_o_nonblock())
            .open(path)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = {
        let pre = fs::symlink_metadata(path)
            .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
        if pre.file_type().is_symlink() || !pre.file_type().is_file() {
            return Err(format!(
                "Refusing symlink or non-regular file {}",
                path.display()
            ));
        }
        if pre.len() > max_bytes {
            return Err(format!(
                "File {} exceeds {max_bytes} byte limit.",
                path.display()
            ));
        }
        OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))?
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular file {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

/// All 14 canonical Sharbh Apache-2.0 Nerd Font sidecar filenames.
pub const SHARBH_NF_EXPECTED_FILES: &[&str] = &[
    "SharbhNerdFont-Regular.ttf",
    "SharbhNerdFont-Bold.ttf",
    "SharbhNerdFont-Italic.ttf",
    "SharbhNerdFont-BoldItalic.ttf",
    "SharbhMonoNerdFont-Regular.ttf",
    "SharbhMonoNerdFont-Bold.ttf",
    "SharbhMonoNerdFont-Italic.ttf",
    "SharbhMonoNerdFont-BoldItalic.ttf",
    "SharbhMonoNerdFontMono-Regular.ttf",
    "SharbhMonoNerdFontMono-Bold.ttf",
    "SharbhMonoNerdFontMono-Italic.ttf",
    "SharbhMonoNerdFontMono-BoldItalic.ttf",
    "SharbhSymbolsNerdFont-Regular.ttf",
    "SharbhSymbolsNerdFontMono-Regular.ttf",
];

/// Expected BSD-3-Clause Go desktop sidecar filenames (`brand/DESIGN.md`).
pub const SHARBH_GO_EXPECTED_FILES: &[&str] = &[
    "Go-Regular.ttf",
    "Go-Bold.ttf",
    "Go-Mono.ttf",
    "Go-Mono-Bold.ttf",
];

/// Non-PII built-in font profile slug (never logs raw OS font names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DesktopFontProfile {
    #[default]
    SystemNative,
    SharbhGo,
    SharbhNf,
    SharbhNfMono,
    Custom,
}

impl DesktopFontProfile {
    /// Parses a profile slug into a privacy-safe built-in enum.
    #[must_use]
    pub fn from_slug(raw: &str) -> Self {
        match raw.trim() {
            "" | "system-native" => Self::SystemNative,
            "sharbh-go" => Self::SharbhGo,
            "sharbh-nf" => Self::SharbhNf,
            "sharbh-nf-mono" => Self::SharbhNfMono,
            _ => Self::Custom,
        }
    }

    /// Returns the canonical non-PII slug string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemNative => "system-native",
            Self::SharbhGo => "sharbh-go",
            Self::SharbhNf => "sharbh-nf",
            Self::SharbhNfMono => "sharbh-nf-mono",
            Self::Custom => "custom",
        }
    }
}

/// Fail-closed fallback reason recorded when sidecar fonts cannot be activated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontFallbackReason {
    SidecarDirMissing,
    SidecarIncomplete,
    LicenseAuditFailed,
    DigestMismatch,
    CustomHostOnly,
}

impl FontFallbackReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SidecarDirMissing => "sidecar_dir_missing",
            Self::SidecarIncomplete => "sidecar_incomplete",
            Self::LicenseAuditFailed => "license_audit_failed",
            Self::DigestMismatch => "digest_mismatch",
            Self::CustomHostOnly => "custom_host_only",
        }
    }
}

/// Verified on-disk sidecar font asset metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSidecarFont {
    pub file: String,
    pub path: PathBuf,
    pub sha256: String,
    pub license_summary: String,
}

/// Resolved font configuration backed by OS stacks or verified sidecars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFontProfile {
    pub requested: DesktopFontProfile,
    pub effective: DesktopFontProfile,
    pub ui_family: &'static str,
    pub mono_family: &'static str,
    pub sidecar_fonts: Vec<VerifiedSidecarFont>,
    pub fallback_reason: Option<FontFallbackReason>,
}

impl Default for ResolvedFontProfile {
    fn default() -> Self {
        Self::system_native(DesktopFontProfile::SystemNative, None)
    }
}

impl ResolvedFontProfile {
    fn system_native(
        requested: DesktopFontProfile,
        fallback_reason: Option<FontFallbackReason>,
    ) -> Self {
        Self {
            requested,
            effective: DesktopFontProfile::SystemNative,
            ui_family: "system-ui",
            mono_family: "ui-monospace",
            sidecar_fonts: Vec::new(),
            fallback_reason,
        }
    }
}

/// Computes lowercase SHA-256 hex digest using workspace `sha2`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

/// Audits a TrueType `.ttf` byte slice for valid SFNT structure, whole-font checksum,
/// and clean-room `name` table IDs `0, 8, 10, 13, 14` (rejecting `OFL` / `Open Font License`).
pub fn audit_ttf_cleanroom(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() as u64 > MAX_SIDECAR_FONT_BYTES {
        return Err(format!(
            "SFNT file exceeds {MAX_SIDECAR_FONT_BYTES} byte limit"
        ));
    }
    if bytes.len() < 12 {
        return Err("SFNT file too short".to_owned());
    }
    let sfnt_ver = read_u32(bytes, 0)?;
    if sfnt_ver != 0x0001_0000 && sfnt_ver != 0x7472_7565 {
        return Err(format!("unsupported SFNT signature 0x{sfnt_ver:08X}"));
    }
    let num_tables = usize::from(read_u16(bytes, 4)?);
    if num_tables == 0 || num_tables > 512 {
        return Err("SFNT table count out of bounds".to_owned());
    }
    let dir_end = num_tables
        .checked_mul(16)
        .and_then(|n| n.checked_add(12))
        .ok_or_else(|| "SFNT directory size overflow".to_owned())?;
    if bytes.len() < dir_end {
        return Err("SFNT directory truncated".to_owned());
    }

    let mut name_slice: Option<&[u8]> = None;
    for i in 0..num_tables {
        let base = 12 + i * 16;
        let tag = &bytes[base..base + 4];
        let off = read_u32(bytes, base + 8)? as usize;
        let len = read_u32(bytes, base + 12)? as usize;
        let end = off
            .checked_add(len)
            .ok_or_else(|| "SFNT offset overflow".to_owned())?;
        let slice = bytes
            .get(off..end)
            .ok_or_else(|| "SFNT table extends past EOF".to_owned())?;
        if tag == b"name" {
            if name_slice.is_some() {
                return Err("duplicate SFNT name table".to_owned());
            }
            name_slice = Some(slice);
        }
    }

    if sfnt_checksum(bytes) != 0xB1B0_AFBA {
        return Err("SFNT whole-font checksum mismatch".to_owned());
    }

    let name = name_slice.ok_or_else(|| "SFNT missing name table".to_owned())?;
    if name.len() < 6 {
        return Err("SFNT name table truncated".to_owned());
    }
    let count = usize::from(read_u16(name, 2)?);
    let str_off = usize::from(read_u16(name, 4)?);
    let mut license_summary = String::new();

    for i in 0..count {
        let rec = 6 + i * 12;
        if rec + 12 > name.len() {
            return Err("SFNT name record truncated".to_owned());
        }
        let platform_id = read_u16(name, rec)?;
        let name_id = read_u16(name, rec + 6)?;
        if !matches!(name_id, 0 | 8 | 10 | 13 | 14) {
            continue;
        }
        let len = usize::from(read_u16(name, rec + 8)?);
        let off = usize::from(read_u16(name, rec + 10)?);
        let start = str_off
            .checked_add(off)
            .ok_or_else(|| "SFNT name string offset overflow".to_owned())?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| "SFNT name string end overflow".to_owned())?;
        let Some(raw) = name.get(start..end) else {
            return Err("SFNT name string extends past table".to_owned());
        };
        let text = if platform_id == 3 || platform_id == 0 {
            let mut units = Vec::with_capacity(raw.len() / 2);
            let mut j = 0usize;
            while j + 1 < raw.len() {
                units.push(u16::from_be_bytes([raw[j], raw[j + 1]]));
                j += 2;
            }
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        let sanitized: String = text
            .chars()
            .filter(|c| *c != '\0' && !c.is_control() && !is_invisible_or_bidi(*c))
            .collect();
        let upper = sanitized.to_ascii_uppercase();
        if upper.contains("OFL") || upper.contains("OPEN FONT LICENSE") {
            return Err(format!("forbidden OFL license in name[{name_id}]"));
        }
        if name_id == 13 && license_summary.is_empty() {
            license_summary = sanitized;
        }
    }

    if license_summary.is_empty() {
        license_summary = "unlabeled-cleanroom".to_owned();
    }
    Ok(license_summary)
}

/// Returns the platform-standard per-user install directory for Sharbh fonts.
#[must_use]
pub fn user_font_install_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Library/Fonts/Sharbh"))
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("fonts/sharbh"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".local/share/fonts/sharbh"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(|l| PathBuf::from(l).join("Microsoft\\Windows\\Fonts"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

/// Returns standard bundle and OS user font search directories for sidecar fonts.
/// Honors `SRX_FONT_DIR` first when set and non-empty.
#[must_use]
pub fn default_sidecar_font_dirs(exe_path: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };
    if let Some(override_dir) = std::env::var_os("SRX_FONT_DIR").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(override_dir));
    }
    if let Some(exe) = exe_path {
        if let Ok(canon) = fs::canonicalize(exe)
            && let Some(parent) = canon.parent()
        {
            push_unique(parent.join("../Resources/Fonts"));
            push_unique(parent.join("../share/fonts/sharbh"));
            push_unique(parent.join("fonts"));
        }
        if let Some(parent) = exe.parent() {
            push_unique(parent.join("../Resources/Fonts"));
            push_unique(parent.join("../share/fonts/sharbh"));
            push_unique(parent.join("fonts"));
        }
    }
    if let Some(user_dir) = user_font_install_dir() {
        push_unique(user_dir);
    }
    #[cfg(target_os = "linux")]
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(home).join(".local/share/fonts/sharbh"));
    }
    dirs
}

/// Resolves and verifies a font profile against `search_dirs` (`VER-SURF-64`).
#[must_use]
pub fn resolve_desktop_font_profile(
    raw_slug: &str,
    search_dirs: &[PathBuf],
) -> ResolvedFontProfile {
    let requested = DesktopFontProfile::from_slug(raw_slug);
    let (expected_files, ui_family, mono_family) = match requested {
        DesktopFontProfile::SystemNative => {
            return ResolvedFontProfile::system_native(requested, None);
        }
        DesktopFontProfile::Custom => {
            return ResolvedFontProfile::system_native(
                requested,
                Some(FontFallbackReason::CustomHostOnly),
            );
        }
        DesktopFontProfile::SharbhGo => (SHARBH_GO_EXPECTED_FILES, "Go", "Go Mono"),
        DesktopFontProfile::SharbhNf => (
            SHARBH_NF_EXPECTED_FILES,
            "Sharbh Nerd Font",
            "Sharbh Mono Nerd Font",
        ),
        DesktopFontProfile::SharbhNfMono => (
            SHARBH_NF_EXPECTED_FILES,
            "Sharbh Nerd Font",
            "Sharbh Mono Nerd Font Mono",
        ),
    };

    let mut last_reason = FontFallbackReason::SidecarDirMissing;
    for dir in search_dirs {
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("MANIFEST.toml");
        let manifest_hashes = match fs::symlink_metadata(&manifest_path) {
            Ok(_) => {
                let Ok(raw) = read_regular_nofollow_capped(&manifest_path, MAX_MANIFEST_BYTES)
                else {
                    last_reason = FontFallbackReason::DigestMismatch;
                    continue;
                };
                let Ok(txt) = String::from_utf8(raw) else {
                    last_reason = FontFallbackReason::DigestMismatch;
                    continue;
                };
                Some(parse_manifest_hashes(&txt))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                last_reason = FontFallbackReason::DigestMismatch;
                continue;
            }
        };
        let mut verified = Vec::with_capacity(expected_files.len());
        let mut dir_failed: Option<FontFallbackReason> = None;

        for &file in expected_files {
            let path = dir.join(file);
            let Ok(bytes) = read_regular_nofollow_capped(&path, MAX_SIDECAR_FONT_BYTES) else {
                dir_failed = Some(FontFallbackReason::SidecarIncomplete);
                break;
            };
            let Ok(license_summary) = audit_ttf_cleanroom(&bytes) else {
                dir_failed = Some(FontFallbackReason::LicenseAuditFailed);
                break;
            };
            let digest = sha256_hex(&bytes);
            if let Some(ref map) = manifest_hashes
                && let Some(expected_sha) = map.get(file)
                && expected_sha != &digest
            {
                dir_failed = Some(FontFallbackReason::DigestMismatch);
                break;
            }
            verified.push(VerifiedSidecarFont {
                file: file.to_owned(),
                path,
                sha256: digest,
                license_summary,
            });
        }

        if let Some(reason) = dir_failed {
            last_reason = reason;
            continue;
        }
        return ResolvedFontProfile {
            requested,
            effective: requested,
            ui_family,
            mono_family,
            sidecar_fonts: verified,
            fallback_reason: None,
        };
    }

    ResolvedFontProfile::system_native(requested, Some(last_reason))
}

/// Maximum size accepted for a single on-disk sidecar font binary (`16 MiB`).
pub const MAX_SIDECAR_FONT_BYTES: u64 = 16 * 1024 * 1024;

/// Re-reads, verifies SHA-256 parity (TOCTOU guard), and re-audits clean-room license metadata
/// for every resolved sidecar font before passing raw bytes to a GPU text system (`VER-SURF-64`).
///
/// # Errors
/// Returns an error if any sidecar is missing, oversized, non-regular, altered since resolution,
/// or fails clean-room SFNT auditing.
pub fn load_verified_sidecar_font_bytes(
    profile: &ResolvedFontProfile,
) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::with_capacity(profile.sidecar_fonts.len());
    for font in &profile.sidecar_fonts {
        let bytes = read_regular_nofollow_capped(&font.path, MAX_SIDECAR_FONT_BYTES)?;
        let digest = sha256_hex(&bytes);
        if digest != font.sha256 {
            return Err(format!(
                "Sidecar font TOCTOU digest mismatch for {} (expected {}, got {digest}).",
                font.file, font.sha256
            ));
        }
        let _ = audit_ttf_cleanroom(&bytes)
            .map_err(|e| format!("Sidecar font license audit failed for {}: {e}", font.file))?;
        out.push(bytes);
    }
    Ok(out)
}

/// Parses `[fonts] font_profile = "..."` from user-global TOML text without external crates.
#[must_use]
pub fn read_user_global_font_profile_from_text(toml_text: &str) -> Option<String> {
    let mut in_fonts = false;
    for raw in toml_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_fonts = line[1..line.len() - 1].trim() == "fonts";
            continue;
        }
        if in_fonts
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "font_profile"
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if is_safe_font_profile_slug(val) {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Reads the user's configured font profile slug from `SRX_FONT_PROFILE` or user-global
/// `config.toml` only — never from untrusted repository `.srx/config.toml` (`INV-SURF-02`).
#[must_use]
pub fn read_user_global_font_profile() -> Option<String> {
    if let Some(env_slug) = std::env::var("SRX_FONT_PROFILE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| is_safe_font_profile_slug(s))
    {
        return Some(env_slug);
    }
    let config_path = user_global_config_path()?;
    let raw = read_regular_nofollow_capped(&config_path, MAX_USER_CONFIG_BYTES).ok()?;
    let text = String::from_utf8(raw).ok()?;
    read_user_global_font_profile_from_text(&text)
}

pub(crate) fn user_global_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("srx").join("config.toml"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("srx").join("config.toml"));
        }
        std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| {
            PathBuf::from(h)
                .join(".config")
                .join("srx")
                .join("config.toml")
        })
    }
}

/// Parses `file = "..."` and `sha256 = "..."` pairs from `[[fonts]]` entries in `MANIFEST.toml`.
#[must_use]
fn is_safe_manifest_filename(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= 128
        && !file.contains('/')
        && !file.contains('\\')
        && !file.contains("..")
        && !file
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
}

pub fn parse_manifest_hashes(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut in_fonts = false;
    let mut cur_file: Option<String> = None;
    let mut cur_sha: Option<String> = None;
    let flush =
        |f: &mut Option<String>, s: &mut Option<String>, out: &mut BTreeMap<String, String>| {
            if let (Some(file), Some(sha)) = (f.take(), s.take())
                && is_safe_manifest_filename(&file)
            {
                // Preserve malformed/non-hex digests as-is (normalized lowercase) so callers
                // fail closed with DigestMismatch rather than treating the entry as absent.
                out.insert(file, sha.to_ascii_lowercase());
            }
        };
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[fonts]]" {
            flush(&mut cur_file, &mut cur_sha, &mut map);
            in_fonts = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut cur_file, &mut cur_sha, &mut map);
            in_fonts = false;
            continue;
        }
        if in_fonts && let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "file" {
                cur_file = Some(val.to_owned());
            } else if key == "sha256" {
                cur_sha = Some(val.to_owned());
            }
        }
    }
    flush(&mut cur_file, &mut cur_sha, &mut map);
    map
}

fn sfnt_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i < data.len() {
        let b0 = data.get(i).copied().unwrap_or(0);
        let b1 = data.get(i + 1).copied().unwrap_or(0);
        let b2 = data.get(i + 2).copied().unwrap_or(0);
        let b3 = data.get(i + 3).copied().unwrap_or(0);
        sum = sum.wrapping_add(u32::from_be_bytes([b0, b1, b2, b3]));
        i += 4;
    }
    sum
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, String> {
    let b = data
        .get(off..off + 2)
        .ok_or_else(|| format!("unexpected EOF at {off}"))?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let b = data
        .get(off..off + 4)
        .ok_or_else(|| format!("unexpected EOF at {off}"))?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_ttf(license: &str) -> Vec<u8> {
        let mut name = Vec::new();
        let lic_bytes: Vec<u8> = license.encode_utf16().flat_map(u16::to_be_bytes).collect();
        name.extend_from_slice(&0u16.to_be_bytes());
        name.extend_from_slice(&1u16.to_be_bytes());
        name.extend_from_slice(&18u16.to_be_bytes());
        name.extend_from_slice(&3u16.to_be_bytes());
        name.extend_from_slice(&1u16.to_be_bytes());
        name.extend_from_slice(&0x0409u16.to_be_bytes());
        name.extend_from_slice(&13u16.to_be_bytes());
        name.extend_from_slice(&(lic_bytes.len() as u16).to_be_bytes());
        name.extend_from_slice(&0u16.to_be_bytes());
        name.extend_from_slice(&lic_bytes);
        while !name.len().is_multiple_of(4) {
            name.push(0);
        }

        let mut head = vec![0u8; 54];
        head[12..16].copy_from_slice(&0x5F0F_3CF5u32.to_be_bytes());
        let head_off = 12 + 32;
        let name_off = head_off + 56;
        let mut out = vec![0u8; name_off + name.len()];
        out[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        out[4..6].copy_from_slice(&2u16.to_be_bytes());
        out[12..16].copy_from_slice(b"head");
        out[16..20].copy_from_slice(&sfnt_checksum(&head).to_be_bytes());
        out[20..24].copy_from_slice(&(head_off as u32).to_be_bytes());
        out[24..28].copy_from_slice(&54u32.to_be_bytes());
        out[28..32].copy_from_slice(b"name");
        out[32..36].copy_from_slice(&sfnt_checksum(&name).to_be_bytes());
        out[36..40].copy_from_slice(&(name_off as u32).to_be_bytes());
        out[40..44].copy_from_slice(&(name.len() as u32).to_be_bytes());
        out[head_off..head_off + 54].copy_from_slice(&head);
        out[name_off..name_off + name.len()].copy_from_slice(&name);
        let adj = 0xB1B0_AFBAu32.wrapping_sub(sfnt_checksum(&out));
        out[head_off + 8..head_off + 12].copy_from_slice(&adj.to_be_bytes());
        out
    }

    #[test]
    fn ver_surf_64_audits_mit_and_rejects_ofl_and_digest_mismatch() {
        let mit = synthetic_ttf("Apache-2.0 License");
        assert_eq!(
            audit_ttf_cleanroom(&mit).as_deref(),
            Ok("Apache-2.0 License")
        );

        let ofl = synthetic_ttf("SIL Open Font License 1.1 (OFL-1.1)");
        assert!(audit_ttf_cleanroom(&ofl).is_err());

        let unknown = resolve_desktop_font_profile("Comic Sans Secret", &[]);
        assert_eq!(unknown.requested, DesktopFontProfile::Custom);
        assert_eq!(unknown.effective, DesktopFontProfile::SystemNative);
        assert_eq!(
            unknown.fallback_reason,
            Some(FontFallbackReason::CustomHostOnly)
        );

        let dir = std::env::temp_dir().join(format!("srx-kit-fonts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        for f in SHARBH_NF_EXPECTED_FILES {
            fs::write(dir.join(f), &mit).ok();
        }
        let ok_res = resolve_desktop_font_profile("sharbh-nf", std::slice::from_ref(&dir));
        assert_eq!(ok_res.effective, DesktopFontProfile::SharbhNf);
        assert_eq!(ok_res.sidecar_fonts.len(), 14);
        assert!(ok_res.fallback_reason.is_none());

        fs::write(
            dir.join("MANIFEST.toml"),
            "[[fonts]]\nfile = \"SharbhNerdFont-Regular.ttf\"\nsha256 = \"0000\"\n",
        )
        .ok();
        let bad_sha = resolve_desktop_font_profile("sharbh-nf-mono", std::slice::from_ref(&dir));
        assert_eq!(bad_sha.effective, DesktopFontProfile::SystemNative);
        assert_eq!(
            bad_sha.fallback_reason,
            Some(FontFallbackReason::DigestMismatch)
        );

        fs::write(dir.join("SharbhNerdFont-Regular.ttf"), &ofl).ok();
        let bad_lic = resolve_desktop_font_profile("sharbh-nf", std::slice::from_ref(&dir));
        assert_eq!(bad_lic.effective, DesktopFontProfile::SystemNative);
        assert_eq!(
            bad_lic.fallback_reason,
            Some(FontFallbackReason::LicenseAuditFailed)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ver_surf_64_resolves_bsd3_sharbh_go_sidecars_and_rejects_tampering() {
        let bsd = synthetic_ttf("BSD-3-Clause");
        let bsd_sha = sha256_hex(&bsd);
        let ofl = synthetic_ttf("SIL Open Font License 1.1 (OFL-1.1)");

        let dir = std::env::temp_dir().join(format!("srx-kit-go-fonts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();

        let mut manifest = String::from(
            "schema_version = 1\nprofile = \"sharbh-go\"\nspdx = \"BSD-3-Clause\"\nvariant_count = 4\n",
        );
        for file in SHARBH_GO_EXPECTED_FILES {
            fs::write(dir.join(file), &bsd).ok();
            manifest.push_str(&format!(
                "\n[[fonts]]\nfile = \"{file}\"\nsha256 = \"{bsd_sha}\"\n"
            ));
        }
        fs::write(dir.join("MANIFEST.toml"), &manifest).ok();

        let ok_res = resolve_desktop_font_profile("sharbh-go", std::slice::from_ref(&dir));
        assert_eq!(ok_res.effective, DesktopFontProfile::SharbhGo);
        assert_eq!(ok_res.ui_family, "Go");
        assert_eq!(ok_res.mono_family, "Go Mono");
        assert_eq!(ok_res.sidecar_fonts.len(), 4);
        assert!(ok_res.fallback_reason.is_none());
        for font in &ok_res.sidecar_fonts {
            assert_eq!(font.license_summary, "BSD-3-Clause");
        }

        // Tampered MANIFEST.toml digest triggers DigestMismatch.
        fs::write(
            dir.join("MANIFEST.toml"),
            "[[fonts]]\nfile = \"Go-Mono.ttf\"\nsha256 = \"deadbeef\"\n",
        )
        .ok();
        let bad_sha = resolve_desktop_font_profile("sharbh-go", std::slice::from_ref(&dir));
        assert_eq!(bad_sha.effective, DesktopFontProfile::SystemNative);
        assert_eq!(
            bad_sha.fallback_reason,
            Some(FontFallbackReason::DigestMismatch)
        );

        // OFL-tainted Go-Mono.ttf triggers LicenseAuditFailed.
        fs::write(dir.join("MANIFEST.toml"), &manifest).ok();
        fs::write(dir.join("Go-Mono.ttf"), &ofl).ok();
        let bad_lic = resolve_desktop_font_profile("sharbh-go", std::slice::from_ref(&dir));
        assert_eq!(bad_lic.effective, DesktopFontProfile::SystemNative);
        assert_eq!(
            bad_lic.fallback_reason,
            Some(FontFallbackReason::LicenseAuditFailed)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_verified_sidecar_font_bytes_checks_toctou_and_ofl() {
        let mit = synthetic_ttf("Apache-2.0 License");
        let ofl = synthetic_ttf("SIL Open Font License 1.1 (OFL-1.1)");
        let dir = std::env::temp_dir().join(format!("srx-kit-toctou-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        for file in SHARBH_NF_EXPECTED_FILES {
            fs::write(dir.join(file), &mit).ok();
        }
        let resolved = resolve_desktop_font_profile("sharbh-nf", std::slice::from_ref(&dir));
        assert_eq!(resolved.sidecar_fonts.len(), 14);
        let loaded = load_verified_sidecar_font_bytes(&resolved)
            .unwrap_or_else(|e| panic!("load verified sidecars: {e}"));
        assert_eq!(loaded.len(), 14);
        assert_eq!(loaded[0], mit);

        // Altering a file after resolution must fail closed with TOCTOU digest mismatch.
        fs::write(dir.join("SharbhNerdFont-Regular.ttf"), b"tampered").ok();
        let err = match load_verified_sidecar_font_bytes(&resolved) {
            Ok(_) => panic!("expected TOCTOU mismatch error"),
            Err(msg) => msg,
        };
        assert!(err.contains("TOCTOU"));

        // Replacing with OFL must also fail closed.
        fs::write(dir.join("SharbhNerdFont-Regular.ttf"), &ofl).ok();
        assert!(load_verified_sidecar_font_bytes(&resolved).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_user_global_font_profile_parses_fonts_section_only() {
        let text = "\
[theme]
theme = \"dark\"
font_profile = \"wrong-section\"

[fonts]
# inline comment
font_profile = \"sharbh-nf-mono\" # active profile

[icons]
mode = \"nerd-font\"
";
        assert_eq!(
            read_user_global_font_profile_from_text(text).as_deref(),
            Some("sharbh-nf-mono")
        );
        assert_eq!(
            read_user_global_font_profile_from_text("[theme]\nfont_profile = \"sharbh-nf\"\n"),
            None
        );
        assert_eq!(
            read_user_global_font_profile_from_text("[fonts]\nfont_profile = \"\"\n"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_sidecar_font_dirs_canonicalizes_symlinked_exe() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("srx-kit-font-link-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let real_bin_dir = root.join("Cellar/sharbh/bin");
        let link_bin_dir = root.join("bin");
        fs::create_dir_all(&real_bin_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
        fs::create_dir_all(&link_bin_dir).unwrap_or_else(|e| panic!("mkdir link: {e}"));
        let real_exe = real_bin_dir.join("srx");
        fs::write(&real_exe, b"bin").unwrap_or_else(|e| panic!("write exe: {e}"));
        let link_exe = link_bin_dir.join("srx");
        std::os::unix::fs::symlink(&real_exe, &link_exe).unwrap_or_else(|e| panic!("symlink: {e}"));

        let canon_dir = fs::canonicalize(&real_bin_dir)
            .unwrap_or_else(|e| panic!("canonicalize real_bin_dir: {e}"));
        let expected = canon_dir.join("../share/fonts/sharbh");
        let dirs = default_sidecar_font_dirs(Some(&link_exe));
        assert!(
            dirs.contains(&expected),
            "expected {} in {dirs:?}",
            expected.display()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn audit_ttf_cleanroom_blocks_unicode_tag_ofl_obfuscation() {
        let obfuscated = synthetic_ttf("SIL O\u{E0061}FL 1.1");
        assert!(audit_ttf_cleanroom(&obfuscated).is_err());
        let filler = synthetic_ttf("Open\u{3164} Font License");
        assert!(audit_ttf_cleanroom(&filler).is_err());
    }

    #[test]
    fn parse_manifest_hashes_scopes_to_fonts_and_rejects_traversal() {
        let good_sha = "a".repeat(64);
        let text = format!(
            "[meta]\nfile = \"ignored.ttf\"\nsha256 = \"{good_sha}\"\n\
             [[fonts]]\nfile = \"../evil.ttf\"\nsha256 = \"{good_sha}\"\n\
             [[fonts]]\nfile = \"good.ttf\"\nsha256 = \"{good_sha}\"\n\
             [other]\nfile = \"hijack.ttf\"\nsha256 = \"{good_sha}\"\n"
        );
        let parsed = parse_manifest_hashes(&text);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.get("good.ttf"), Some(&good_sha));
    }
}
