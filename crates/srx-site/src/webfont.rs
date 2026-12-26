//! Zero-new-dependency deterministic WOFF 1.0 encoder and webfont staging for `srx-site`.
//!
//! Reuses `flate2` (RFC 1950 zlib) and `srx_research::sha256::sha256_bytes`.

use crate::error::SiteError;
use crate::{
    MAX_SITE_BINARY_FILE_BYTES, MAX_SITE_TEXT_FILE_BYTES, read_regular_bytes_capped,
    read_regular_utf8_capped,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use srx_research::sha256::sha256_bytes;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Hard budget ceiling for all emitted WOFF 1.0 files under `assets/fonts/` (`1.5 MiB`).
pub const MAX_WEBFONT_TOTAL_BYTES: u64 = 1_572_864;

static NEXT_WEBFONT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

fn ensure_non_symlink_fonts_dir(out_assets_dir: &Path) -> Result<PathBuf, SiteError> {
    match fs::symlink_metadata(out_assets_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SiteError::SecurityViolation(format!(
                    "Webfont assets directory must be a non-symlink directory: {}",
                    out_assets_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(out_assets_dir)?;
        }
        Err(err) => return Err(SiteError::Io(err)),
    }
    let out_fonts_dir = out_assets_dir.join("fonts");
    match fs::symlink_metadata(&out_fonts_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SiteError::SecurityViolation(format!(
                    "Webfont output directory must be a non-symlink directory: {}",
                    out_fonts_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&out_fonts_dir)?;
        }
        Err(err) => return Err(SiteError::Io(err)),
    }
    Ok(out_fonts_dir)
}

fn write_atomic_nofollow_woff(dir: &Path, file_name: &str, bytes: &[u8]) -> Result<(), SiteError> {
    let target = dir.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SiteError::SecurityViolation(format!(
            "Refusing to overwrite symlink or non-regular file: {}",
            target.display()
        )));
    }
    let seq = NEXT_WEBFONT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::SecurityViolation(format!(
            "Refusing to overwrite symlink or non-regular file: {}",
            target.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    Ok(())
}

const WOFF_SIGNATURE: u32 = 0x774F_4646; // "wOFF"
const WOFF_HEADER_LEN: usize = 44;
const WOFF_DIR_ENTRY_LEN: usize = 20;

/// Metadata describing one staged, content-hashed WOFF 1.0 webfont slice.
#[derive(Debug, Clone)]
pub struct EmittedWebfont {
    pub rel_path: String,
    pub family: String,
    pub weight: u16,
    pub style: String,
    pub unicode_range: String,
    pub woff_bytes: usize,
}

#[derive(Debug, Clone)]
struct ManifestSubsetEntry {
    filename: String,
    family: String,
    weight: u16,
    style: String,
    unicode_range: String,
    sha256: String,
}

struct SfntTableEntry<'a> {
    tag: [u8; 4],
    checksum: u32,
    raw: &'a [u8],
}

fn read_u16_be(data: &[u8], off: usize) -> Result<u16, SiteError> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| SiteError::InvalidManifest("SFNT data truncated reading u16.".to_owned()))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Result<u32, SiteError> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| SiteError::InvalidManifest("SFNT data truncated reading u32.".to_owned()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Encodes a valid SFNT/TTF binary deterministically into W3C WOFF 1.0 (`font/woff`).
///
/// Each table is compressed independently using RFC 1950 zlib (`flate2::Compression::best()`).
/// If compression does not reduce size, the table is stored uncompressed per WOFF 1.0 spec.
pub fn encode_ttf_to_woff1(ttf: &[u8]) -> Result<Vec<u8>, SiteError> {
    if ttf.len() < 12 {
        return Err(SiteError::InvalidManifest(
            "SFNT input shorter than 12-byte offset table.".to_owned(),
        ));
    }
    let flavor = read_u32_be(ttf, 0)?;
    if flavor != 0x0001_0000 && flavor != 0x4F54_544F && flavor != 0x7472_7565 {
        return Err(SiteError::InvalidManifest(format!(
            "Unsupported SFNT flavor 0x{flavor:08X}."
        )));
    }
    let num_tables = usize::from(read_u16_be(ttf, 4)?);
    if num_tables == 0 || num_tables > 64 {
        return Err(SiteError::InvalidManifest(format!(
            "Invalid SFNT numTables {num_tables}."
        )));
    }
    let dir_end = 12usize
        .checked_add(num_tables * 16)
        .ok_or_else(|| SiteError::InvalidManifest("SFNT table directory overflow.".to_owned()))?;
    if dir_end > ttf.len() {
        return Err(SiteError::InvalidManifest(
            "SFNT table directory extends beyond EOF.".to_owned(),
        ));
    }

    let mut tables: Vec<SfntTableEntry<'_>> = Vec::with_capacity(num_tables);
    for i in 0..num_tables {
        let base = 12 + i * 16;
        let tag = [ttf[base], ttf[base + 1], ttf[base + 2], ttf[base + 3]];
        let checksum = read_u32_be(ttf, base + 4)?;
        let offset = read_u32_be(ttf, base + 8)? as usize;
        let length = read_u32_be(ttf, base + 12)? as usize;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| SiteError::InvalidManifest("SFNT table range overflow.".to_owned()))?;
        if end > ttf.len() {
            return Err(SiteError::InvalidManifest(format!(
                "SFNT table `{}` extends beyond EOF.",
                String::from_utf8_lossy(&tag)
            )));
        }
        tables.push(SfntTableEntry {
            tag,
            checksum,
            raw: &ttf[offset..end],
        });
    }
    tables.sort_by_key(|t| t.tag);

    let mut total_sfnt_size = dir_end;
    let mut payloads: Vec<(&SfntTableEntry<'_>, Vec<u8>)> = Vec::with_capacity(num_tables);
    for entry in &tables {
        let orig_len = entry.raw.len();
        total_sfnt_size = total_sfnt_size
            .checked_add(align4(orig_len))
            .ok_or_else(|| SiteError::InvalidManifest("WOFF totalSfntSize overflow.".to_owned()))?;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(entry.raw)?;
        let compressed = enc.finish()?;
        let stored = if compressed.len() < orig_len {
            compressed
        } else {
            entry.raw.to_vec()
        };
        payloads.push((entry, stored));
    }

    let data_start = WOFF_HEADER_LEN + num_tables * WOFF_DIR_ENTRY_LEN;
    let mut cur_offset = data_start;
    let mut dir_bytes = Vec::with_capacity(num_tables * WOFF_DIR_ENTRY_LEN);
    let mut data_bytes = Vec::new();
    for (entry, stored) in &payloads {
        let comp_len = stored.len();
        let orig_len = entry.raw.len();
        dir_bytes.extend_from_slice(&entry.tag);
        dir_bytes.extend_from_slice(&(cur_offset as u32).to_be_bytes());
        dir_bytes.extend_from_slice(&(comp_len as u32).to_be_bytes());
        dir_bytes.extend_from_slice(&(orig_len as u32).to_be_bytes());
        dir_bytes.extend_from_slice(&entry.checksum.to_be_bytes());
        data_bytes.extend_from_slice(stored);
        let pad = align4(comp_len) - comp_len;
        if pad > 0 {
            data_bytes.resize(data_bytes.len() + pad, 0);
        }
        cur_offset = cur_offset.checked_add(comp_len + pad).ok_or_else(|| {
            SiteError::InvalidManifest("WOFF payload offset overflow.".to_owned())
        })?;
    }

    let total_len = data_start + data_bytes.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&WOFF_SIGNATURE.to_be_bytes()); // signature
    out.extend_from_slice(&flavor.to_be_bytes()); // flavor
    out.extend_from_slice(&(total_len as u32).to_be_bytes()); // length
    out.extend_from_slice(&(num_tables as u16).to_be_bytes()); // numTables
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&(total_sfnt_size as u32).to_be_bytes()); // totalSfntSize
    out.extend_from_slice(&1u16.to_be_bytes()); // majorVersion
    out.extend_from_slice(&0u16.to_be_bytes()); // minorVersion
    out.extend_from_slice(&0u32.to_be_bytes()); // metaOffset
    out.extend_from_slice(&0u32.to_be_bytes()); // metaLength
    out.extend_from_slice(&0u32.to_be_bytes()); // metaOrigLength
    out.extend_from_slice(&0u32.to_be_bytes()); // privOffset
    out.extend_from_slice(&0u32.to_be_bytes()); // privLength
    out.extend_from_slice(&dir_bytes);
    out.extend_from_slice(&data_bytes);
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn validate_single_subset_filename(name: &str) -> Result<(), SiteError> {
    if name.is_empty()
        || name.len() > 128
        || !name.ends_with(".ttf")
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err(SiteError::SecurityViolation(format!(
            "Unsafe webfont subset filename '{name}'."
        )));
    }
    Ok(())
}

fn parse_web_manifest(text: &str) -> Result<Vec<ManifestSubsetEntry>, SiteError> {
    let upper = text.to_ascii_uppercase();
    if upper.contains("OFL") || upper.contains("OPEN FONT LICENSE") {
        return Err(SiteError::SecurityViolation(
            "web-manifest.toml references forbidden OFL license.".to_owned(),
        ));
    }
    let mut entries = Vec::new();
    let mut cur_filename: Option<String> = None;
    let mut cur_family: Option<String> = None;
    let mut cur_weight: Option<u16> = None;
    let mut cur_style: Option<String> = None;
    let mut cur_range: Option<String> = None;
    let mut cur_sha: Option<String> = None;

    let flush = |filename: &mut Option<String>,
                 family: &mut Option<String>,
                 weight: &mut Option<u16>,
                 style: &mut Option<String>,
                 range: &mut Option<String>,
                 sha: &mut Option<String>,
                 out: &mut Vec<ManifestSubsetEntry>|
     -> Result<(), SiteError> {
        let Some(fname) = filename.take() else {
            return Ok(());
        };
        validate_single_subset_filename(&fname)?;
        let fam = family
            .take()
            .ok_or_else(|| SiteError::InvalidManifest(format!("'{fname}' missing family.")))?;
        let wt = weight
            .take()
            .ok_or_else(|| SiteError::InvalidManifest(format!("'{fname}' missing weight.")))?;
        let st = style
            .take()
            .ok_or_else(|| SiteError::InvalidManifest(format!("'{fname}' missing style.")))?;
        if st != "normal" && st != "italic" {
            return Err(SiteError::InvalidManifest(format!(
                "'{fname}' has invalid CSS font-style '{st}'."
            )));
        }
        let ur = range.take().ok_or_else(|| {
            SiteError::InvalidManifest(format!("'{fname}' missing unicode_range."))
        })?;
        let sh = sha
            .take()
            .ok_or_else(|| SiteError::InvalidManifest(format!("'{fname}' missing sha256.")))?;
        if sh.len() != 64 || !sh.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SiteError::InvalidManifest(format!(
                "'{fname}' has invalid sha256 digest."
            )));
        }
        out.push(ManifestSubsetEntry {
            filename: fname,
            family: fam,
            weight: wt,
            style: st,
            unicode_range: ur,
            sha256: sh.to_ascii_lowercase(),
        });
        Ok(())
    };

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line == "[[subset]]" {
            flush(
                &mut cur_filename,
                &mut cur_family,
                &mut cur_weight,
                &mut cur_style,
                &mut cur_range,
                &mut cur_sha,
                &mut entries,
            )?;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "filename" => cur_filename = Some(val.to_owned()),
                "family" => cur_family = Some(val.to_owned()),
                "weight" => {
                    let parsed = val.parse::<u16>().map_err(|_| {
                        SiteError::InvalidManifest(format!("Invalid font weight '{val}'."))
                    })?;
                    cur_weight = Some(parsed);
                }
                "style" => cur_style = Some(val.to_owned()),
                "unicode_range" => cur_range = Some(val.to_owned()),
                "sha256" => cur_sha = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    flush(
        &mut cur_filename,
        &mut cur_family,
        &mut cur_weight,
        &mut cur_style,
        &mut cur_range,
        &mut cur_sha,
        &mut entries,
    )?;
    if entries.is_empty() {
        return Err(SiteError::InvalidManifest(
            "web-manifest.toml contains zero [[subset]] entries.".to_owned(),
        ));
    }
    Ok(entries)
}

/// Validates subset TTFs against `web-manifest.toml`, encodes each to content-hashed WOFF 1.0
/// under `out_assets_dir/fonts/`, and returns `(emitted_list, @font-face CSS)`.
pub fn stage_webfonts(
    fonts_dir: &Path,
    out_assets_dir: &Path,
) -> Result<(Vec<EmittedWebfont>, String), SiteError> {
    let manifest_path = fonts_dir.join("web-manifest.toml");
    let manifest_text = read_regular_utf8_capped(&manifest_path, MAX_SITE_TEXT_FILE_BYTES)?;
    let entries = parse_web_manifest(&manifest_text)?;

    let out_fonts_dir = ensure_non_symlink_fonts_dir(out_assets_dir)?;

    let mut emitted = Vec::with_capacity(entries.len());
    let mut css = String::from("/* --- Self-hosted Apache-2.0 WOFF 1.0 webfonts --- */\n");
    let mut total_woff_bytes = 0u64;

    for e in entries {
        let src_path = fonts_dir.join(&e.filename);
        let ttf = read_regular_bytes_capped(&src_path, MAX_SITE_BINARY_FILE_BYTES)?;
        let actual_sha = hex_lower(&sha256_bytes(&ttf));
        if actual_sha != e.sha256 {
            return Err(SiteError::SecurityViolation(format!(
                "Webfont subset '{}' SHA-256 mismatch (manifest={}, actual={actual_sha}).",
                e.filename, e.sha256
            )));
        }
        let woff = encode_ttf_to_woff1(&ttf)?;
        let hash8 = &hex_lower(&sha256_bytes(&woff))[..8];
        let stem = e.filename.trim_end_matches(".ttf");
        let out_name = format!("{stem}-{hash8}.woff");
        write_atomic_nofollow_woff(&out_fonts_dir, &out_name, &woff)?;

        total_woff_bytes = total_woff_bytes.saturating_add(woff.len() as u64);
        if total_woff_bytes > MAX_WEBFONT_TOTAL_BYTES {
            return Err(SiteError::BudgetExceeded(format!(
                "Emitted assets/fonts/ size {total_woff_bytes} B exceeds {MAX_WEBFONT_TOTAL_BYTES} B cap."
            )));
        }

        let _ = writeln!(
            css,
            "@font-face {{ font-family: \"{}\"; font-weight: {}; font-style: {}; font-display: swap; src: url('./fonts/{out_name}') format('woff'); unicode-range: {}; }}",
            e.family, e.weight, e.style, e.unicode_range
        );
        emitted.push(EmittedWebfont {
            rel_path: format!("fonts/{out_name}"),
            family: e.family,
            weight: e.weight,
            style: e.style,
            unicode_range: e.unicode_range,
            woff_bytes: woff.len(),
        });
    }
    Ok((emitted, css))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    fn minimal_sfnt() -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        let mut name = b"Apache-2.0 clean-room test table padding data repeated ".repeat(8);
        while !name.len().is_multiple_of(4) {
            name.push(0);
        }
        let head_off = 12 + 2 * 16;
        let name_off = head_off + 56;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&32u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        // Table 1: head
        out.extend_from_slice(b"head");
        out.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        out.extend_from_slice(&(head_off as u32).to_be_bytes());
        out.extend_from_slice(&(head.len() as u32).to_be_bytes());
        // Table 2: name
        out.extend_from_slice(b"name");
        out.extend_from_slice(&0x8765_4321u32.to_be_bytes());
        out.extend_from_slice(&(name_off as u32).to_be_bytes());
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(&head);
        out.extend_from_slice(&[0u8; 2]); // pad head to 56
        out.extend_from_slice(&name);
        out
    }

    #[test]
    fn woff1_round_trips_tables_and_rejects_malformed_sfnt() {
        let sfnt = minimal_sfnt();
        let woff = encode_ttf_to_woff1(&sfnt).unwrap_or_else(|e| panic!("encode failed: {e}"));
        assert_eq!(&woff[0..4], b"wOFF");
        assert_eq!(
            read_u32_be(&woff, 8).unwrap_or(0) as usize,
            woff.len(),
            "WOFF length header mismatch"
        );
        assert_eq!(read_u16_be(&woff, 12).unwrap_or(0), 2);
        // Second entry (`name`) must decompress back to exact original bytes.
        let entry = WOFF_HEADER_LEN + WOFF_DIR_ENTRY_LEN;
        assert_eq!(&woff[entry..entry + 4], b"name");
        let off = read_u32_be(&woff, entry + 4).unwrap_or(0) as usize;
        let comp_len = read_u32_be(&woff, entry + 8).unwrap_or(0) as usize;
        let orig_len = read_u32_be(&woff, entry + 12).unwrap_or(0) as usize;
        assert!(comp_len < orig_len, "expected zlib compression on name");
        let mut dec = ZlibDecoder::new(&woff[off..off + comp_len]);
        let mut inflated = Vec::new();
        dec.read_to_end(&mut inflated)
            .unwrap_or_else(|e| panic!("zlib inflate failed: {e}"));
        assert_eq!(inflated.len(), orig_len);
        assert!(inflated.starts_with(b"Apache-2.0 clean-room test table"));

        assert!(encode_ttf_to_woff1(&[0u8; 4]).is_err());
        assert!(encode_ttf_to_woff1(&[0xFFu8; 32]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn webfont_output_helpers_reject_symlink_dir_and_target() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-webfont-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let assets = base.join("assets");
        let decoy = base.join("decoy");
        fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        fs::create_dir_all(&decoy).unwrap_or_else(|e| panic!("mkdir decoy: {e}"));
        symlink(&decoy, assets.join("fonts")).unwrap_or_else(|e| panic!("symlink fonts: {e}"));

        let dir_err = ensure_non_symlink_fonts_dir(&assets)
            .err()
            .unwrap_or_else(|| panic!("expected symlink fonts dir rejection"));
        assert!(matches!(dir_err, SiteError::SecurityViolation(_)));

        let sentinel = base.join("sentinel.woff");
        fs::write(&sentinel, b"orig").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        symlink(&sentinel, decoy.join("test.woff"))
            .unwrap_or_else(|e| panic!("symlink target: {e}"));
        let file_err = write_atomic_nofollow_woff(&decoy, "test.woff", b"tampered")
            .err()
            .unwrap_or_else(|| panic!("expected symlink file rejection"));
        assert!(matches!(file_err, SiteError::SecurityViolation(_)));
        let after = fs::read(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, b"orig");

        let _ = fs::remove_dir_all(&base);
    }
}
