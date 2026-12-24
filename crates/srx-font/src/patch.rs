//! Pure-Rust TrueType `.ttf` Nerd Font patcher (`srx-font patch`).
//!
//! Appends clean-room Apache-2.0 Sharbh Trinity (`U+E900..=U+E936`) and Nerd Font v3 PUA glyphs
//! to an existing TrueType font (such as BSD-3-Clause `Go` or `Go Mono`), emitting both
//! Normal and Mono patched `.ttf` outputs.

use crate::latin::FontWeight;
use crate::nerd::build_nerd_font_glyphs;
use crate::outline::UPEM;
use crate::sfnt::{
    FontAuditReport, assemble_sfnt, parse_cmap_map, parse_name_records, parse_sfnt_tables,
    read_u16, read_u32, sanitize_terminal_display, table_slice, verify_ttf,
};
use crate::svg::IconWidthMode;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Canonical 4 `sharbh-go` desktop sidecar filenames (`BSD-3-Clause`, `VER-SURF-64`).
pub const GO_SIDECAR_FILES: &[&str] = &[
    "Go-Regular.ttf",
    "Go-Bold.ttf",
    "Go-Mono.ttf",
    "Go-Mono-Bold.ttf",
];

/// Verified patched font binary paired with its independent SFNT audit report.
#[derive(Debug, Clone)]
pub struct PatchedFontArtifact {
    pub filename: String,
    pub bytes: Vec<u8>,
    pub audit: FontAuditReport,
}

/// Complete output of patching the 4-font `BSD-3-Clause` `Go` / `Go Mono` suite.
#[derive(Debug, Clone)]
pub struct PatchedGoSuite {
    /// 4 `sharbh-go` sidecar-compatible patched TTFs (`Go-Regular.ttf`, `Go-Bold.ttf`, `Go-Mono.ttf`, `Go-Mono-Bold.ttf`).
    pub sidecar_files: Vec<PatchedFontArtifact>,
    /// 8 paired Normal + Mono Nerd Font outputs (`GoNerdFont*` and `GoMonoNerdFont*`).
    pub paired_files: Vec<PatchedFontArtifact>,
    /// Deterministic `MANIFEST.toml` compatible with `srx_font::parse_manifest_hashes` and `srx_kit::fonts::resolve_desktop_font_profile("sharbh-go", ...)`.
    pub sidecar_manifest_toml: String,
}

/// Strips all non-ASCII-alphanumeric bytes and caps filename stems to 48 characters.
fn sanitize_filename_stem(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(48)
        .collect();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

/// Strips terminal escapes, control chars, and bidi controls; collapses whitespace; caps at 64 chars.
fn sanitize_display_name(raw: &str, fallback: &str) -> String {
    let stripped = sanitize_terminal_display(raw);
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    let capped: String = collapsed.chars().take(64).collect();
    let trimmed = capped.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Patched font output pair (Normal and Mono).
#[derive(Debug, Clone)]
pub struct PatchedPair {
    pub normal_filename: String,
    pub normal_bytes: Vec<u8>,
    pub mono_filename: String,
    pub mono_bytes: Vec<u8>,
}

/// Patches a base TrueType `.ttf` binary with clean-room Apache-2.0 Sharbh + Nerd Font v3 PUA glyphs,
/// producing both Normal (`<Family> Nerd Font`) and Mono (`<Family> Nerd Font Mono`) outputs.
///
/// # Errors
/// Returns an error if input SFNT parsing fails or `strict_license` detects OFL text.
pub fn patch_ttf_pair(base_ttf: &[u8], strict_license: bool) -> Result<PatchedPair, String> {
    let base_audit = verify_ttf(base_ttf, strict_license)?;
    let family = sanitize_display_name(base_audit.family.as_deref().unwrap_or("Custom"), "Custom");
    let subfamily = sanitize_display_name(
        base_audit.subfamily.as_deref().unwrap_or("Regular"),
        "Regular",
    );
    let safe_base = sanitize_filename_stem(&family, "Custom");
    let safe_sub = sanitize_filename_stem(&subfamily, "Regular");

    let normal_family = format!("{family} Nerd Font");
    let mono_family = format!("{family} Nerd Font Mono");

    let normal_bytes = patch_single(
        base_ttf,
        IconWidthMode::Normal,
        &normal_family,
        &subfamily,
        base_audit.weight_class,
        false,
    )?;
    let mono_bytes = patch_single(
        base_ttf,
        IconWidthMode::Mono,
        &mono_family,
        &subfamily,
        base_audit.weight_class,
        true,
    )?;

    Ok(PatchedPair {
        normal_filename: format!("{safe_base}NerdFont-{safe_sub}.ttf"),
        normal_bytes,
        mono_filename: format!("{safe_base}NerdFontMono-{safe_sub}.ttf"),
        mono_bytes,
    })
}

/// Patches the 4-font `BSD-3-Clause` `Go` / `Go Mono` suite into both `sharbh-go` sidecars
/// (`Go-Regular.ttf`, `Go-Bold.ttf`, `Go-Mono.ttf`, `Go-Mono-Bold.ttf`) and 8 paired outputs.
///
/// # Errors
/// Returns an error if any input SFNT fails parsing/verification or `strict_license` detects OFL text.
pub fn patch_go_suite(
    go_regular: &[u8],
    go_bold: &[u8],
    go_mono: &[u8],
    go_mono_bold: &[u8],
    strict_license: bool,
) -> Result<PatchedGoSuite, String> {
    let inputs: [(&str, &[u8], bool); 4] = [
        ("Go-Regular.ttf", go_regular, false),
        ("Go-Bold.ttf", go_bold, false),
        ("Go-Mono.ttf", go_mono, true),
        ("Go-Mono-Bold.ttf", go_mono_bold, true),
    ];

    let mut sidecar_files = Vec::with_capacity(4);
    let mut paired_files = Vec::with_capacity(8);

    for (sidecar_name, raw_bytes, use_mono_sidecar) in inputs {
        let pair = patch_ttf_pair(raw_bytes, strict_license)?;
        let normal_audit = verify_ttf(&pair.normal_bytes, strict_license)?;
        let mono_audit = verify_ttf(&pair.mono_bytes, strict_license)?;

        let (sidecar_bytes, sidecar_audit) = if use_mono_sidecar {
            (pair.mono_bytes.clone(), mono_audit.clone())
        } else {
            (pair.normal_bytes.clone(), normal_audit.clone())
        };

        sidecar_files.push(PatchedFontArtifact {
            filename: sidecar_name.to_owned(),
            bytes: sidecar_bytes,
            audit: sidecar_audit,
        });
        paired_files.push(PatchedFontArtifact {
            filename: pair.normal_filename,
            bytes: pair.normal_bytes,
            audit: normal_audit,
        });
        paired_files.push(PatchedFontArtifact {
            filename: pair.mono_filename,
            bytes: pair.mono_bytes,
            audit: mono_audit,
        });
    }

    let sidecar_manifest_toml =
        render_patched_manifest_toml("sharbh-go", "BSD-3-Clause", &sidecar_files);

    Ok(PatchedGoSuite {
        sidecar_files,
        paired_files,
        sidecar_manifest_toml,
    })
}

fn escape_toml_basic_string(raw: &str) -> String {
    let cleaned = sanitize_terminal_display(raw);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out
}

/// Renders a deterministic `MANIFEST.toml` for patched font sidecars (`VER-SURF-64`).
#[must_use]
pub fn render_patched_manifest_toml(
    profile: &str,
    spdx: &str,
    files: &[PatchedFontArtifact],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema_version = 1");
    let _ = writeln!(out, "profile = \"{}\"", escape_toml_basic_string(profile));
    let _ = writeln!(out, "spdx = \"{}\"", escape_toml_basic_string(spdx));
    let _ = writeln!(out, "generator = \"crates/srx-font\"");
    let _ = writeln!(out, "sharbh_pua_range = \"U+E900..=U+E936\"");
    let _ = writeln!(out, "variant_count = {}", files.len());

    for item in files {
        let family = item.audit.family.as_deref().unwrap_or("Unknown");
        let subfamily = item.audit.subfamily.as_deref().unwrap_or("Regular");
        let _ = writeln!(out);
        let _ = writeln!(out, "[[fonts]]");
        let _ = writeln!(
            out,
            "file = \"{}\"",
            escape_toml_basic_string(&item.filename)
        );
        let _ = writeln!(out, "family = \"{}\"", escape_toml_basic_string(family));
        let _ = writeln!(
            out,
            "subfamily = \"{}\"",
            escape_toml_basic_string(subfamily)
        );
        let _ = writeln!(out, "weight = {}", item.audit.weight_class);
        let _ = writeln!(out, "italic = {}", item.audit.is_italic);
        let _ = writeln!(out, "fixed_pitch = {}", item.audit.is_fixed_pitch);
        let _ = writeln!(out, "bytes = {}", item.audit.byte_len);
        let _ = writeln!(out, "glyphs = {}", item.audit.glyph_count);
        let _ = writeln!(out, "sharbh_pua = {}", item.audit.sharbh_pua_present);
        let _ = writeln!(out, "pua_total = {}", item.audit.pua_total_present);
        let _ = writeln!(
            out,
            "sha256 = \"{}\"",
            escape_toml_basic_string(&item.audit.sha256)
        );
    }
    out
}

fn patch_single(
    base_ttf: &[u8],
    icon_mode: IconWidthMode,
    new_family: &str,
    subfamily: &str,
    weight_class: u16,
    mono_variant: bool,
) -> Result<Vec<u8>, String> {
    let tables = parse_sfnt_tables(base_ttf)?;
    let mut head = table_slice(base_ttf, &tables, b"head")?.to_vec();
    let mut hhea = table_slice(base_ttf, &tables, b"hhea")?.to_vec();
    let mut maxp = table_slice(base_ttf, &tables, b"maxp")?.to_vec();
    let os2 = table_slice(base_ttf, &tables, b"OS/2")?.to_vec();
    let base_name = table_slice(base_ttf, &tables, b"name")?;
    let base_cmap = table_slice(base_ttf, &tables, b"cmap")?;
    let base_hmtx = table_slice(base_ttf, &tables, b"hmtx")?;
    let base_loca = table_slice(base_ttf, &tables, b"loca")?;
    let base_glyf = table_slice(base_ttf, &tables, b"glyf")?;
    let mut post = table_slice(base_ttf, &tables, b"post")?.to_vec();

    if head.len() < 54 {
        return Err("SFNT head table truncated (< 54 bytes).".to_owned());
    }
    if hhea.len() < 36 {
        return Err("SFNT hhea table truncated (< 36 bytes).".to_owned());
    }
    if maxp.len() < 6 {
        return Err("SFNT maxp table truncated (< 6 bytes).".to_owned());
    }
    if post.len() < 16 {
        return Err("SFNT post table truncated (< 16 bytes).".to_owned());
    }

    let upem = read_u16(&head, 18)?;
    if !(16..=16_384).contains(&upem) {
        return Err(format!(
            "SFNT head.unitsPerEm {upem} outside allowed range 16..=16384."
        ));
    }
    let index_to_loc_fmt = read_u16(&head, 50)?;
    if index_to_loc_fmt != 0 && index_to_loc_fmt != 1 {
        return Err(format!(
            "Unsupported SFNT head.indexToLocFormat {index_to_loc_fmt}."
        ));
    }
    let num_glyphs_orig = read_u16(&maxp, 4)? as usize;
    if num_glyphs_orig == 0 {
        return Err("SFNT maxp.numGlyphs must be greater than 0.".to_owned());
    }
    let num_hmetrics_orig = read_u16(&hhea, 34)? as usize;
    if num_hmetrics_orig == 0 || num_hmetrics_orig > num_glyphs_orig {
        return Err(format!(
            "SFNT hhea.numberOfHMetrics {num_hmetrics_orig} outside allowed range 1..={num_glyphs_orig}."
        ));
    }

    // Extract raw glyph slices from base font.
    let mut raw_glyphs: Vec<Vec<u8>> = Vec::with_capacity(num_glyphs_orig + 256);
    for gid in 0..num_glyphs_orig {
        let (off0, off1) = if index_to_loc_fmt == 0 {
            let o0 = usize::from(read_u16(base_loca, gid * 2)?) * 2;
            let o1 = usize::from(read_u16(base_loca, (gid + 1) * 2)?) * 2;
            (o0, o1)
        } else {
            let o0 = read_u32(base_loca, gid * 4)? as usize;
            let o1 = read_u32(base_loca, (gid + 1) * 4)? as usize;
            (o0, o1)
        };
        if off0 > off1 || off1 > base_glyf.len() {
            return Err(format!(
                "Invalid SFNT loca range for glyph {gid}: {off0}..{off1} (glyf len={}).",
                base_glyf.len()
            ));
        }
        let slice = &base_glyf[off0..off1];
        raw_glyphs.push(slice.to_vec());
    }

    // Extract full hmtx metrics for all original glyphs.
    let mut hmtx_entries: Vec<(u16, i16)> = Vec::with_capacity(num_glyphs_orig + 256);
    let last_adv = if num_hmetrics_orig > 0 {
        read_u16(base_hmtx, (num_hmetrics_orig - 1) * 4)?
    } else {
        upem / 2
    };
    for gid in 0..num_glyphs_orig {
        if gid < num_hmetrics_orig {
            let adv = read_u16(base_hmtx, gid * 4)?;
            let lsb = read_u16(base_hmtx, gid * 4 + 2)? as i16;
            hmtx_entries.push((adv, lsb));
        } else {
            let lsb_off = num_hmetrics_orig * 4 + (gid - num_hmetrics_orig) * 2;
            let lsb = read_u16(base_hmtx, lsb_off).unwrap_or(0) as i16;
            hmtx_entries.push((last_adv, lsb));
        }
    }

    // Determine target icon advance width inside the host font's UPEM.
    let cell_adv = if mono_variant {
        hmtx_entries
            .iter()
            .skip(1)
            .find(|(a, _)| *a > 0)
            .map(|(a, _)| *a)
            .unwrap_or(upem * 3 / 5)
    } else {
        ((f64::from(upem) * 1800.0) / f64::from(UPEM)).round() as u16
    };

    let weight = if weight_class >= 700 {
        FontWeight::Bold
    } else {
        FontWeight::Regular
    };

    let mut cmap_map = parse_cmap_map(base_cmap)?;
    let icons = build_nerd_font_glyphs(weight, icon_mode);
    if !num_glyphs_orig
        .checked_add(icons.len())
        .is_some_and(|n| n <= usize::from(u16::MAX))
    {
        return Err("Patched glyph count exceeds u16::MAX.".to_owned());
    }
    let scale = f64::from(upem) / f64::from(UPEM);
    let mut max_adv = hmtx_entries
        .iter()
        .map(|(a, _)| *a)
        .max()
        .unwrap_or(cell_adv);

    for mut icon in icons {
        let new_gid = u16::try_from(raw_glyphs.len())
            .map_err(|_| "Patched glyph count exceeds u16::MAX.".to_owned())?;
        let orig_adv = icon.advance;
        icon.outline.scale_and_translate(scale, scale, 0.0, 0.0);
        let scaled_adv = if mono_variant {
            icon.outline.fit_in_box(
                f64::from(cell_adv) * 0.05,
                0.0,
                f64::from(cell_adv) * 0.95,
                f64::from(upem) * 0.78,
            );
            cell_adv
        } else {
            ((f64::from(orig_adv) * scale).round() as u16).max(cell_adv / 2)
        };
        let b = icon.outline.bbox();
        let encoded = encode_simple_glyph_raw(&icon.outline)?;
        raw_glyphs.push(encoded);
        hmtx_entries.push((scaled_adv, b.x_min));
        max_adv = max_adv.max(scaled_adv);
        for cp in icon.codepoints {
            cmap_map.insert(cp, new_gid);
        }
    }

    // Re-encode glyf & long loca (indexToLocFormat = 1).
    let mut new_glyf = Vec::new();
    let mut new_loca = Vec::with_capacity(raw_glyphs.len() + 1);
    for g in &raw_glyphs {
        let off = u32::try_from(new_glyf.len())
            .map_err(|_| "Patched glyf table exceeds u32::MAX bytes.".to_owned())?;
        new_loca.push(off);
        new_glyf.extend_from_slice(g);
        while new_glyf.len() % 4 != 0 {
            new_glyf.push(0);
        }
    }
    let final_off = u32::try_from(new_glyf.len())
        .map_err(|_| "Patched glyf table exceeds u32::MAX bytes.".to_owned())?;
    new_loca.push(final_off);

    let mut loca_bytes = Vec::with_capacity(new_loca.len() * 4);
    for off in new_loca {
        loca_bytes.extend_from_slice(&off.to_be_bytes());
    }
    let mut hmtx_bytes = Vec::with_capacity(hmtx_entries.len() * 4);
    for (adv, lsb) in &hmtx_entries {
        hmtx_bytes.extend_from_slice(&adv.to_be_bytes());
        hmtx_bytes.extend_from_slice(&lsb.to_be_bytes());
    }

    let total_glyphs = u16::try_from(raw_glyphs.len())
        .map_err(|_| "Patched glyph count exceeds u16::MAX.".to_owned())?;
    head[50..52].copy_from_slice(&1u16.to_be_bytes()); // long loca
    head[20..28].copy_from_slice(&0i64.to_be_bytes()); // deterministic created
    head[28..36].copy_from_slice(&0i64.to_be_bytes()); // deterministic modified
    hhea[10..12].copy_from_slice(&max_adv.to_be_bytes());
    hhea[34..36].copy_from_slice(&total_glyphs.to_be_bytes());
    maxp[4..6].copy_from_slice(&total_glyphs.to_be_bytes());

    // Set post format 3.0 (no glyph names table drift) while preserving italicAngle, underline metrics, and isFixedPitch.
    let orig_fixed = read_u32(&post, 12).unwrap_or(0);
    let mut new_post = vec![0u8; 32];
    new_post[0..4].copy_from_slice(&0x0003_0000u32.to_be_bytes());
    if post.len() >= 12 {
        new_post[4..12].copy_from_slice(&post[4..12]);
    }
    let _ = &mut post;
    new_post[12..16].copy_from_slice(&(if mono_variant { 1u32 } else { orig_fixed }).to_be_bytes());

    let new_cmap = encode_patched_cmap(&cmap_map)?;
    let new_name = rewrite_patched_name(base_name, new_family, subfamily)?;

    let mut out_tables: Vec<([u8; 4], Vec<u8>)> = vec![
        (*b"OS/2", os2),
        (*b"cmap", new_cmap),
        (*b"glyf", new_glyf),
        (*b"head", head),
        (*b"hhea", hhea),
        (*b"hmtx", hmtx_bytes),
        (*b"loca", loca_bytes),
        (*b"maxp", maxp),
        (*b"name", new_name),
        (*b"post", new_post),
    ];
    for pass_tag in [*b"GSUB", *b"GPOS", *b"kern"] {
        if let Ok(slice) = table_slice(base_ttf, &tables, &pass_tag) {
            out_tables.push((pass_tag, slice.to_vec()));
        }
    }

    Ok(assemble_sfnt(&mut out_tables))
}

fn encode_simple_glyph_raw(outline: &crate::outline::GlyphOutline) -> Result<Vec<u8>, String> {
    let non_empty: Vec<&crate::outline::Contour> = outline
        .contours
        .iter()
        .filter(|c| !c.0.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Ok(Vec::new());
    }
    let b = outline.bbox();
    let num_contours =
        i16::try_from(non_empty.len()).map_err(|_| "Contour count exceeds i16::MAX.".to_owned())?;
    let mut buf = Vec::new();
    buf.extend_from_slice(&num_contours.to_be_bytes());
    buf.extend_from_slice(&b.x_min.to_be_bytes());
    buf.extend_from_slice(&b.y_min.to_be_bytes());
    buf.extend_from_slice(&b.x_max.to_be_bytes());
    buf.extend_from_slice(&b.y_max.to_be_bytes());

    let mut end_idx = 0usize;
    let mut all_pts = Vec::new();
    for c in non_empty {
        end_idx = end_idx
            .checked_add(c.0.len())
            .ok_or_else(|| "Glyph point count overflow.".to_owned())?;
        let end_pt = u16::try_from(end_idx - 1)
            .map_err(|_| "Glyph point index exceeds u16::MAX.".to_owned())?;
        buf.extend_from_slice(&end_pt.to_be_bytes());
        all_pts.extend_from_slice(&c.0);
    }
    buf.extend_from_slice(&0u16.to_be_bytes());

    let mut flags = Vec::with_capacity(all_pts.len());
    let mut xb = Vec::new();
    let mut yb = Vec::new();
    let mut px = 0i32;
    let mut py = 0i32;
    for p in &all_pts {
        let mut f = if p.on_curve { 0x01u8 } else { 0x00u8 };
        let dx = i32::from(p.x) - px;
        let dy = i32::from(p.y) - py;
        px = i32::from(p.x);
        py = i32::from(p.y);
        if dx == 0 {
            f |= 0x10;
        } else if (-255..=255).contains(&dx) {
            f |= 0x02 | if dx > 0 { 0x10 } else { 0 };
            xb.push(dx.unsigned_abs() as u8);
        } else {
            let dx16 = i16::try_from(dx)
                .map_err(|_| "Glyph X coordinate delta exceeds i16 range.".to_owned())?;
            xb.extend_from_slice(&dx16.to_be_bytes());
        }
        if dy == 0 {
            f |= 0x20;
        } else if (-255..=255).contains(&dy) {
            f |= 0x04 | if dy > 0 { 0x20 } else { 0 };
            yb.push(dy.unsigned_abs() as u8);
        } else {
            let dy16 = i16::try_from(dy)
                .map_err(|_| "Glyph Y coordinate delta exceeds i16 range.".to_owned())?;
            yb.extend_from_slice(&dy16.to_be_bytes());
        }
        flags.push(f);
    }
    buf.extend_from_slice(&flags);
    buf.extend_from_slice(&xb);
    buf.extend_from_slice(&yb);
    Ok(buf)
}

fn encode_patched_cmap(map: &BTreeMap<u32, u16>) -> Result<Vec<u8>, String> {
    let bmp: Vec<(u16, u16)> = map
        .iter()
        .filter(|&(&cp, _)| cp <= 0xFFFE)
        .map(|(&cp, &gid)| (cp as u16, gid))
        .collect();
    struct Seg {
        start: u16,
        end: u16,
        delta: i16,
    }
    let mut segs: Vec<Seg> = Vec::new();
    for (cp, gid) in bmp {
        let delta = (gid as i32 - cp as i32) as i16;
        if let Some(last) = segs.last_mut()
            && cp == last.end + 1
            && delta == last.delta
        {
            last.end = cp;
        } else {
            segs.push(Seg {
                start: cp,
                end: cp,
                delta,
            });
        }
    }
    segs.push(Seg {
        start: 0xFFFF,
        end: 0xFFFF,
        delta: 1,
    });
    let seg_count = u16::try_from(segs.len()).map_err(|_| "cmap seg overflow.".to_owned())?;
    let seg_count_x2 = seg_count
        .checked_mul(2)
        .ok_or_else(|| "cmap segCountX2 overflow.".to_owned())?;
    let mut entry_selector = 0u16;
    let mut max_pow2 = 1u16;
    while (max_pow2 << 1) <= seg_count {
        max_pow2 <<= 1;
        entry_selector += 1;
    }
    let search_range = max_pow2 * 2;
    let range_shift = seg_count_x2 - search_range;
    let f4_len = seg_count
        .checked_mul(8)
        .and_then(|n| 16u16.checked_add(n))
        .ok_or_else(|| "cmap format 4 length overflow.".to_owned())?;
    let mut f4 = Vec::with_capacity(f4_len as usize);
    f4.extend_from_slice(&4u16.to_be_bytes());
    f4.extend_from_slice(&f4_len.to_be_bytes());
    f4.extend_from_slice(&0u16.to_be_bytes());
    f4.extend_from_slice(&seg_count_x2.to_be_bytes());
    f4.extend_from_slice(&search_range.to_be_bytes());
    f4.extend_from_slice(&entry_selector.to_be_bytes());
    f4.extend_from_slice(&range_shift.to_be_bytes());
    for s in &segs {
        f4.extend_from_slice(&s.end.to_be_bytes());
    }
    f4.extend_from_slice(&0u16.to_be_bytes());
    for s in &segs {
        f4.extend_from_slice(&s.start.to_be_bytes());
    }
    for s in &segs {
        f4.extend_from_slice(&s.delta.to_be_bytes());
    }
    for _ in &segs {
        f4.extend_from_slice(&0u16.to_be_bytes());
    }

    struct Grp {
        start: u32,
        end: u32,
        gid: u32,
    }
    let mut grps: Vec<Grp> = Vec::new();
    for (&cp, &gid) in map {
        let g = u32::from(gid);
        if let Some(last) = grps.last_mut()
            && last.end.checked_add(1) == Some(cp)
            && last.gid.checked_add(cp - last.start) == Some(g)
        {
            last.end = cp;
        } else {
            grps.push(Grp {
                start: cp,
                end: cp,
                gid: g,
            });
        }
    }
    let grp_count =
        u32::try_from(grps.len()).map_err(|_| "cmap format 12 group overflow.".to_owned())?;
    let f12_len = grp_count
        .checked_mul(12)
        .and_then(|n| 16u32.checked_add(n))
        .ok_or_else(|| "cmap format 12 length overflow.".to_owned())?;
    let mut f12 = Vec::with_capacity(f12_len as usize);
    f12.extend_from_slice(&12u16.to_be_bytes());
    f12.extend_from_slice(&0u16.to_be_bytes());
    f12.extend_from_slice(&f12_len.to_be_bytes());
    f12.extend_from_slice(&0u32.to_be_bytes());
    f12.extend_from_slice(&grp_count.to_be_bytes());
    for grp in grps {
        f12.extend_from_slice(&grp.start.to_be_bytes());
        f12.extend_from_slice(&grp.end.to_be_bytes());
        f12.extend_from_slice(&grp.gid.to_be_bytes());
    }

    let hdr_len = 4 + 3 * 8;
    let f4_off = hdr_len as u32;
    let f4_len_u32 =
        u32::try_from(f4.len()).map_err(|_| "cmap format 4 offset overflow.".to_owned())?;
    let f12_off = f4_off
        .checked_add(f4_len_u32)
        .ok_or_else(|| "cmap format 12 offset overflow.".to_owned())?;
    let mut buf = Vec::with_capacity(hdr_len + f4.len() + f12.len());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&3u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&f12_off.to_be_bytes());
    buf.extend_from_slice(&3u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&f4_off.to_be_bytes());
    buf.extend_from_slice(&3u16.to_be_bytes());
    buf.extend_from_slice(&10u16.to_be_bytes());
    buf.extend_from_slice(&f12_off.to_be_bytes());
    buf.extend_from_slice(&f4);
    buf.extend_from_slice(&f12);
    Ok(buf)
}

fn rewrite_patched_name(
    base_name: &[u8],
    new_family: &str,
    subfamily: &str,
) -> Result<Vec<u8>, String> {
    let orig = parse_name_records(base_name)?;
    let mut preserved: BTreeMap<u16, String> = BTreeMap::new();
    for (plat, id, text) in orig {
        if plat == 3 || !preserved.contains_key(&id) {
            preserved.insert(id, sanitize_terminal_display(&text));
        }
    }
    let full = format!("{new_family} {subfamily}");
    let ps_raw = format!(
        "{}-{}",
        sanitize_filename_stem(new_family, "Custom"),
        sanitize_filename_stem(subfamily, "Regular")
    );
    let ps: String = ps_raw.chars().take(63).collect();
    preserved.insert(1, new_family.to_owned());
    preserved.insert(2, subfamily.to_owned());
    preserved.insert(3, format!("SharbhPatched-{ps}"));
    preserved.insert(4, full);
    preserved.insert(6, ps);
    preserved.insert(16, new_family.to_owned());
    preserved.insert(17, subfamily.to_owned());
    preserved.entry(10).or_insert_with(|| {
        "Patched with clean-room Apache-2.0 Sharbh Nerd Font glyphs.".to_owned()
    });

    struct Rec {
        plat: u16,
        enc: u16,
        lang: u16,
        id: u16,
        bytes: Vec<u8>,
    }
    let mut recs = Vec::with_capacity(preserved.len() * 2);
    for (&id, text) in &preserved {
        recs.push(Rec {
            plat: 1,
            enc: 0,
            lang: 0,
            id,
            bytes: text
                .chars()
                .map(|c| if c.is_ascii() { c as u8 } else { b' ' })
                .collect(),
        });
        let mut u16b = Vec::with_capacity(text.len() * 2);
        for u in text.encode_utf16() {
            u16b.extend_from_slice(&u.to_be_bytes());
        }
        recs.push(Rec {
            plat: 3,
            enc: 1,
            lang: 0x0409,
            id,
            bytes: u16b,
        });
    }
    recs.sort_by_key(|r| (r.plat, r.enc, r.lang, r.id));

    let count =
        u16::try_from(recs.len()).map_err(|_| "Patched name record count overflow.".to_owned())?;
    let string_offset = count
        .checked_mul(12)
        .and_then(|n| 6u16.checked_add(n))
        .ok_or_else(|| "Patched name string_offset overflow.".to_owned())?;
    let mut storage = Vec::new();
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&count.to_be_bytes());
    buf.extend_from_slice(&string_offset.to_be_bytes());
    for r in recs {
        let off = u16::try_from(storage.len())
            .map_err(|_| "Patched name string offset exceeds u16::MAX.".to_owned())?;
        let len = u16::try_from(r.bytes.len())
            .map_err(|_| "Patched name string length exceeds u16::MAX.".to_owned())?;
        storage.extend_from_slice(&r.bytes);
        buf.extend_from_slice(&r.plat.to_be_bytes());
        buf.extend_from_slice(&r.enc.to_be_bytes());
        buf.extend_from_slice(&r.lang.to_be_bytes());
        buf.extend_from_slice(&r.id.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&off.to_be_bytes());
    }
    buf.extend_from_slice(&storage);
    Ok(buf)
}

#[cfg(test)]
mod patch_hardening_tests {
    use super::*;
    use crate::outline::{Contour, GlyphOutline, Point};

    #[test]
    fn manifest_toml_escapes_quotes_backslashes_and_controls() {
        let artifact = PatchedFontArtifact {
            filename: "Go\"Evil\\.ttf".to_owned(),
            bytes: Vec::new(),
            audit: FontAuditReport {
                sha256: "abc\"def".to_owned(),
                byte_len: 0,
                upem: 2048,
                glyph_count: 1,
                codepoint_count: 0,
                is_fixed_pitch: true,
                is_italic: false,
                weight_class: 400,
                min_advance: 0,
                max_advance: 0,
                has_gdef: false,
                gdef_base_count: 0,
                gdef_ligature_count: 0,
                gdef_mark_count: 0,
                has_gsub: false,
                gsub_lookup_count: 0,
                gsub_scripts: Vec::new(),
                gsub_features: Vec::new(),
                has_gpos: false,
                gpos_lookup_count: 0,
                gpos_features: Vec::new(),
                has_kern: false,
                kern_pair_count: 0,
                table_tags: Vec::new(),
                family: Some("Go \"Injected\"\nsha256 = \"00\"".to_owned()),
                subfamily: Some("Reg\\ular\x1b[31m".to_owned()),
                full_name: None,
                postscript_name: None,
                license_records: Vec::new(),
                sharbh_pua_present: 0,
                astral_pua_present: 0,
                powerline_present: 0,
                pomicons_present: 0,
                weather_present: 0,
                font_logos_present: 0,
                pua_total_present: 0,
                box_drawing_present: 0,
                has_hinting: false,
                hinted_glyph_count: 0,
                latin_ext_present: 0,
                greek_math_present: 0,
                devanagari_present: 0,
                checksum_valid: true,
            },
        };
        let toml = render_patched_manifest_toml("sharbh-go", "BSD-3-Clause", &[artifact]);
        assert!(toml.contains(r#"file = "Go\"Evil\\.ttf""#));
        assert!(toml.contains(r#"family = "Go \"Injected\"sha256 = \"00\"""#));
        assert!(toml.contains(r#"subfamily = "Reg\\ular""#));
        assert!(!toml.contains('\x1b'));
    }

    #[test]
    fn encode_simple_glyph_skips_empty_contours_and_rejects_delta_overflow() -> Result<(), String> {
        let mut outline = GlyphOutline::empty();
        outline.contours.push(Contour(Vec::new()));
        outline.contours.push(Contour(vec![
            Point::on(0, 0),
            Point::on(100, 0),
            Point::on(100, 100),
        ]));
        let raw = encode_simple_glyph_raw(&outline)?;
        assert_eq!(i16::from_be_bytes([raw[0], raw[1]]), 1);

        let mut wide = GlyphOutline::empty();
        wide.contours
            .push(Contour(vec![Point::on(-20_000, 0), Point::on(20_000, 0)]));
        assert!(encode_simple_glyph_raw(&wide).is_err());
        Ok(())
    }
}
