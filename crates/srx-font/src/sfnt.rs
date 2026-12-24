//! Pure-Rust OpenType/TrueType SFNT writer and independent SFNT verifier.

use crate::latin::GeneratedGlyph;
use crate::outline::{ASCENDER, CAP_HEIGHT, DESCENDER, LINE_GAP, OVERSHOOT, UPEM, X_HEIGHT};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

/// SFNT naming and metadata contract for one generated font binary.
#[derive(Debug, Clone)]
pub struct FontMetadata {
    pub family: String,
    pub subfamily: String,
    pub full_name: String,
    pub postscript_name: String,
    pub unique_id: String,
    pub version_str: String,
    pub weight_class: u16,
    pub is_italic: bool,
    pub is_fixed_pitch: bool,
    pub panose_proportion: u8,
    pub copyright: String,
    pub manufacturer: String,
    pub designer: String,
    pub description: String,
    pub vendor_url: String,
    pub license_desc: String,
    pub license_url: String,
}

/// One GSUB Type 4 ligature substitution rule `(input_gids, output_gid)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GsubLigatureRule {
    pub inputs: Vec<u16>,
    pub output: u16,
}

/// One OpenType `kern` Format 0 kerning pair `(left_gid, right_gid, value_funit)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernPair {
    pub left: u16,
    pub right: u16,
    pub value: i16,
}

/// OpenType `GPOS` Lookup Type 4 combining mark anchor entry (`class 0` = above, `class 1` = below).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkAnchorSpec {
    pub gid: u16,
    pub class: u16,
    pub x: i16,
    pub y: i16,
}

/// OpenType `GPOS` Lookup Type 4 base glyph anchor table for 2 mark classes (above / below).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseAnchorSpec {
    pub gid: u16,
    pub anchors: [Option<(i16, i16)>; 2],
}

/// OpenType `GPOS` Lookup Type 6 (`MarkMarkPosFormat1`) single-class anchor entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkMarkAnchorSpec {
    pub gid: u16,
    pub x: i16,
    pub y: i16,
}

/// OpenType `GSUB` Lookup Type 6 (`ChainContextSubstFormat3`) lookahead substitution rule
/// that substitutes `input_gid` with `replacement_gid` via a helper Lookup Type 1 table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GsubChainRule {
    pub input_gid: u16,
    pub replacement_gid: u16,
    pub lookahead_sets: Vec<Vec<u16>>,
}

/// Grouped `GSUB` inputs across Latin coding ligatures and Devanagari `dev2` shaping.
#[derive(Debug, Clone, Copy, Default)]
pub struct GsubTables<'a> {
    pub coding: &'a [GsubLigatureRule],
    pub deva_akhn: &'a [GsubLigatureRule],
    pub deva_rphf: &'a [GsubLigatureRule],
    pub deva_blwf: &'a [GsubLigatureRule],
    pub deva_half: &'a [GsubLigatureRule],
    pub deva_vatu: &'a [GsubLigatureRule],
    pub deva_cjct: &'a [GsubLigatureRule],
    pub deva_pres: &'a [GsubChainRule],
}

/// Audit report emitted by the independent SFNT parser/verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontAuditReport {
    pub sha256: String,
    pub byte_len: usize,
    pub upem: u16,
    pub glyph_count: u16,
    pub codepoint_count: usize,
    pub is_fixed_pitch: bool,
    pub is_italic: bool,
    pub weight_class: u16,
    pub min_advance: u16,
    pub max_advance: u16,
    pub has_gdef: bool,
    pub gdef_base_count: usize,
    pub gdef_ligature_count: usize,
    pub gdef_mark_count: usize,
    pub has_gsub: bool,
    pub gsub_lookup_count: u16,
    pub gsub_scripts: Vec<String>,
    pub gsub_features: Vec<String>,
    pub has_gpos: bool,
    pub gpos_lookup_count: u16,
    pub gpos_features: Vec<String>,
    pub has_kern: bool,
    pub kern_pair_count: u16,
    pub table_tags: Vec<String>,
    pub family: Option<String>,
    pub subfamily: Option<String>,
    pub full_name: Option<String>,
    pub postscript_name: Option<String>,
    pub license_records: Vec<(u16, u16, String)>,
    pub sharbh_pua_present: usize,
    pub astral_pua_present: usize,
    pub powerline_present: usize,
    pub pomicons_present: usize,
    pub weather_present: usize,
    pub font_logos_present: usize,
    pub pua_total_present: usize,
    pub box_drawing_present: usize,
    pub has_hinting: bool,
    pub hinted_glyph_count: usize,
    pub latin_ext_present: usize,
    pub greek_math_present: usize,
    pub devanagari_present: usize,
    pub checksum_valid: bool,
}

/// Maximum SFNT table directory entries accepted during parsing.
pub const MAX_SFNT_TABLES: usize = 256;
/// Maximum `name` table records accepted during parsing.
pub const MAX_NAME_RECORDS: usize = 1_024;
/// Maximum `cmap` encoding subtable records accepted during parsing.
pub const MAX_CMAP_SUBTABLES: usize = 64;
/// Maximum total mapped codepoints accepted across `cmap` subtables.
pub const MAX_CMAP_CODEPOINTS: usize = 131_072;
/// Maximum `ScriptList` or `FeatureList` records accepted in `GSUB`/`GPOS` tables.
pub const MAX_OTL_RECORDS: usize = 4_096;
/// Maximum lookup entries accepted in `GSUB`/`GPOS` `LookupList` tables.
pub const MAX_OTL_LOOKUPS: usize = 4_096;

pub use crate::ir::is_bidi_control;

/// Strips ANSI escape sequences, C0/C1/DEL control chars, and Unicode Bidi controls.
#[must_use]
pub fn sanitize_terminal_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('\x40'..='\x7E').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\u{9B}' {
            for next in chars.by_ref() {
                if ('\x40'..='\x7E').contains(&next) {
                    break;
                }
            }
            continue;
        }
        if c == '\u{9D}' {
            while let Some(next) = chars.next() {
                if next == '\x07' || next == '\u{9C}' {
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if matches!(c, '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}') {
            while let Some(next) = chars.next() {
                if next == '\u{9C}' {
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if c < '\u{20}' || c == '\u{7F}' || ('\u{80}'..='\u{9F}').contains(&c) || is_bidi_control(c)
        {
            continue;
        }
        out.push(c);
    }
    out
}

/// Computes OpenType table checksum (big-endian sum of 32-bit words, zero-padded).
#[must_use]
pub fn sfnt_checksum(data: &[u8]) -> u32 {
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

/// Assembles a deterministic, spec-compliant TrueType `.ttf` binary.
///
/// # Errors
/// Returns an error if glyph counts exceed TrueType limits or ligature tables are malformed.
pub fn build_ttf(
    meta: &FontMetadata,
    glyphs: &[GeneratedGlyph],
    ligature_rules: &[GsubLigatureRule],
    kern_pairs: &[KernPair],
) -> Result<Vec<u8>, String> {
    build_ttf_with_gsub(meta, glyphs, ligature_rules, &[], kern_pairs)
}

/// Assembles a deterministic TrueType `.ttf` binary with optional coding (`latn`) and
/// Devanagari (`dev2`/`deva`) `GSUB` Lookup Type 4 ligature tables plus per-glyph Y-axis hinting.
///
/// # Errors
/// Returns an error if glyph counts exceed TrueType limits or ligature tables are malformed.
pub fn build_ttf_with_gsub(
    meta: &FontMetadata,
    glyphs: &[GeneratedGlyph],
    coding_rules: &[GsubLigatureRule],
    devanagari_rules: &[GsubLigatureRule],
    kern_pairs: &[KernPair],
) -> Result<Vec<u8>, String> {
    build_ttf_full(
        meta,
        glyphs,
        GsubTables {
            coding: coding_rules,
            deva_cjct: devanagari_rules,
            ..GsubTables::default()
        },
        kern_pairs,
        &[],
        &[],
        &[],
        &[],
        &[],
    )
}

/// Assembles a deterministic TrueType `.ttf` binary with optional OpenType `GDEF` v1.0,
/// multi-script `GSUB` (coding plus Devanagari `akhn`, `rphf`, `blwf`, `half`, `vatu`, `cjct`, `pres`),
/// OpenType `GPOS` (`kern`, `mark`, `mkmk`), legacy `kern` Format 0, and per-glyph Y-axis bytecode hinting.
///
/// # Errors
/// Returns an error if glyph counts exceed TrueType limits or OpenType tables overflow `u16`.
#[allow(clippy::too_many_arguments)]
pub fn build_ttf_full(
    meta: &FontMetadata,
    glyphs: &[GeneratedGlyph],
    gsub_inputs: GsubTables<'_>,
    kern_pairs: &[KernPair],
    marks: &[MarkAnchorSpec],
    bases: &[BaseAnchorSpec],
    mkmk_mark1: &[MarkMarkAnchorSpec],
    mkmk_mark2: &[MarkMarkAnchorSpec],
    gdef_classes: &[(u16, u16)],
) -> Result<Vec<u8>, String> {
    if glyphs.is_empty() {
        return Err("Font must contain at least .notdef glyph.".to_owned());
    }
    let num_glyphs =
        u16::try_from(glyphs.len()).map_err(|_| "Glyph count exceeds u16::MAX.".to_owned())?;

    // Build glyf & loca tables and collect global bounds/metrics.
    let mut glyf = Vec::new();
    let mut loca_offsets = Vec::with_capacity(glyphs.len() + 1);
    let mut hmtx_entries = Vec::with_capacity(glyphs.len());
    let mut x_min_all = i16::MAX;
    let mut y_min_all = i16::MAX;
    let mut x_max_all = i16::MIN;
    let mut y_max_all = i16::MIN;
    let mut max_adv = 0u16;
    let mut min_lsb = i16::MAX;
    let mut min_rsb = i16::MAX;
    let mut max_extent = i16::MIN;
    let mut max_points = 0u16;
    let mut max_contours = 0u16;
    let mut max_glyph_instr = 0u16;
    let mut sum_adv = 0u64;
    let mut non_zero_adv_count = 0u64;

    let mut codepoint_map: BTreeMap<u32, u16> = BTreeMap::new();
    let mut glyph_names: Vec<String> = Vec::with_capacity(glyphs.len());

    for (gid_usize, g) in glyphs.iter().enumerate() {
        let gid = gid_usize as u16;
        glyph_names.push(g.name.clone());
        for &cp in &g.codepoints {
            codepoint_map.entry(cp).or_insert(gid);
        }

        // Preserve exact pixel seams on Powerline and Box Drawing/Block glyphs, and leave .notdef unhinted.
        let is_seam_glyph = g
            .codepoints
            .iter()
            .any(|&cp| (0xE0A0..=0xE0D7).contains(&cp) || (0x2500..=0x259F).contains(&cp));
        let hint_y = gid_usize != 0 && !is_seam_glyph;

        loca_offsets.push(glyf.len() as u32);
        let b = g.outline.bbox();
        let (lsb, glyph_bytes, pts_cnt, cont_cnt, instr_len) = if g.outline.contours.is_empty() {
            (0i16, Vec::new(), 0u16, 0u16, 0u16)
        } else {
            let (encoded, instr_len) = encode_simple_glyph(&g.outline, hint_y)?;
            let pts: usize = g.outline.contours.iter().map(|c| c.0.len()).sum();
            let cont = g.outline.contours.len();
            x_min_all = x_min_all.min(b.x_min);
            y_min_all = y_min_all.min(b.y_min);
            x_max_all = x_max_all.max(b.x_max);
            y_max_all = y_max_all.max(b.y_max);
            let rsb = (g.advance as i32) - (b.x_max as i32);
            let ext = (b.x_min as i32) + ((b.x_max as i32) - (b.x_min as i32));
            min_lsb = min_lsb.min(b.x_min);
            min_rsb = min_rsb.min(rsb.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
            max_extent = max_extent.max(ext.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
            (b.x_min, encoded, pts as u16, cont as u16, instr_len)
        };
        glyf.extend_from_slice(&glyph_bytes);
        while glyf.len() % 4 != 0 {
            glyf.push(0);
        }
        max_points = max_points.max(pts_cnt);
        max_contours = max_contours.max(cont_cnt);
        max_glyph_instr = max_glyph_instr.max(instr_len);
        max_adv = max_adv.max(g.advance);
        if g.advance > 0 {
            sum_adv += u64::from(g.advance);
            non_zero_adv_count += 1;
        }
        hmtx_entries.push((g.advance, lsb));
    }
    loca_offsets.push(glyf.len() as u32);

    if x_min_all == i16::MAX {
        x_min_all = 0;
        y_min_all = 0;
        x_max_all = 0;
        y_max_all = 0;
        min_lsb = 0;
        min_rsb = 0;
        max_extent = 0;
    }

    let avg_char_width = sum_adv
        .checked_div(non_zero_adv_count)
        .map_or(1000i16, |v| v as i16);

    let loca = encode_loca_long(&loca_offsets);
    let hmtx = encode_hmtx(&hmtx_entries);
    let head = encode_head(
        UPEM as u16,
        x_min_all,
        y_min_all,
        x_max_all,
        y_max_all,
        meta.weight_class >= 700,
        meta.is_italic,
    );
    let hhea = encode_hhea(
        ASCENDER,
        DESCENDER,
        LINE_GAP,
        max_adv,
        min_lsb,
        min_rsb,
        max_extent,
        num_glyphs,
        meta.is_italic,
    );
    let gasp = encode_gasp();
    let cvt = encode_cvt(meta.weight_class >= 700);
    let fpgm = encode_fpgm();
    let prep = encode_prep();
    let max_instr = prep.len().max(fpgm.len()).max(usize::from(max_glyph_instr)) as u16;
    let maxp = encode_maxp(num_glyphs, max_points, max_contours, max_instr);
    let os2 = encode_os2(
        meta,
        avg_char_width,
        ASCENDER,
        DESCENDER,
        X_HEIGHT,
        CAP_HEIGHT,
        &codepoint_map,
    );
    let cmap = encode_cmap(&codepoint_map)?;
    let name = encode_name(meta);
    let post = encode_post_v2(&glyph_names, meta.is_fixed_pitch, meta.is_italic);

    let mut tables: Vec<([u8; 4], Vec<u8>)> = vec![
        (*b"OS/2", os2),
        (*b"cmap", cmap),
        (*b"cvt ", cvt),
        (*b"fpgm", fpgm),
        (*b"gasp", gasp),
        (*b"glyf", glyf),
        (*b"head", head),
        (*b"hhea", hhea),
        (*b"hmtx", hmtx),
        (*b"loca", loca),
        (*b"maxp", maxp),
        (*b"name", name),
        (*b"post", post),
        (*b"prep", prep),
    ];
    if !gdef_classes.is_empty() {
        let gdef = encode_gdef(gdef_classes)?;
        tables.push((*b"GDEF", gdef));
    }
    if !gsub_inputs.coding.is_empty()
        || !gsub_inputs.deva_akhn.is_empty()
        || !gsub_inputs.deva_rphf.is_empty()
        || !gsub_inputs.deva_blwf.is_empty()
        || !gsub_inputs.deva_half.is_empty()
        || !gsub_inputs.deva_vatu.is_empty()
        || !gsub_inputs.deva_cjct.is_empty()
        || !gsub_inputs.deva_pres.is_empty()
    {
        let gsub = encode_gsub_tables(gsub_inputs)?;
        tables.push((*b"GSUB", gsub));
    }
    if !kern_pairs.is_empty()
        || (!marks.is_empty() && !bases.is_empty())
        || (!mkmk_mark1.is_empty() && !mkmk_mark2.is_empty())
    {
        let gpos = encode_gpos_tables(kern_pairs, marks, bases, mkmk_mark1, mkmk_mark2)?;
        tables.push((*b"GPOS", gpos));
    }
    if !kern_pairs.is_empty() {
        let kern = encode_kern(kern_pairs);
        tables.push((*b"kern", kern));
    }

    Ok(assemble_sfnt(&mut tables))
}

/// Assembles sorted SFNT tables with valid table checksums and `head.checkSumAdjustment`.
pub fn assemble_sfnt(tables: &mut [([u8; 4], Vec<u8>)]) -> Vec<u8> {
    tables.sort_by_key(|(tag, _)| *tag);
    let num_tables = tables.len() as u16;
    let mut entry_selector = 0u16;
    let mut max_pow2 = 1u16;
    while (max_pow2 << 1) <= num_tables {
        max_pow2 <<= 1;
        entry_selector += 1;
    }
    let search_range = max_pow2 * 16;
    let range_shift = num_tables * 16 - search_range;

    let mut out = Vec::new();
    // Offset table (12 bytes)
    out.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    out.extend_from_slice(&num_tables.to_be_bytes());
    out.extend_from_slice(&search_range.to_be_bytes());
    out.extend_from_slice(&entry_selector.to_be_bytes());
    out.extend_from_slice(&range_shift.to_be_bytes());

    let dir_start = out.len();
    out.resize(dir_start + (tables.len() * 16), 0);

    let mut head_offset = None;
    for (idx, (tag, data)) in tables.iter().enumerate() {
        let offset = out.len() as u32;
        let checksum = if tag == b"head" {
            head_offset = Some(offset as usize);
            let mut zeroed = data.clone();
            if zeroed.len() >= 12 {
                zeroed[8..12].copy_from_slice(&0u32.to_be_bytes());
            }
            sfnt_checksum(&zeroed)
        } else {
            sfnt_checksum(data)
        };
        let length = data.len() as u32;
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let rec = dir_start + idx * 16;
        out[rec..rec + 4].copy_from_slice(tag);
        out[rec + 4..rec + 8].copy_from_slice(&checksum.to_be_bytes());
        out[rec + 8..rec + 12].copy_from_slice(&offset.to_be_bytes());
        out[rec + 12..rec + 16].copy_from_slice(&length.to_be_bytes());
    }

    if let Some(ho) = head_offset
        && ho + 12 <= out.len()
    {
        out[ho + 8..ho + 12].copy_from_slice(&0u32.to_be_bytes());
        let whole_sum = sfnt_checksum(&out);
        let adj = 0xB1B0_AFBAu32.wrapping_sub(whole_sum);
        out[ho + 8..ho + 12].copy_from_slice(&adj.to_be_bytes());
    }

    out
}

/// Generates per-contour Y-axis TrueType bytecode snapping on-curve bottom/top anchors
/// (including round-bowl overshoot entries) to CVT indices.
fn generate_glyph_instructions(contours: &[crate::outline::Contour]) -> Vec<u8> {
    const TOL: i16 = 18;
    const SHIRO_Y: i16 = 1220;
    const MAX_HINTED_CONTOURS: usize = 4;

    let mut anchors: Vec<(usize, u8)> = Vec::with_capacity(MAX_HINTED_CONTOURS * 2);
    let mut base_idx = 0usize;

    for contour in contours.iter().take(MAX_HINTED_CONTOURS) {
        let mut bot_anchor: Option<(usize, i16, u8)> = None;
        let mut top_anchor: Option<(usize, i16, u8)> = None;

        for (local_i, p) in contour.0.iter().enumerate() {
            let idx = base_idx + local_i;
            if !p.on_curve || idx > usize::from(u16::MAX) {
                continue;
            }
            for (target_y, cvt_idx) in [
                (0i16, 0u8),
                (-OVERSHOOT, 9u8),
                (DESCENDER, 4u8),
            ] {
                let d = (p.y - target_y).abs();
                if d <= TOL && bot_anchor.is_none_or(|(_, best, _)| d < best) {
                    bot_anchor = Some((idx, d, cvt_idx));
                }
            }
            for (target_y, cvt_idx) in [
                (CAP_HEIGHT, 2u8),
                (CAP_HEIGHT + OVERSHOOT, 11u8),
                (SHIRO_Y, 8u8),
                (X_HEIGHT, 1u8),
                (X_HEIGHT + OVERSHOOT, 10u8),
            ] {
                let d = (p.y - target_y).abs();
                if d <= TOL && top_anchor.is_none_or(|(_, best, _)| d < best) {
                    top_anchor = Some((idx, d, cvt_idx));
                }
            }
        }

        if let Some((pt_idx, _, cvt_idx)) = bot_anchor
            && anchors.iter().all(|(existing, _)| *existing != pt_idx)
        {
            anchors.push((pt_idx, cvt_idx));
        }
        if let Some((pt_idx, _, cvt_idx)) = top_anchor
            && anchors.iter().all(|(existing, _)| *existing != pt_idx)
        {
            anchors.push((pt_idx, cvt_idx));
        }
        base_idx += contour.0.len();
    }

    if anchors.is_empty() {
        return Vec::new();
    }

    let mut code = Vec::with_capacity(anchors.len() * 6 + 2);
    code.push(0x00); // SVTCA[0] (Y-axis)
    for (pt_idx, cvt_idx) in anchors {
        if pt_idx <= 255 {
            code.extend_from_slice(&[0xB1, pt_idx as u8, cvt_idx]); // PUSHB_2 point, cvt
        } else {
            let hi = (pt_idx >> 8) as u8;
            let lo = (pt_idx & 0xFF) as u8;
            code.extend_from_slice(&[0xB9, hi, lo, 0x00, cvt_idx]); // PUSHW_2 point, cvt
        }
        code.push(0x3F); // MIAP[1] (Move Indirect Absolute Point with grid rounding)
    }
    code.push(0x30); // IUP[0] (Interpolate Untouched Points in Y)
    code
}

fn encode_simple_glyph(
    outline: &crate::outline::GlyphOutline,
    hint_y: bool,
) -> Result<(Vec<u8>, u16), String> {
    let b = outline.bbox();
    let num_contours = i16::try_from(outline.contours.len())
        .map_err(|_| "Contour count exceeds i16::MAX.".to_owned())?;
    let mut buf = Vec::new();
    buf.extend_from_slice(&num_contours.to_be_bytes());
    buf.extend_from_slice(&b.x_min.to_be_bytes());
    buf.extend_from_slice(&b.y_min.to_be_bytes());
    buf.extend_from_slice(&b.x_max.to_be_bytes());
    buf.extend_from_slice(&b.y_max.to_be_bytes());

    let mut end_idx = 0usize;
    let mut all_pts = Vec::new();
    for c in &outline.contours {
        if c.0.is_empty() {
            continue;
        }
        end_idx += c.0.len();
        buf.extend_from_slice(&((end_idx - 1) as u16).to_be_bytes());
        all_pts.extend_from_slice(&c.0);
    }

    let instructions = if hint_y {
        generate_glyph_instructions(&outline.contours)
    } else {
        Vec::new()
    };
    let instr_len = u16::try_from(instructions.len())
        .map_err(|_| "Glyph instruction length exceeds u16::MAX.".to_owned())?;
    buf.extend_from_slice(&instr_len.to_be_bytes());
    buf.extend_from_slice(&instructions);

    let mut flags = Vec::with_capacity(all_pts.len());
    let mut x_bytes = Vec::new();
    let mut y_bytes = Vec::new();
    let mut prev_x = 0i32;
    let mut prev_y = 0i32;

    for p in &all_pts {
        let mut f = if p.on_curve { 0x01u8 } else { 0x00u8 };
        let dx = (p.x as i32) - prev_x;
        let dy = (p.y as i32) - prev_y;
        prev_x = p.x as i32;
        prev_y = p.y as i32;

        if dx == 0 {
            f |= 0x10;
        } else if (-255..=255).contains(&dx) {
            f |= 0x02;
            if dx > 0 {
                f |= 0x10;
            }
            x_bytes.push(dx.unsigned_abs() as u8);
        } else {
            x_bytes.extend_from_slice(&(dx as i16).to_be_bytes());
        }

        if dy == 0 {
            f |= 0x20;
        } else if (-255..=255).contains(&dy) {
            f |= 0x04;
            if dy > 0 {
                f |= 0x20;
            }
            y_bytes.push(dy.unsigned_abs() as u8);
        } else {
            y_bytes.extend_from_slice(&(dy as i16).to_be_bytes());
        }

        flags.push(f);
    }

    buf.extend_from_slice(&flags);
    buf.extend_from_slice(&x_bytes);
    buf.extend_from_slice(&y_bytes);
    Ok((buf, instr_len))
}

fn encode_loca_long(offsets: &[u32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(offsets.len() * 4);
    for &off in offsets {
        buf.extend_from_slice(&off.to_be_bytes());
    }
    buf
}

fn encode_hmtx(entries: &[(u16, i16)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(entries.len() * 4);
    for &(adv, lsb) in entries {
        buf.extend_from_slice(&adv.to_be_bytes());
        buf.extend_from_slice(&lsb.to_be_bytes());
    }
    buf
}

fn encode_head(
    upem: u16,
    x_min: i16,
    y_min: i16,
    x_max: i16,
    y_max: i16,
    bold: bool,
    italic: bool,
) -> Vec<u8> {
    let mac_style = u16::from(bold) | (u16::from(italic) << 1);
    let mut buf = Vec::with_capacity(54);
    buf.extend_from_slice(&1u16.to_be_bytes()); // majorVersion
    buf.extend_from_slice(&0u16.to_be_bytes()); // minorVersion
    buf.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // fontRevision 1.0
    buf.extend_from_slice(&0u32.to_be_bytes()); // checkSumAdjustment placeholder
    buf.extend_from_slice(&0x5F0F_3CF5u32.to_be_bytes()); // magicNumber
    buf.extend_from_slice(&0x001Fu16.to_be_bytes()); // flags (hinted TrueType)
    buf.extend_from_slice(&upem.to_be_bytes());
    buf.extend_from_slice(&0i64.to_be_bytes()); // created (deterministic 0)
    buf.extend_from_slice(&0i64.to_be_bytes()); // modified (deterministic 0)
    buf.extend_from_slice(&x_min.to_be_bytes());
    buf.extend_from_slice(&y_min.to_be_bytes());
    buf.extend_from_slice(&x_max.to_be_bytes());
    buf.extend_from_slice(&y_max.to_be_bytes());
    buf.extend_from_slice(&mac_style.to_be_bytes()); // macStyle
    buf.extend_from_slice(&8u16.to_be_bytes()); // lowestRecPPEM
    buf.extend_from_slice(&2i16.to_be_bytes()); // fontDirectionHint
    buf.extend_from_slice(&1i16.to_be_bytes()); // indexToLocFormat = long (32-bit)
    buf.extend_from_slice(&0i16.to_be_bytes()); // glyphDataFormat
    buf
}

#[allow(clippy::too_many_arguments)]
fn encode_hhea(
    ascender: i16,
    descender: i16,
    line_gap: i16,
    max_adv: u16,
    min_lsb: i16,
    min_rsb: i16,
    max_extent: i16,
    num_hmetrics: u16,
    italic: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(36);
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&ascender.to_be_bytes());
    buf.extend_from_slice(&descender.to_be_bytes());
    buf.extend_from_slice(&line_gap.to_be_bytes());
    buf.extend_from_slice(&max_adv.to_be_bytes());
    buf.extend_from_slice(&min_lsb.to_be_bytes());
    buf.extend_from_slice(&min_rsb.to_be_bytes());
    buf.extend_from_slice(&max_extent.to_be_bytes());
    buf.extend_from_slice(&(if italic { 1000i16 } else { 1i16 }).to_be_bytes()); // caretSlopeRise
    buf.extend_from_slice(&(if italic { 194i16 } else { 0i16 }).to_be_bytes()); // caretSlopeRun
    buf.extend_from_slice(&0i16.to_be_bytes()); // caretOffset
    for _ in 0..4 {
        buf.extend_from_slice(&0i16.to_be_bytes()); // reserved
    }
    buf.extend_from_slice(&0i16.to_be_bytes()); // metricDataFormat
    buf.extend_from_slice(&num_hmetrics.to_be_bytes());
    buf
}

fn encode_gasp() -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&1u16.to_be_bytes()); // version 1
    buf.extend_from_slice(&3u16.to_be_bytes()); // numRanges
    // 0..=8 ppem: grayscale only
    buf.extend_from_slice(&8u16.to_be_bytes());
    buf.extend_from_slice(&0x0002u16.to_be_bytes());
    // 9..=20 ppem: gridfit + grayscale + symmetric smoothing (11-14 px UI/terminal targets)
    buf.extend_from_slice(&20u16.to_be_bytes());
    buf.extend_from_slice(&0x000Fu16.to_be_bytes());
    // >20 ppem: grayscale + symmetric smoothing
    buf.extend_from_slice(&0xFFFFu16.to_be_bytes());
    buf.extend_from_slice(&0x000Au16.to_be_bytes());
    buf
}

fn encode_cvt(bold: bool) -> Vec<u8> {
    let (stem, hbar) = if bold {
        (196i16, 182i16)
    } else {
        (128i16, 118i16)
    };
    // Index 8 (1220) pins the Devanagari Shirorekha bar; 9..=11 hold optical overshoot targets.
    let values: [i16; 12] = [
        0,
        X_HEIGHT,
        CAP_HEIGHT,
        ASCENDER,
        DESCENDER,
        stem,
        hbar,
        OVERSHOOT,
        1220,
        -OVERSHOOT,
        X_HEIGHT + OVERSHOOT,
        CAP_HEIGHT + OVERSHOOT,
    ];
    let mut buf = Vec::with_capacity(values.len() * 2);
    for v in values {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf
}

fn encode_fpgm() -> Vec<u8> {
    // PUSHB_1 0; FDEF; RTG; ENDF
    vec![0xB0, 0x00, 0x2C, 0x18, 0x2D]
}

fn encode_prep() -> Vec<u8> {
    // PUSHW_1 0x01FF; SCANCTRL; PUSHB_1 4; SCANTYPE; PUSHB_1 96; SCVTCI
    vec![0xB8, 0x01, 0xFF, 0x85, 0xB0, 0x04, 0x8D, 0xB0, 0x60, 0x1D]
}

fn encode_maxp(num_glyphs: u16, max_points: u16, max_contours: u16, max_instr: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    buf.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    buf.extend_from_slice(&num_glyphs.to_be_bytes());
    buf.extend_from_slice(&max_points.to_be_bytes());
    buf.extend_from_slice(&max_contours.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // maxCompositePoints
    buf.extend_from_slice(&0u16.to_be_bytes()); // maxCompositeContours
    buf.extend_from_slice(&2u16.to_be_bytes()); // maxZones
    buf.extend_from_slice(&0u16.to_be_bytes()); // maxTwilightPoints
    buf.extend_from_slice(&8u16.to_be_bytes()); // maxStorage
    buf.extend_from_slice(&1u16.to_be_bytes()); // maxFunctionDefs
    buf.extend_from_slice(&0u16.to_be_bytes()); // maxInstructionDefs
    buf.extend_from_slice(&32u16.to_be_bytes()); // maxStackElements
    buf.extend_from_slice(&max_instr.to_be_bytes()); // maxSizeOfInstructions
    buf.extend_from_slice(&0u16.to_be_bytes()); // maxComponentElements
    buf.extend_from_slice(&0u16.to_be_bytes()); // maxComponentDepth
    buf
}

fn encode_os2(
    meta: &FontMetadata,
    avg_char_width: i16,
    ascender: i16,
    descender: i16,
    x_height: i16,
    cap_height: i16,
    cmap: &BTreeMap<u32, u16>,
) -> Vec<u8> {
    let first_cp = cmap.keys().next().copied().unwrap_or(0x0020).min(0xFFFF) as u16;
    let last_cp = cmap
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0x007E)
        .min(0xFFFF) as u16;
    let bold = meta.weight_class >= 700;
    let italic = meta.is_italic;
    let fs_selection: u16 = 0x0080
        | if bold { 0x0020 } else { 0 }
        | if italic { 0x0001 } else { 0 }
        | if !bold && !italic { 0x0040 } else { 0 };
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(&4u16.to_be_bytes()); // version 4
    buf.extend_from_slice(&avg_char_width.to_be_bytes());
    buf.extend_from_slice(&meta.weight_class.to_be_bytes());
    buf.extend_from_slice(&5u16.to_be_bytes()); // usWidthClass = Normal
    buf.extend_from_slice(&0u16.to_be_bytes()); // fsType = installable
    buf.extend_from_slice(&1330i16.to_be_bytes()); // ySubscriptXSize
    buf.extend_from_slice(&1230i16.to_be_bytes()); // ySubscriptYSize
    buf.extend_from_slice(&0i16.to_be_bytes());
    buf.extend_from_slice(&280i16.to_be_bytes());
    buf.extend_from_slice(&1330i16.to_be_bytes()); // ySuperscriptXSize
    buf.extend_from_slice(&1230i16.to_be_bytes()); // ySuperscriptYSize
    buf.extend_from_slice(&0i16.to_be_bytes());
    buf.extend_from_slice(&970i16.to_be_bytes());
    buf.extend_from_slice(&102i16.to_be_bytes()); // yStrikeoutSize
    buf.extend_from_slice(&530i16.to_be_bytes()); // yStrikeoutPosition
    buf.extend_from_slice(&0i16.to_be_bytes()); // sFamilyClass
    // panose[10]: Sans, Normal, Weight, Proportion
    let weight_p = if bold { 8u8 } else { 5u8 };
    let panose = [2, 11, weight_p, meta.panose_proportion, 2, 2, 3, 2, 2, 4];
    buf.extend_from_slice(&panose);
    // ulUnicodeRange1..4 computed dynamically from mapped codepoints
    let mut r1 = 0u32;
    let mut r2 = 0u32;
    let mut r3 = 0u32;
    for &cp in cmap.keys() {
        match cp {
            0x0020..=0x007E => r1 |= 1 << 0,  // Basic Latin
            0x00A1..=0x00FF => r1 |= 1 << 1,  // Latin-1 Supplement
            0x0100..=0x017F => r1 |= 1 << 2,  // Latin Extended-A
            0x0370..=0x03FF => r1 |= 1 << 7,  // Greek and Coptic
            0x0900..=0x097F => r1 |= 1 << 15, // Devanagari
            0x1E00..=0x1EFF => r1 |= 1 << 29, // Latin Extended Additional (IAST)
            0x2190..=0x21FF => r2 |= 1 << 5,  // Arrows (bit 37)
            0x2200..=0x22FF => r2 |= 1 << 6,  // Mathematical Operators (bit 38)
            0x2500..=0x257F => r2 |= 1 << 12, // Box Drawing (bit 44)
            0x2580..=0x259F => r2 |= 1 << 13, // Block Elements (bit 45)
            0x25A0..=0x25FF => r2 |= 1 << 14, // Geometric Shapes (bit 46)
            0x2600..=0x26FF => r2 |= 1 << 15, // Misc Symbols (bit 47)
            0xE000..=0xF8FF => r2 |= 1 << 28, // PUA BMP (bit 60)
            0x10000.. => r3 |= 1 << 26,       // Non-Plane 0 / Plane-15 PUA (bit 90)
            _ => {}
        }
    }
    buf.extend_from_slice(&r1.to_be_bytes());
    buf.extend_from_slice(&r2.to_be_bytes());
    buf.extend_from_slice(&r3.to_be_bytes());
    buf.extend_from_slice(&0x0000_0000u32.to_be_bytes());
    buf.extend_from_slice(b"SRX "); // achVendID
    buf.extend_from_slice(&fs_selection.to_be_bytes());
    buf.extend_from_slice(&first_cp.to_be_bytes());
    buf.extend_from_slice(&last_cp.to_be_bytes());
    buf.extend_from_slice(&ascender.to_be_bytes());
    buf.extend_from_slice(&descender.to_be_bytes());
    buf.extend_from_slice(&0i16.to_be_bytes()); // sTypoLineGap
    buf.extend_from_slice(&(ascender.max(0) as u16).to_be_bytes());
    buf.extend_from_slice(&(descender.unsigned_abs()).to_be_bytes());
    buf.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // ulCodePageRange1 (Latin 1)
    buf.extend_from_slice(&0u32.to_be_bytes()); // ulCodePageRange2
    buf.extend_from_slice(&x_height.to_be_bytes());
    buf.extend_from_slice(&cap_height.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // usDefaultChar
    buf.extend_from_slice(&0x0020u16.to_be_bytes()); // usBreakChar
    buf.extend_from_slice(&3u16.to_be_bytes()); // usMaxContext
    buf
}

fn encode_cmap(map: &BTreeMap<u32, u16>) -> Result<Vec<u8>, String> {
    let f4 = encode_cmap_format4(map)?;
    let f12 = encode_cmap_format12(map);

    let header_len = 4 + 2 * 8; // 2 encoding records: (0, 3) f4 and (3, 10) f12
    // Actually include (3, 1) BMP Format 4 and (3, 10) Full Unicode Format 12 + (0, 4) Full Unicode Format 12.
    let num_recs = 3u16;
    let rec_start = 4usize;
    let hdr_len = rec_start + (num_recs as usize) * 8;
    let f4_off = hdr_len as u32;
    let f12_off = f4_off + (f4.len() as u32);

    let _ = header_len;
    let mut buf = Vec::with_capacity(hdr_len + f4.len() + f12.len());
    buf.extend_from_slice(&0u16.to_be_bytes()); // version
    buf.extend_from_slice(&num_recs.to_be_bytes());
    // (0, 4) Unicode full repertoire -> Format 12
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&f12_off.to_be_bytes());
    // (3, 1) Windows Unicode BMP -> Format 4
    buf.extend_from_slice(&3u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&f4_off.to_be_bytes());
    // (3, 10) Windows Unicode full repertoire -> Format 12
    buf.extend_from_slice(&3u16.to_be_bytes());
    buf.extend_from_slice(&10u16.to_be_bytes());
    buf.extend_from_slice(&f12_off.to_be_bytes());

    buf.extend_from_slice(&f4);
    buf.extend_from_slice(&f12);
    Ok(buf)
}

fn encode_cmap_format4(map: &BTreeMap<u32, u16>) -> Result<Vec<u8>, String> {
    // Group contiguous BMP codepoints with constant gid - cp delta.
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

    let seg_count =
        u16::try_from(segs.len()).map_err(|_| "cmap format 4 segment overflow.".to_owned())?;
    let seg_count_x2 = seg_count
        .checked_mul(2)
        .ok_or_else(|| "cmap format 4 segCountX2 overflow.".to_owned())?;
    let mut entry_selector = 0u16;
    let mut max_pow2 = 1u16;
    while (max_pow2 << 1) <= seg_count {
        max_pow2 <<= 1;
        entry_selector += 1;
    }
    let search_range = max_pow2 * 2;
    let range_shift = seg_count_x2 - search_range;

    let length = seg_count
        .checked_mul(8)
        .and_then(|n| 16u16.checked_add(n))
        .ok_or_else(|| "cmap format 4 length overflow.".to_owned())?;
    let mut buf = Vec::with_capacity(length as usize);
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&length.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // language
    buf.extend_from_slice(&seg_count_x2.to_be_bytes());
    buf.extend_from_slice(&search_range.to_be_bytes());
    buf.extend_from_slice(&entry_selector.to_be_bytes());
    buf.extend_from_slice(&range_shift.to_be_bytes());
    for s in &segs {
        buf.extend_from_slice(&s.end.to_be_bytes());
    }
    buf.extend_from_slice(&0u16.to_be_bytes()); // reservedPad
    for s in &segs {
        buf.extend_from_slice(&s.start.to_be_bytes());
    }
    for s in &segs {
        buf.extend_from_slice(&s.delta.to_be_bytes());
    }
    for _ in &segs {
        buf.extend_from_slice(&0u16.to_be_bytes()); // idRangeOffset = 0 (delta mode)
    }
    Ok(buf)
}

fn encode_cmap_format12(map: &BTreeMap<u32, u16>) -> Vec<u8> {
    struct Group {
        start_cp: u32,
        end_cp: u32,
        start_gid: u32,
    }
    let mut groups: Vec<Group> = Vec::new();
    for (&cp, &gid) in map {
        let g = u32::from(gid);
        if let Some(last) = groups.last_mut()
            && cp == last.end_cp + 1
            && g == last.start_gid + (cp - last.start_cp)
        {
            last.end_cp = cp;
        } else {
            groups.push(Group {
                start_cp: cp,
                end_cp: cp,
                start_gid: g,
            });
        }
    }
    let length = 16u32 + (groups.len() as u32) * 12;
    let mut buf = Vec::with_capacity(length as usize);
    buf.extend_from_slice(&12u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // reserved
    buf.extend_from_slice(&length.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // language
    buf.extend_from_slice(&(groups.len() as u32).to_be_bytes());
    for grp in groups {
        buf.extend_from_slice(&grp.start_cp.to_be_bytes());
        buf.extend_from_slice(&grp.end_cp.to_be_bytes());
        buf.extend_from_slice(&grp.start_gid.to_be_bytes());
    }
    buf
}

fn encode_name(meta: &FontMetadata) -> Vec<u8> {
    let entries: Vec<(u16, &str)> = vec![
        (0, &meta.copyright),
        (1, &meta.family),
        (2, &meta.subfamily),
        (3, &meta.unique_id),
        (4, &meta.full_name),
        (5, &meta.version_str),
        (6, &meta.postscript_name),
        (8, &meta.manufacturer),
        (9, &meta.designer),
        (10, &meta.description),
        (11, &meta.vendor_url),
        (13, &meta.license_desc),
        (14, &meta.license_url),
        (16, &meta.family),
        (17, &meta.subfamily),
    ];

    struct NameRec {
        platform_id: u16,
        encoding_id: u16,
        language_id: u16,
        name_id: u16,
        bytes: Vec<u8>,
    }

    let mut recs = Vec::with_capacity(entries.len() * 2);
    // Platform 1 (MacRoman) — sorted before Platform 3 per OpenType spec.
    for &(id, text) in &entries {
        let mac: Vec<u8> = text
            .chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b' ' })
            .collect();
        recs.push(NameRec {
            platform_id: 1,
            encoding_id: 0,
            language_id: 0,
            name_id: id,
            bytes: mac,
        });
    }
    // Platform 3 (Windows UTF-16BE, en-US 0x0409)
    for &(id, text) in &entries {
        let mut u16b = Vec::with_capacity(text.len() * 2);
        for unit in text.encode_utf16() {
            u16b.extend_from_slice(&unit.to_be_bytes());
        }
        recs.push(NameRec {
            platform_id: 3,
            encoding_id: 1,
            language_id: 0x0409,
            name_id: id,
            bytes: u16b,
        });
    }
    recs.sort_by_key(|r| (r.platform_id, r.encoding_id, r.language_id, r.name_id));

    let count = recs.len() as u16;
    let string_offset = 6u16 + count * 12;
    let mut storage = Vec::new();
    let mut buf = Vec::with_capacity(string_offset as usize + 512);
    buf.extend_from_slice(&0u16.to_be_bytes()); // format 0
    buf.extend_from_slice(&count.to_be_bytes());
    buf.extend_from_slice(&string_offset.to_be_bytes());

    for r in recs {
        let off = storage.len() as u16;
        let len = r.bytes.len() as u16;
        storage.extend_from_slice(&r.bytes);
        buf.extend_from_slice(&r.platform_id.to_be_bytes());
        buf.extend_from_slice(&r.encoding_id.to_be_bytes());
        buf.extend_from_slice(&r.language_id.to_be_bytes());
        buf.extend_from_slice(&r.name_id.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&off.to_be_bytes());
    }
    buf.extend_from_slice(&storage);
    buf
}

fn encode_post_v2(names: &[String], is_fixed_pitch: bool, is_italic: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(34 + names.len() * 10);
    let italic_angle: i32 = if is_italic { (-11i32) << 16 } else { 0 };
    buf.extend_from_slice(&0x0002_0000u32.to_be_bytes()); // v2.0
    buf.extend_from_slice(&italic_angle.to_be_bytes()); // italicAngle (Fixed 16.16)
    buf.extend_from_slice(&(-180i16).to_be_bytes()); // underlinePosition
    buf.extend_from_slice(&90i16.to_be_bytes()); // underlineThickness
    buf.extend_from_slice(&(if is_fixed_pitch { 1u32 } else { 0u32 }).to_be_bytes());
    for _ in 0..4 {
        buf.extend_from_slice(&0u32.to_be_bytes()); // min/maxMemType
    }
    buf.extend_from_slice(&(names.len() as u16).to_be_bytes());

    let mut extra_strings = Vec::new();
    let mut next_custom = 258u16;
    for name in names {
        if name == ".notdef" {
            buf.extend_from_slice(&0u16.to_be_bytes());
        } else if name == "space" {
            buf.extend_from_slice(&3u16.to_be_bytes());
        } else {
            buf.extend_from_slice(&next_custom.to_be_bytes());
            next_custom = next_custom.saturating_add(1);
            let bytes = name.as_bytes();
            extra_strings.push(bytes.len().min(255) as u8);
            extra_strings.extend_from_slice(&bytes[..bytes.len().min(255)]);
        }
    }
    buf.extend_from_slice(&extra_strings);
    buf
}

/// Encodes a single OpenType `GSUB` Lookup Type 4 (Ligature Substitution) table.
fn encode_ligature_lookup(rules: &[GsubLigatureRule]) -> Result<Vec<u8>, String> {
    let mut by_first: BTreeMap<u16, Vec<(Vec<u16>, u16)>> = BTreeMap::new();
    for rule in rules {
        if rule.inputs.len() < 2 {
            return Err("GSUB ligature rule requires at least 2 input glyphs.".to_owned());
        }
        let first = rule.inputs[0];
        let rest = rule.inputs[1..].to_vec();
        by_first.entry(first).or_default().push((rest, rule.output));
    }
    for list in by_first.values_mut() {
        list.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    }

    let first_gids: Vec<u16> = by_first.keys().copied().collect();
    let mut coverage = Vec::with_capacity(4 + first_gids.len() * 2);
    coverage.extend_from_slice(&1u16.to_be_bytes());
    coverage.extend_from_slice(&(first_gids.len() as u16).to_be_bytes());
    for g in &first_gids {
        coverage.extend_from_slice(&g.to_be_bytes());
    }

    let mut lig_sets: Vec<Vec<u8>> = Vec::with_capacity(first_gids.len());
    for gid in &first_gids {
        let Some(list) = by_first.get(gid) else {
            continue;
        };
        let mut lig_tables: Vec<Vec<u8>> = Vec::with_capacity(list.len());
        for (rest, out_gid) in list {
            let mut lt = Vec::with_capacity(4 + rest.len() * 2);
            lt.extend_from_slice(&out_gid.to_be_bytes());
            lt.extend_from_slice(&((rest.len() + 1) as u16).to_be_bytes());
            for &rg in rest {
                lt.extend_from_slice(&rg.to_be_bytes());
            }
            lig_tables.push(lt);
        }
        let hdr_len = 2 + lig_tables.len() * 2;
        let mut set_buf = Vec::with_capacity(hdr_len + 64);
        set_buf.extend_from_slice(&(lig_tables.len() as u16).to_be_bytes());
        let mut off = u16::try_from(hdr_len)
            .map_err(|_| "GSUB LigatureSet header offset overflow.".to_owned())?;
        for lt in &lig_tables {
            set_buf.extend_from_slice(&off.to_be_bytes());
            let lt_len = u16::try_from(lt.len())
                .map_err(|_| "GSUB Ligature table length overflow.".to_owned())?;
            off = off
                .checked_add(lt_len)
                .ok_or_else(|| "GSUB LigatureSet offset overflow.".to_owned())?;
        }
        for lt in lig_tables {
            set_buf.extend_from_slice(&lt);
        }
        lig_sets.push(set_buf);
    }

    let sub_hdr_len = 6 + lig_sets.len() * 2;
    let mut set_offsets = Vec::with_capacity(lig_sets.len());
    let mut cur_off =
        u16::try_from(sub_hdr_len).map_err(|_| "GSUB subtable header overflow.".to_owned())?;
    for s in &lig_sets {
        set_offsets.push(cur_off);
        let s_len =
            u16::try_from(s.len()).map_err(|_| "GSUB LigatureSet length overflow.".to_owned())?;
        cur_off = cur_off
            .checked_add(s_len)
            .ok_or_else(|| "GSUB subtable offset overflow.".to_owned())?;
    }
    let cov_off = cur_off;
    let mut subtable = Vec::with_capacity(usize::from(cov_off) + coverage.len());
    subtable.extend_from_slice(&1u16.to_be_bytes());
    subtable.extend_from_slice(&cov_off.to_be_bytes());
    subtable.extend_from_slice(&(lig_sets.len() as u16).to_be_bytes());
    for o in set_offsets {
        subtable.extend_from_slice(&o.to_be_bytes());
    }
    for s in lig_sets {
        subtable.extend_from_slice(&s);
    }
    subtable.extend_from_slice(&coverage);

    let mut lookup = Vec::with_capacity(8 + subtable.len());
    lookup.extend_from_slice(&4u16.to_be_bytes()); // lookupType = 4
    lookup.extend_from_slice(&0u16.to_be_bytes()); // lookupFlag = 0
    lookup.extend_from_slice(&1u16.to_be_bytes()); // subTableCount = 1
    lookup.extend_from_slice(&8u16.to_be_bytes()); // subtableOffset = 8
    lookup.extend_from_slice(&subtable);
    Ok(lookup)
}

/// Encodes a shared OpenType v1.0 `GSUB`/`GPOS` header with sorted `ScriptList`, `FeatureList`, and `LookupList`.
fn encode_otl_layout_table(
    table_name: &str,
    scripts_in: &mut [([u8; 4], Vec<u16>)],
    features_in: &mut [([u8; 4], Vec<u16>)],
    lookups: Vec<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    features_in.sort_by_key(|(tag, _)| *tag);
    scripts_in.sort_by_key(|(tag, _)| *tag);

    let mut feat_tables: Vec<Vec<u8>> = Vec::with_capacity(features_in.len());
    for (_, l_idxs) in features_in.iter() {
        let mut ft = Vec::with_capacity(4 + l_idxs.len() * 2);
        ft.extend_from_slice(&0u16.to_be_bytes());
        ft.extend_from_slice(&(l_idxs.len() as u16).to_be_bytes());
        for &li in l_idxs {
            ft.extend_from_slice(&li.to_be_bytes());
        }
        feat_tables.push(ft);
    }
    let feat_hdr_len = 2 + features_in.len() * 6;
    let mut feature_list = Vec::with_capacity(feat_hdr_len + 64);
    feature_list.extend_from_slice(&(features_in.len() as u16).to_be_bytes());
    let mut f_off = u16::try_from(feat_hdr_len)
        .map_err(|_| format!("{table_name} FeatureList header overflow."))?;
    for (i, (tag, _)) in features_in.iter().enumerate() {
        feature_list.extend_from_slice(tag);
        feature_list.extend_from_slice(&f_off.to_be_bytes());
        let ft_len = u16::try_from(feat_tables[i].len())
            .map_err(|_| format!("{table_name} FeatureTable length overflow."))?;
        f_off = f_off
            .checked_add(ft_len)
            .ok_or_else(|| format!("{table_name} FeatureList offset overflow."))?;
    }
    for ft in feat_tables {
        feature_list.extend_from_slice(&ft);
    }

    let mut script_tables: Vec<Vec<u8>> = Vec::with_capacity(scripts_in.len());
    for (_, f_idxs) in scripts_in.iter() {
        let mut st = Vec::with_capacity(10 + f_idxs.len() * 2);
        st.extend_from_slice(&4u16.to_be_bytes());
        st.extend_from_slice(&0u16.to_be_bytes());
        st.extend_from_slice(&0u16.to_be_bytes());
        st.extend_from_slice(&0xFFFFu16.to_be_bytes());
        st.extend_from_slice(&(f_idxs.len() as u16).to_be_bytes());
        for &fi in f_idxs {
            st.extend_from_slice(&fi.to_be_bytes());
        }
        script_tables.push(st);
    }
    let script_hdr_len = 2 + scripts_in.len() * 6;
    let mut script_list = Vec::with_capacity(script_hdr_len + 64);
    script_list.extend_from_slice(&(scripts_in.len() as u16).to_be_bytes());
    let mut s_off = u16::try_from(script_hdr_len)
        .map_err(|_| format!("{table_name} ScriptList header overflow."))?;
    for (i, (tag, _)) in scripts_in.iter().enumerate() {
        script_list.extend_from_slice(tag);
        script_list.extend_from_slice(&s_off.to_be_bytes());
        let st_len = u16::try_from(script_tables[i].len())
            .map_err(|_| format!("{table_name} ScriptTable length overflow."))?;
        s_off = s_off
            .checked_add(st_len)
            .ok_or_else(|| format!("{table_name} ScriptList offset overflow."))?;
    }
    for st in script_tables {
        script_list.extend_from_slice(&st);
    }

    let lookup_hdr_len = 2 + lookups.len() * 2;
    let mut lookup_list = Vec::with_capacity(lookup_hdr_len + 256);
    lookup_list.extend_from_slice(&(lookups.len() as u16).to_be_bytes());
    let mut l_off = u16::try_from(lookup_hdr_len)
        .map_err(|_| format!("{table_name} LookupList header overflow."))?;
    for lk in &lookups {
        lookup_list.extend_from_slice(&l_off.to_be_bytes());
        let lk_len = u16::try_from(lk.len())
            .map_err(|_| format!("{table_name} Lookup table length overflow."))?;
        l_off = l_off
            .checked_add(lk_len)
            .ok_or_else(|| format!("{table_name} LookupList offset overflow."))?;
    }
    for lk in lookups {
        lookup_list.extend_from_slice(&lk);
    }

    let script_off = 10u16;
    let feat_off = script_off
        .checked_add(
            u16::try_from(script_list.len())
                .map_err(|_| format!("{table_name} ScriptList length overflow."))?,
        )
        .ok_or_else(|| format!("{table_name} featureListOffset overflow."))?;
    let lookup_off = feat_off
        .checked_add(
            u16::try_from(feature_list.len())
                .map_err(|_| format!("{table_name} FeatureList length overflow."))?,
        )
        .ok_or_else(|| format!("{table_name} lookupListOffset overflow."))?;
    let mut buf = Vec::with_capacity(usize::from(lookup_off) + lookup_list.len());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&script_off.to_be_bytes());
    buf.extend_from_slice(&feat_off.to_be_bytes());
    buf.extend_from_slice(&lookup_off.to_be_bytes());
    buf.extend_from_slice(&script_list);
    buf.extend_from_slice(&feature_list);
    buf.extend_from_slice(&lookup_list);
    Ok(buf)
}

/// Encodes an OpenType `GDEF` v1.0 table containing a compact `ClassDefFormat2` glyph class map
/// (`1` = Base, `2` = Ligature, `3` = Mark, `4` = Component).
fn encode_gdef(glyph_classes: &[(u16, u16)]) -> Result<Vec<u8>, String> {
    let mut map: BTreeMap<u16, u16> = BTreeMap::new();
    for &(gid, class) in glyph_classes {
        if !(1..=4).contains(&class) {
            return Err(format!(
                "Invalid GDEF glyph class {class} for glyph {gid} (expected 1..=4)."
            ));
        }
        map.insert(gid, class);
    }
    let mut ranges: Vec<(u16, u16, u16)> = Vec::new();
    for (gid, class) in map {
        if let Some(last) = ranges.last_mut()
            && last.2 == class
            && gid == last.1.saturating_add(1)
        {
            last.1 = gid;
        } else {
            ranges.push((gid, gid, class));
        }
    }
    let range_count = u16::try_from(ranges.len())
        .map_err(|_| "GDEF ClassRangeRecord count overflow.".to_owned())?;
    let mut buf = Vec::with_capacity(12 + 4 + ranges.len() * 6);
    // GDEF Header v1.0 (12 bytes)
    buf.extend_from_slice(&1u16.to_be_bytes()); // majorVersion = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // minorVersion = 0
    buf.extend_from_slice(&12u16.to_be_bytes()); // glyphClassDefOffset = 12
    buf.extend_from_slice(&0u16.to_be_bytes()); // attachListOffset = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ligCaretListOffset = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // markAttachClassDefOffset = 0
    // ClassDefFormat2
    buf.extend_from_slice(&2u16.to_be_bytes()); // classFormat = 2
    buf.extend_from_slice(&range_count.to_be_bytes());
    for (start, end, class) in ranges {
        buf.extend_from_slice(&start.to_be_bytes());
        buf.extend_from_slice(&end.to_be_bytes());
        buf.extend_from_slice(&class.to_be_bytes());
    }
    Ok(buf)
}

/// Encodes an OpenType Coverage Format 1 table from sorted/deduped glyph IDs.
fn encode_coverage_format1(gids: &[u16]) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<u16> = gids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let count =
        u16::try_from(sorted.len()).map_err(|_| "Coverage glyph count overflow.".to_owned())?;
    let mut buf = Vec::with_capacity(4 + sorted.len() * 2);
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&count.to_be_bytes());
    for g in sorted {
        buf.extend_from_slice(&g.to_be_bytes());
    }
    Ok(buf)
}

/// Encodes an OpenType `GSUB` Lookup Type 1 (`SingleSubstFormat2`) substitution table.
fn encode_single_subst_lookup(pairs: &[(u16, u16)]) -> Result<Vec<u8>, String> {
    let mut map: BTreeMap<u16, u16> = BTreeMap::new();
    for &(inp, out) in pairs {
        map.insert(inp, out);
    }
    let inputs: Vec<u16> = map.keys().copied().collect();
    let outputs: Vec<u16> = map.values().copied().collect();
    let cov = encode_coverage_format1(&inputs)?;
    let cov_off = u16::try_from(6 + outputs.len() * 2)
        .map_err(|_| "GSUB SingleSubst coverage offset overflow.".to_owned())?;
    let mut subtable = Vec::with_capacity(usize::from(cov_off) + cov.len());
    subtable.extend_from_slice(&2u16.to_be_bytes()); // substFormat = 2
    subtable.extend_from_slice(&cov_off.to_be_bytes());
    subtable.extend_from_slice(&(outputs.len() as u16).to_be_bytes());
    for g in outputs {
        subtable.extend_from_slice(&g.to_be_bytes());
    }
    subtable.extend_from_slice(&cov);

    let mut lookup = Vec::with_capacity(8 + subtable.len());
    lookup.extend_from_slice(&1u16.to_be_bytes()); // lookupType = 1 (SingleSubst)
    lookup.extend_from_slice(&0u16.to_be_bytes()); // lookupFlag = 0
    lookup.extend_from_slice(&1u16.to_be_bytes()); // subTableCount = 1
    lookup.extend_from_slice(&8u16.to_be_bytes()); // subtableOffset = 8
    lookup.extend_from_slice(&subtable);
    Ok(lookup)
}

/// Encodes an OpenType `GSUB` Lookup Type 6 (`ChainContextSubstFormat3`) lookahead lookup
/// referencing `single_subst_lookup_idx` at `sequenceIndex = 0`.
fn encode_chain_context_subst_lookup(
    rules: &[GsubChainRule],
    single_subst_lookup_idx: u16,
) -> Result<Vec<u8>, String> {
    let mut subtables: Vec<Vec<u8>> = Vec::with_capacity(rules.len());
    for rule in rules {
        let input_cov = encode_coverage_format1(&[rule.input_gid])?;
        let mut la_covs: Vec<Vec<u8>> = Vec::with_capacity(rule.lookahead_sets.len());
        for set in &rule.lookahead_sets {
            la_covs.push(encode_coverage_format1(set)?);
        }
        let la_count = u16::try_from(la_covs.len())
            .map_err(|_| "GSUB ChainContext lookahead count overflow.".to_owned())?;
        let hdr_len = 2 + 2 + 2 + 2 + 2 + la_covs.len() * 2 + 2 + 4;
        let mut off = u16::try_from(hdr_len)
            .map_err(|_| "GSUB ChainContext header offset overflow.".to_owned())?;
        let input_cov_off = off;
        off = off
            .checked_add(
                u16::try_from(input_cov.len())
                    .map_err(|_| "GSUB ChainContext input coverage overflow.".to_owned())?,
            )
            .ok_or_else(|| "GSUB ChainContext offset overflow.".to_owned())?;
        let mut la_offs = Vec::with_capacity(la_covs.len());
        for c in &la_covs {
            la_offs.push(off);
            off = off
                .checked_add(
                    u16::try_from(c.len())
                        .map_err(|_| "GSUB ChainContext lookahead coverage overflow.".to_owned())?,
                )
                .ok_or_else(|| "GSUB ChainContext offset overflow.".to_owned())?;
        }
        let mut st = Vec::with_capacity(usize::from(off));
        st.extend_from_slice(&3u16.to_be_bytes()); // substFormat = 3
        st.extend_from_slice(&0u16.to_be_bytes()); // backtrackGlyphCount = 0
        st.extend_from_slice(&1u16.to_be_bytes()); // inputGlyphCount = 1
        st.extend_from_slice(&input_cov_off.to_be_bytes());
        st.extend_from_slice(&la_count.to_be_bytes());
        for lo in la_offs {
            st.extend_from_slice(&lo.to_be_bytes());
        }
        st.extend_from_slice(&1u16.to_be_bytes()); // seqLookupCount = 1
        st.extend_from_slice(&0u16.to_be_bytes()); // sequenceIndex = 0
        st.extend_from_slice(&single_subst_lookup_idx.to_be_bytes());
        st.extend_from_slice(&input_cov);
        for c in la_covs {
            st.extend_from_slice(&c);
        }
        subtables.push(st);
    }

    let lk_hdr_len = 6 + subtables.len() * 2;
    let mut off = u16::try_from(lk_hdr_len)
        .map_err(|_| "GSUB ChainContext lookup header overflow.".to_owned())?;
    let mut st_offs = Vec::with_capacity(subtables.len());
    for st in &subtables {
        st_offs.push(off);
        off = off
            .checked_add(
                u16::try_from(st.len())
                    .map_err(|_| "GSUB ChainContext subtable length overflow.".to_owned())?,
            )
            .ok_or_else(|| "GSUB ChainContext lookup offset overflow.".to_owned())?;
    }
    let mut lookup = Vec::with_capacity(usize::from(off));
    lookup.extend_from_slice(&6u16.to_be_bytes()); // lookupType = 6 (ChainContextSubst)
    lookup.extend_from_slice(&0u16.to_be_bytes()); // lookupFlag = 0
    lookup.extend_from_slice(&(subtables.len() as u16).to_be_bytes());
    for o in st_offs {
        lookup.extend_from_slice(&o.to_be_bytes());
    }
    for st in subtables {
        lookup.extend_from_slice(&st);
    }
    Ok(lookup)
}

/// Encodes a spec-compliant OpenType `GSUB` v1.0 table with multi-script Lookup Type 4, 1, and 6
/// tables: `latn` (`calt`, `liga`) for coding ligatures, `dev2`/`deva` (`akhn`, `blwf`, `cjct`,
/// `half`, `pres`, `rphf`, `vatu`) for Devanagari shaping, and `DFLT` exposing all active features.
fn encode_gsub_tables(inputs: GsubTables<'_>) -> Result<Vec<u8>, String> {
    let mut lookups: Vec<Vec<u8>> = Vec::with_capacity(9);
    let mut push_opt = |rules: &[GsubLigatureRule]| -> Result<Option<u16>, String> {
        if rules.is_empty() {
            Ok(None)
        } else {
            let idx = lookups.len() as u16;
            lookups.push(encode_ligature_lookup(rules)?);
            Ok(Some(idx))
        }
    };

    let coding_idx = push_opt(inputs.coding)?;
    let akhn_idx = push_opt(inputs.deva_akhn)?;
    let rphf_idx = push_opt(inputs.deva_rphf)?;
    let blwf_idx = push_opt(inputs.deva_blwf)?;
    let half_idx = push_opt(inputs.deva_half)?;
    let vatu_idx = push_opt(inputs.deva_vatu)?;
    let cjct_idx = push_opt(inputs.deva_cjct)?;
    let pres_idx = if !inputs.deva_pres.is_empty() {
        let single_pairs: Vec<(u16, u16)> = inputs
            .deva_pres
            .iter()
            .map(|r| (r.input_gid, r.replacement_gid))
            .collect();
        let single_idx = lookups.len() as u16;
        lookups.push(encode_single_subst_lookup(&single_pairs)?);
        let idx = lookups.len() as u16;
        lookups.push(encode_chain_context_subst_lookup(
            inputs.deva_pres,
            single_idx,
        )?);
        Some(idx)
    } else {
        None
    };

    let mut features: Vec<([u8; 4], Vec<u16>)> = Vec::with_capacity(9);
    if let Some(i) = akhn_idx {
        features.push((*b"akhn", vec![i]));
    }
    if let Some(i) = blwf_idx {
        features.push((*b"blwf", vec![i]));
    }
    if let Some(i) = coding_idx {
        features.push((*b"calt", vec![i]));
    }
    if let Some(i) = cjct_idx {
        features.push((*b"cjct", vec![i]));
    }
    if let Some(i) = half_idx {
        features.push((*b"half", vec![i]));
    }
    if let Some(i) = coding_idx {
        features.push((*b"liga", vec![i]));
    }
    if let Some(i) = pres_idx {
        features.push((*b"pres", vec![i]));
    }
    if let Some(i) = rphf_idx {
        features.push((*b"rphf", vec![i]));
    }
    if let Some(i) = vatu_idx {
        features.push((*b"vatu", vec![i]));
    }
    features.sort_by_key(|(tag, _)| *tag);

    let find_feat = |tag: &[u8; 4]| -> Option<u16> {
        features
            .iter()
            .position(|(t, _)| t == tag)
            .map(|i| i as u16)
    };

    let has_deva = akhn_idx.is_some()
        || rphf_idx.is_some()
        || blwf_idx.is_some()
        || half_idx.is_some()
        || vatu_idx.is_some()
        || cjct_idx.is_some()
        || pres_idx.is_some();

    let mut scripts: Vec<([u8; 4], Vec<u16>)> = Vec::with_capacity(4);
    let all_feat_idxs: Vec<u16> = (0..features.len() as u16).collect();
    scripts.push((*b"DFLT", all_feat_idxs));
    if has_deva {
        let mut deva_feats = Vec::with_capacity(7);
        for tag in [
            b"akhn", b"blwf", b"cjct", b"half", b"pres", b"rphf", b"vatu",
        ] {
            if let Some(fi) = find_feat(tag) {
                deva_feats.push(fi);
            }
        }
        deva_feats.sort_unstable();
        scripts.push((*b"dev2", deva_feats.clone()));
        scripts.push((*b"deva", deva_feats));
    }
    if coding_idx.is_some() {
        let mut latn_feats = Vec::with_capacity(2);
        for tag in [b"calt", b"liga"] {
            if let Some(fi) = find_feat(tag) {
                latn_feats.push(fi);
            }
        }
        latn_feats.sort_unstable();
        scripts.push((*b"latn", latn_feats));
    }

    encode_otl_layout_table("GSUB", &mut scripts, &mut features, lookups)
}

/// Encodes an OpenType `GPOS` Lookup Type 2 (`PairPosFormat1`) kerning subtable.
fn encode_pair_pos_lookup(kern_pairs: &[KernPair]) -> Result<Vec<u8>, String> {
    let mut by_left: BTreeMap<u16, BTreeMap<u16, i16>> = BTreeMap::new();
    for p in kern_pairs {
        if p.value != 0 {
            by_left.entry(p.left).or_default().insert(p.right, p.value);
        }
    }
    let left_gids: Vec<u16> = by_left.keys().copied().collect();
    let mut coverage = Vec::with_capacity(4 + left_gids.len() * 2);
    coverage.extend_from_slice(&1u16.to_be_bytes());
    coverage.extend_from_slice(&(left_gids.len() as u16).to_be_bytes());
    for g in &left_gids {
        coverage.extend_from_slice(&g.to_be_bytes());
    }

    let mut pair_sets: Vec<Vec<u8>> = Vec::with_capacity(left_gids.len());
    for lg in &left_gids {
        let Some(rights) = by_left.get(lg) else {
            continue;
        };
        let mut ps = Vec::with_capacity(2 + rights.len() * 4);
        ps.extend_from_slice(&(rights.len() as u16).to_be_bytes());
        for (&rg, &val) in rights {
            ps.extend_from_slice(&rg.to_be_bytes());
            ps.extend_from_slice(&val.to_be_bytes());
        }
        pair_sets.push(ps);
    }

    let hdr_len = 10 + pair_sets.len() * 2;
    let mut set_offsets = Vec::with_capacity(pair_sets.len());
    let mut cur_off =
        u16::try_from(hdr_len).map_err(|_| "GPOS PairPos header overflow.".to_owned())?;
    for ps in &pair_sets {
        set_offsets.push(cur_off);
        let len = u16::try_from(ps.len()).map_err(|_| "GPOS PairSet overflow.".to_owned())?;
        cur_off = cur_off
            .checked_add(len)
            .ok_or_else(|| "GPOS PairPos offset overflow.".to_owned())?;
    }
    let cov_off = cur_off;

    let mut subtable = Vec::with_capacity(usize::from(cov_off) + coverage.len());
    subtable.extend_from_slice(&1u16.to_be_bytes()); // posFormat = 1
    subtable.extend_from_slice(&cov_off.to_be_bytes());
    subtable.extend_from_slice(&0x0004u16.to_be_bytes()); // valueFormat1 = XAdvance
    subtable.extend_from_slice(&0x0000u16.to_be_bytes()); // valueFormat2 = none
    subtable.extend_from_slice(&(pair_sets.len() as u16).to_be_bytes());
    for o in set_offsets {
        subtable.extend_from_slice(&o.to_be_bytes());
    }
    for ps in pair_sets {
        subtable.extend_from_slice(&ps);
    }
    subtable.extend_from_slice(&coverage);

    let mut lookup = Vec::with_capacity(8 + subtable.len());
    lookup.extend_from_slice(&2u16.to_be_bytes()); // lookupType = 2 (PairPos)
    lookup.extend_from_slice(&0u16.to_be_bytes()); // lookupFlag = 0
    lookup.extend_from_slice(&1u16.to_be_bytes()); // subTableCount = 1
    lookup.extend_from_slice(&8u16.to_be_bytes()); // subtableOffset = 8
    lookup.extend_from_slice(&subtable);
    Ok(lookup)
}

/// Encodes an OpenType `GPOS` Lookup Type 4 (`MarkBasePosFormat1`) table with 2 mark classes.
fn encode_mark_base_pos_lookup(
    marks_in: &[MarkAnchorSpec],
    bases_in: &[BaseAnchorSpec],
) -> Result<Vec<u8>, String> {
    let mut marks_map: BTreeMap<u16, MarkAnchorSpec> = BTreeMap::new();
    for &m in marks_in {
        if m.class < 2 {
            marks_map.insert(m.gid, m);
        }
    }
    let mut bases_map: BTreeMap<u16, BaseAnchorSpec> = BTreeMap::new();
    for &b in bases_in {
        bases_map.insert(b.gid, b);
    }

    let mut mark_cov = Vec::with_capacity(4 + marks_map.len() * 2);
    mark_cov.extend_from_slice(&1u16.to_be_bytes());
    mark_cov.extend_from_slice(&(marks_map.len() as u16).to_be_bytes());
    for &gid in marks_map.keys() {
        mark_cov.extend_from_slice(&gid.to_be_bytes());
    }

    let mut base_cov = Vec::with_capacity(4 + bases_map.len() * 2);
    base_cov.extend_from_slice(&1u16.to_be_bytes());
    base_cov.extend_from_slice(&(bases_map.len() as u16).to_be_bytes());
    for &gid in bases_map.keys() {
        base_cov.extend_from_slice(&gid.to_be_bytes());
    }

    // MarkArray: count + MarkRecord[count] + AnchorFormat1 tables.
    let mark_hdr_len = 2 + marks_map.len() * 4;
    let mut mark_anchors_buf = Vec::with_capacity(marks_map.len() * 6);
    let mut mark_array = Vec::with_capacity(mark_hdr_len + marks_map.len() * 6);
    mark_array.extend_from_slice(&(marks_map.len() as u16).to_be_bytes());
    for m in marks_map.values() {
        let rel = u16::try_from(mark_hdr_len + mark_anchors_buf.len())
            .map_err(|_| "GPOS MarkArray anchor offset overflow.".to_owned())?;
        mark_array.extend_from_slice(&m.class.to_be_bytes());
        mark_array.extend_from_slice(&rel.to_be_bytes());
        mark_anchors_buf.extend_from_slice(&1u16.to_be_bytes()); // AnchorFormat1
        mark_anchors_buf.extend_from_slice(&m.x.to_be_bytes());
        mark_anchors_buf.extend_from_slice(&m.y.to_be_bytes());
    }
    mark_array.extend_from_slice(&mark_anchors_buf);

    // BaseArray: count + BaseRecord[count] (2 offsets per base) + AnchorFormat1 tables.
    let base_hdr_len = 2 + bases_map.len() * 4;
    let mut base_anchors_buf = Vec::with_capacity(bases_map.len() * 12);
    let mut base_array = Vec::with_capacity(base_hdr_len + bases_map.len() * 12);
    base_array.extend_from_slice(&(bases_map.len() as u16).to_be_bytes());
    for b in bases_map.values() {
        for slot in b.anchors {
            if let Some((x, y)) = slot {
                let rel = u16::try_from(base_hdr_len + base_anchors_buf.len())
                    .map_err(|_| "GPOS BaseArray anchor offset overflow.".to_owned())?;
                base_array.extend_from_slice(&rel.to_be_bytes());
                base_anchors_buf.extend_from_slice(&1u16.to_be_bytes());
                base_anchors_buf.extend_from_slice(&x.to_be_bytes());
                base_anchors_buf.extend_from_slice(&y.to_be_bytes());
            } else {
                base_array.extend_from_slice(&0u16.to_be_bytes());
            }
        }
    }
    base_array.extend_from_slice(&base_anchors_buf);

    let mark_cov_off = 12u16;
    let base_cov_off = mark_cov_off
        .checked_add(
            u16::try_from(mark_cov.len()).map_err(|_| "GPOS MarkCoverage overflow.".to_owned())?,
        )
        .ok_or_else(|| "GPOS baseCoverageOffset overflow.".to_owned())?;
    let mark_arr_off = base_cov_off
        .checked_add(
            u16::try_from(base_cov.len()).map_err(|_| "GPOS BaseCoverage overflow.".to_owned())?,
        )
        .ok_or_else(|| "GPOS markArrayOffset overflow.".to_owned())?;
    let base_arr_off = mark_arr_off
        .checked_add(
            u16::try_from(mark_array.len()).map_err(|_| "GPOS MarkArray overflow.".to_owned())?,
        )
        .ok_or_else(|| "GPOS baseArrayOffset overflow.".to_owned())?;

    let mut subtable = Vec::with_capacity(usize::from(base_arr_off) + base_array.len());
    subtable.extend_from_slice(&1u16.to_be_bytes()); // posFormat = 1
    subtable.extend_from_slice(&mark_cov_off.to_be_bytes());
    subtable.extend_from_slice(&base_cov_off.to_be_bytes());
    subtable.extend_from_slice(&2u16.to_be_bytes()); // markClassCount = 2
    subtable.extend_from_slice(&mark_arr_off.to_be_bytes());
    subtable.extend_from_slice(&base_arr_off.to_be_bytes());
    subtable.extend_from_slice(&mark_cov);
    subtable.extend_from_slice(&base_cov);
    subtable.extend_from_slice(&mark_array);
    subtable.extend_from_slice(&base_array);

    let mut lookup = Vec::with_capacity(8 + subtable.len());
    lookup.extend_from_slice(&4u16.to_be_bytes()); // lookupType = 4 (MarkBasePos)
    lookup.extend_from_slice(&0u16.to_be_bytes()); // lookupFlag = 0
    lookup.extend_from_slice(&1u16.to_be_bytes()); // subTableCount = 1
    lookup.extend_from_slice(&8u16.to_be_bytes()); // subtableOffset = 8
    lookup.extend_from_slice(&subtable);
    Ok(lookup)
}

/// Encodes an OpenType `GPOS` Lookup Type 6 (`MarkMarkPosFormat1`) table with 1 mark class.
fn encode_mark_mark_pos_lookup(
    mark1_in: &[MarkMarkAnchorSpec],
    mark2_in: &[MarkMarkAnchorSpec],
) -> Result<Vec<u8>, String> {
    let mut m1_map: BTreeMap<u16, (i16, i16)> = BTreeMap::new();
    for &m in mark1_in {
        m1_map.insert(m.gid, (m.x, m.y));
    }
    let mut m2_map: BTreeMap<u16, (i16, i16)> = BTreeMap::new();
    for &m in mark2_in {
        m2_map.insert(m.gid, (m.x, m.y));
    }
    let m1_gids: Vec<u16> = m1_map.keys().copied().collect();
    let m2_gids: Vec<u16> = m2_map.keys().copied().collect();
    let m1_cov = encode_coverage_format1(&m1_gids)?;
    let m2_cov = encode_coverage_format1(&m2_gids)?;

    // Mark1Array: markCount + MarkRecord[count] (class=0, anchorOffset) + AnchorFormat1 tables.
    let m1_hdr_len = 2 + m1_map.len() * 4;
    let mut m1_anchors = Vec::with_capacity(m1_map.len() * 6);
    let mut m1_array = Vec::with_capacity(m1_hdr_len + m1_map.len() * 6);
    m1_array.extend_from_slice(&(m1_map.len() as u16).to_be_bytes());
    for &(x, y) in m1_map.values() {
        let rel = u16::try_from(m1_hdr_len + m1_anchors.len())
            .map_err(|_| "GPOS Mark1Array anchor offset overflow.".to_owned())?;
        m1_array.extend_from_slice(&0u16.to_be_bytes()); // markClass = 0
        m1_array.extend_from_slice(&rel.to_be_bytes());
        m1_anchors.extend_from_slice(&1u16.to_be_bytes()); // AnchorFormat1
        m1_anchors.extend_from_slice(&x.to_be_bytes());
        m1_anchors.extend_from_slice(&y.to_be_bytes());
    }
    m1_array.extend_from_slice(&m1_anchors);

    // Mark2Array: mark2Count + Mark2Record[count] (1 anchorOffset per mark2) + AnchorFormat1 tables.
    let m2_hdr_len = 2 + m2_map.len() * 2;
    let mut m2_anchors = Vec::with_capacity(m2_map.len() * 6);
    let mut m2_array = Vec::with_capacity(m2_hdr_len + m2_map.len() * 6);
    m2_array.extend_from_slice(&(m2_map.len() as u16).to_be_bytes());
    for &(x, y) in m2_map.values() {
        let rel = u16::try_from(m2_hdr_len + m2_anchors.len())
            .map_err(|_| "GPOS Mark2Array anchor offset overflow.".to_owned())?;
        m2_array.extend_from_slice(&rel.to_be_bytes());
        m2_anchors.extend_from_slice(&1u16.to_be_bytes()); // AnchorFormat1
        m2_anchors.extend_from_slice(&x.to_be_bytes());
        m2_anchors.extend_from_slice(&y.to_be_bytes());
    }
    m2_array.extend_from_slice(&m2_anchors);

    let m1_cov_off = 12u16;
    let m2_cov_off = m1_cov_off
        .checked_add(
            u16::try_from(m1_cov.len()).map_err(|_| "GPOS Mark1Coverage overflow.".to_owned())?,
        )
        .ok_or_else(|| "GPOS mark2CoverageOffset overflow.".to_owned())?;
    let m1_arr_off = m2_cov_off
        .checked_add(
            u16::try_from(m2_cov.len()).map_err(|_| "GPOS Mark2Coverage overflow.".to_owned())?,
        )
        .ok_or_else(|| "GPOS mark1ArrayOffset overflow.".to_owned())?;
    let m2_arr_off = m1_arr_off
        .checked_add(
            u16::try_from(m1_array.len()).map_err(|_| "GPOS Mark1Array overflow.".to_owned())?,
        )
        .ok_or_else(|| "GPOS mark2ArrayOffset overflow.".to_owned())?;

    let mut subtable = Vec::with_capacity(usize::from(m2_arr_off) + m2_array.len());
    subtable.extend_from_slice(&1u16.to_be_bytes()); // posFormat = 1
    subtable.extend_from_slice(&m1_cov_off.to_be_bytes());
    subtable.extend_from_slice(&m2_cov_off.to_be_bytes());
    subtable.extend_from_slice(&1u16.to_be_bytes()); // markClassCount = 1
    subtable.extend_from_slice(&m1_arr_off.to_be_bytes());
    subtable.extend_from_slice(&m2_arr_off.to_be_bytes());
    subtable.extend_from_slice(&m1_cov);
    subtable.extend_from_slice(&m2_cov);
    subtable.extend_from_slice(&m1_array);
    subtable.extend_from_slice(&m2_array);

    let mut lookup = Vec::with_capacity(8 + subtable.len());
    lookup.extend_from_slice(&6u16.to_be_bytes()); // lookupType = 6 (MarkMarkPos)
    lookup.extend_from_slice(&0u16.to_be_bytes()); // lookupFlag = 0
    lookup.extend_from_slice(&1u16.to_be_bytes()); // subTableCount = 1
    lookup.extend_from_slice(&8u16.to_be_bytes()); // subtableOffset = 8
    lookup.extend_from_slice(&subtable);
    Ok(lookup)
}

/// Encodes an OpenType `GPOS` v1.0 table with `kern` (`PairPosFormat1`),
/// `mark` (`MarkBasePosFormat1`), and `mkmk` (`MarkMarkPosFormat1`).
fn encode_gpos_tables(
    kern_pairs: &[KernPair],
    marks: &[MarkAnchorSpec],
    bases: &[BaseAnchorSpec],
    mkmk_mark1: &[MarkMarkAnchorSpec],
    mkmk_mark2: &[MarkMarkAnchorSpec],
) -> Result<Vec<u8>, String> {
    let mut lookups: Vec<Vec<u8>> = Vec::with_capacity(3);
    let kern_idx = if !kern_pairs.is_empty() {
        let idx = lookups.len() as u16;
        lookups.push(encode_pair_pos_lookup(kern_pairs)?);
        Some(idx)
    } else {
        None
    };
    let mark_idx = if !marks.is_empty() && !bases.is_empty() {
        let idx = lookups.len() as u16;
        lookups.push(encode_mark_base_pos_lookup(marks, bases)?);
        Some(idx)
    } else {
        None
    };
    let mkmk_idx = if !mkmk_mark1.is_empty() && !mkmk_mark2.is_empty() {
        let idx = lookups.len() as u16;
        lookups.push(encode_mark_mark_pos_lookup(mkmk_mark1, mkmk_mark2)?);
        Some(idx)
    } else {
        None
    };

    let mut features: Vec<([u8; 4], Vec<u16>)> = Vec::with_capacity(3);
    if let Some(ki) = kern_idx {
        features.push((*b"kern", vec![ki]));
    }
    if let Some(mi) = mark_idx {
        features.push((*b"mark", vec![mi]));
    }
    if let Some(mm) = mkmk_idx {
        features.push((*b"mkmk", vec![mm]));
    }
    features.sort_by_key(|(tag, _)| *tag);

    let find_feat = |tag: &[u8; 4]| -> Option<u16> {
        features
            .iter()
            .position(|(t, _)| t == tag)
            .map(|i| i as u16)
    };

    let mut scripts: Vec<([u8; 4], Vec<u16>)> = Vec::with_capacity(4);
    let all_feats: Vec<u16> = (0..features.len() as u16).collect();
    scripts.push((*b"DFLT", all_feats));
    let mut deva_feats = Vec::with_capacity(2);
    for tag in [b"mark", b"mkmk"] {
        if let Some(fi) = find_feat(tag) {
            deva_feats.push(fi);
        }
    }
    if !deva_feats.is_empty() {
        deva_feats.sort_unstable();
        scripts.push((*b"dev2", deva_feats.clone()));
        scripts.push((*b"deva", deva_feats));
    }
    if let Some(ki) = find_feat(b"kern") {
        scripts.push((*b"latn", vec![ki]));
    }

    encode_otl_layout_table("GPOS", &mut scripts, &mut features, lookups)
}

/// Encodes a TrueType `kern` version 0 table with one Format 0 subtable.
fn encode_kern(raw_pairs: &[KernPair]) -> Vec<u8> {
    let mut map: BTreeMap<(u16, u16), i16> = BTreeMap::new();
    for p in raw_pairs {
        if p.value != 0 {
            map.insert((p.left, p.right), p.value);
        }
    }
    let n_pairs = map.len() as u16;
    let mut entry_selector = 0u16;
    let mut max_pow2 = 1u16;
    while (max_pow2 << 1) <= n_pairs {
        max_pow2 <<= 1;
        entry_selector += 1;
    }
    let search_range = max_pow2 * 6;
    let range_shift = n_pairs * 6 - search_range;
    let sub_len = 14u16 + n_pairs * 6;

    let mut buf = Vec::with_capacity(4 + sub_len as usize);
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&sub_len.to_be_bytes());
    buf.extend_from_slice(&0x0001u16.to_be_bytes());
    buf.extend_from_slice(&n_pairs.to_be_bytes());
    buf.extend_from_slice(&search_range.to_be_bytes());
    buf.extend_from_slice(&entry_selector.to_be_bytes());
    buf.extend_from_slice(&range_shift.to_be_bytes());
    for ((l, r), val) in map {
        buf.extend_from_slice(&l.to_be_bytes());
        buf.extend_from_slice(&r.to_be_bytes());
        buf.extend_from_slice(&val.to_be_bytes());
    }
    buf
}

/// SFNT directory map: `tag -> (checksum, offset, length)`.
pub type SfntTableMap = BTreeMap<[u8; 4], (u32, u32, u32)>;

/// Parses SFNT table directory into `(tag, (checksum, offset, length))`.
pub fn parse_sfnt_tables(data: &[u8]) -> Result<SfntTableMap, String> {
    if data.len() < 12 {
        return Err("SFNT file too short (< 12 bytes).".to_owned());
    }
    let sfnt_ver = read_u32(data, 0)?;
    if sfnt_ver != 0x0001_0000 && sfnt_ver != 0x7472_7565 {
        return Err(format!("Unsupported SFNT signature 0x{sfnt_ver:08X}."));
    }
    let num_tables = read_u16(data, 4)? as usize;
    if num_tables == 0 || num_tables > MAX_SFNT_TABLES {
        return Err(format!(
            "SFNT table count {num_tables} outside allowed range 1..={MAX_SFNT_TABLES}."
        ));
    }
    let dir_end = num_tables
        .checked_mul(16)
        .and_then(|n| 12usize.checked_add(n))
        .ok_or_else(|| "SFNT table directory size overflow.".to_owned())?;
    if data.len() < dir_end {
        return Err("SFNT table directory truncated.".to_owned());
    }
    let mut tables = BTreeMap::new();
    for i in 0..num_tables {
        let base = 12 + i * 16;
        let tag = [data[base], data[base + 1], data[base + 2], data[base + 3]];
        let csum = read_u32(data, base + 4)?;
        let off = read_u32(data, base + 8)?;
        let len = read_u32(data, base + 12)?;
        let end = (off as usize).checked_add(len as usize).ok_or_else(|| {
            format!(
                "SFNT table `{}` offset/length overflow.",
                String::from_utf8_lossy(&tag)
            )
        })?;
        if end > data.len() {
            return Err(format!(
                "SFNT table `{}` extends past EOF.",
                String::from_utf8_lossy(&tag)
            ));
        }
        if tables.insert(tag, (csum, off, len)).is_some() {
            return Err(format!(
                "Duplicate SFNT table tag `{}`.",
                String::from_utf8_lossy(&tag)
            ));
        }
    }
    Ok(tables)
}

/// Independently parses and audits a TrueType `.ttf` binary (`VER-SURF-64`).
///
/// # Errors
/// Returns an error if SFNT structure, checksums, required tables, or clean-room license checks fail.
pub fn verify_ttf(data: &[u8], strict_cleanroom_license: bool) -> Result<FontAuditReport, String> {
    let tables = parse_sfnt_tables(data)?;
    for req in [
        *b"head", *b"hhea", *b"maxp", *b"OS/2", *b"name", *b"cmap", *b"hmtx", *b"loca", *b"glyf",
        *b"post",
    ] {
        if !tables.contains_key(&req) {
            return Err(format!(
                "Missing required SFNT table `{}`.",
                String::from_utf8_lossy(&req)
            ));
        }
    }

    // Verify per-table checksums and whole-font checksum (0xB1B0AFBA).
    for (tag, &(expected_csum, _off, _len)) in &tables {
        let slice = table_slice(data, &tables, tag)?;
        let actual = if tag == b"head" {
            let mut copy = slice.to_vec();
            if copy.len() >= 12 {
                copy[8..12].copy_from_slice(&0u32.to_be_bytes());
            }
            sfnt_checksum(&copy)
        } else {
            sfnt_checksum(slice)
        };
        if actual != expected_csum {
            return Err(format!(
                "Checksum mismatch for table `{}` (got 0x{actual:08X}, expected 0x{expected_csum:08X}).",
                String::from_utf8_lossy(tag)
            ));
        }
    }
    let checksum_valid = sfnt_checksum(data) == 0xB1B0_AFBA;
    if !checksum_valid {
        return Err("Whole-font SFNT checksum does not equal 0xB1B0AFBA.".to_owned());
    }

    let head = table_slice(data, &tables, b"head")?;
    if head.len() < 54 {
        return Err("SFNT head table truncated (< 54 bytes).".to_owned());
    }
    if read_u32(head, 12)? != 0x5F0F_3CF5 {
        return Err("Invalid head magicNumber.".to_owned());
    }
    let upem = read_u16(head, 18)?;
    if !(16..=16_384).contains(&upem) {
        return Err(format!(
            "SFNT head.unitsPerEm {upem} outside allowed range 16..=16384."
        ));
    }
    let mac_style = read_u16(head, 44)?;
    let is_italic = (mac_style & 0x0002) != 0;
    let index_to_loc_fmt = read_u16(head, 50)?;
    if index_to_loc_fmt != 0 && index_to_loc_fmt != 1 {
        return Err(format!(
            "Unsupported SFNT head.indexToLocFormat {index_to_loc_fmt}."
        ));
    }

    let maxp = table_slice(data, &tables, b"maxp")?;
    if maxp.len() < 6 {
        return Err("SFNT maxp table truncated (< 6 bytes).".to_owned());
    }
    let glyph_count = read_u16(maxp, 4)?;
    if glyph_count == 0 {
        return Err("SFNT maxp.numGlyphs must be greater than 0.".to_owned());
    }

    let hhea = table_slice(data, &tables, b"hhea")?;
    if hhea.len() < 36 {
        return Err("SFNT hhea table truncated (< 36 bytes).".to_owned());
    }
    let num_hmetrics = read_u16(hhea, 34)? as usize;
    if num_hmetrics == 0 || num_hmetrics > usize::from(glyph_count) {
        return Err(format!(
            "SFNT hhea.numberOfHMetrics {num_hmetrics} outside allowed range 1..={glyph_count}."
        ));
    }

    let hmtx = table_slice(data, &tables, b"hmtx")?;
    let mut min_adv = u16::MAX;
    let mut max_adv = 0u16;
    for i in 0..num_hmetrics {
        let adv = read_u16(hmtx, i * 4)?;
        if adv > 0 {
            min_adv = min_adv.min(adv);
            max_adv = max_adv.max(adv);
        }
    }
    if min_adv == u16::MAX {
        min_adv = 0;
    }

    let os2 = table_slice(data, &tables, b"OS/2")?;
    if os2.len() < 6 {
        return Err("SFNT OS/2 table truncated (< 6 bytes).".to_owned());
    }
    let weight_class = read_u16(os2, 4)?;

    let post = table_slice(data, &tables, b"post")?;
    if post.len() < 16 {
        return Err("SFNT post table truncated (< 16 bytes).".to_owned());
    }
    let is_fixed_pitch = read_u32(post, 12)? != 0;

    let name_tbl = table_slice(data, &tables, b"name")?;
    let name_records = parse_name_records(name_tbl)?;
    if strict_cleanroom_license {
        for (plat, id, text) in &name_records {
            let cleaned: String = text
                .chars()
                .filter(|c| {
                    *c != '\0'
                        && !c.is_control()
                        && !is_bidi_control(*c)
                        && !matches!(
                            *c,
                            '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'
                        )
                })
                .collect();
            let upper = cleaned.to_ascii_uppercase();
            let compact: String = upper
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect();
            if upper.contains("OFL")
                || upper.contains("OPEN FONT LICENSE")
                || compact.contains("OPENFONTLICENSE")
            {
                return Err(format!(
                    "Rejected OFL license text in SFNT name table (platform={plat}, name_id={id}): {}",
                    sanitize_terminal_display(text)
                ));
            }
        }
    }
    let find_name = |target_id: u16| -> Option<String> {
        name_records
            .iter()
            .find(|(p, id, _)| *p == 3 && *id == target_id)
            .or_else(|| name_records.iter().find(|(_, id, _)| *id == target_id))
            .map(|(_, _, s)| s.clone())
    };
    let family = find_name(1);
    let subfamily = find_name(2);
    let full_name = find_name(4);
    let postscript_name = find_name(6);
    let license_records: Vec<(u16, u16, String)> = name_records
        .into_iter()
        .filter(|(_, id, _)| matches!(id, 0 | 8 | 10 | 13 | 14))
        .collect();

    let cmap_tbl = table_slice(data, &tables, b"cmap")?;
    let codepoints = parse_cmap_codepoints(cmap_tbl)?;
    let sharbh_pua_present = (0xE900u32..=0xE936)
        .filter(|cp| codepoints.contains(cp))
        .count();
    let astral_pua_present = codepoints.iter().filter(|&&cp| cp >= 0xF0000).count();
    let powerline_present = (0xE0A0u32..=0xE0D7)
        .filter(|cp| codepoints.contains(cp))
        .count();
    let pomicons_present = (0xE000u32..=0xE00A)
        .filter(|cp| codepoints.contains(cp))
        .count();
    let weather_present = (0xE300u32..=0xE32E)
        .filter(|cp| codepoints.contains(cp))
        .count();
    let font_logos_present = (0xF300u32..=0xF32F)
        .filter(|cp| codepoints.contains(cp))
        .count();
    let pua_total_present = codepoints
        .iter()
        .filter(|&&cp| {
            (0xE000..=0xF8FF).contains(&cp)
                || cp >= 0xF0000
                || (0x23FB..=0x23FE).contains(&cp)
                || cp == 0x2B58
        })
        .count();
    let box_drawing_present = (0x2500u32..=0x257F)
        .filter(|cp| codepoints.contains(cp))
        .count();
    let latin_ext_present = codepoints
        .iter()
        .filter(|&&cp| (0x00A1..=0x017F).contains(&cp) || (0x1E00..=0x1EFF).contains(&cp))
        .count();
    let greek_math_present = codepoints
        .iter()
        .filter(|&&cp| (0x0391..=0x03C9).contains(&cp) || (0x2200..=0x22FF).contains(&cp))
        .count();
    let devanagari_present = (0x0900u32..=0x097F)
        .filter(|cp| codepoints.contains(cp))
        .count();

    if let Ok(gasp) = table_slice(data, &tables, b"gasp") {
        if gasp.len() < 4 {
            return Err("SFNT gasp table truncated (< 4 bytes).".to_owned());
        }
        let version = read_u16(gasp, 0)?;
        let num_ranges = read_u16(gasp, 2)? as usize;
        if version > 1 || num_ranges == 0 || gasp.len() != 4 + num_ranges * 4 {
            return Err(format!(
                "SFNT gasp table invalid (version={version}, ranges={num_ranges}, len={}).",
                gasp.len()
            ));
        }
    }
    if let Ok(cvt) = table_slice(data, &tables, b"cvt ")
        && (cvt.len() < 2 || !cvt.len().is_multiple_of(2))
    {
        return Err(format!("SFNT cvt table length invalid ({}).", cvt.len()));
    }
    if strict_cleanroom_license {
        let head = table_slice(data, &tables, b"head")?;
        let hhea = table_slice(data, &tables, b"hhea")?;
        let os2 = table_slice(data, &tables, b"OS/2")?;
        if os2.len() < 78 {
            return Err("SFNT OS/2 table truncated (< 78 bytes).".to_owned());
        }
        let head_y_min = read_i16(head, 38)?;
        let head_y_max = read_i16(head, 42)?;
        let hhea_asc = read_i16(hhea, 4)?;
        let hhea_desc = read_i16(hhea, 6)?;
        let fs_sel = read_u16(os2, 62)?;
        let typo_asc = read_i16(os2, 68)?;
        let typo_desc = read_i16(os2, 70)?;
        let win_asc = read_u16(os2, 74)?;
        let win_desc = read_u16(os2, 76)?;
        if (fs_sel & 0x0080) == 0 {
            return Err("OS/2 fsSelection must set USE_TYPO_METRICS (bit 7).".to_owned());
        }
        if hhea_asc != typo_asc || i32::from(typo_asc) != i32::from(win_asc) {
            return Err(format!(
                "Vertical ascender mismatch (hhea={hhea_asc}, sTypo={typo_asc}, usWin={win_asc})."
            ));
        }
        if hhea_desc != typo_desc || i32::from(typo_desc) != -i32::from(win_desc) {
            return Err(format!(
                "Vertical descender mismatch (hhea={hhea_desc}, sTypo={typo_desc}, usWin={win_desc})."
            ));
        }
        // Allow up to 32 UPEM deliberate sub-cell seam bleed on unhinted Box/Powerline glyphs.
        if i32::from(head_y_max) > i32::from(win_asc) + 32
            || i32::from(head_y_min) < -i32::from(win_desc) - 32
        {
            return Err(format!(
                "Glyph ink [{head_y_min}, {head_y_max}] exceeds OS/2 usWin clip box [-{win_desc}, {win_asc}]."
            ));
        }
    }
    let has_hinting = tables.contains_key(b"gasp")
        && tables.contains_key(b"cvt ")
        && tables.contains_key(b"fpgm")
        && tables.contains_key(b"prep");

    let mut hinted_glyph_count = 0usize;
    let mut max_seen_instr = 0u16;
    if let (Ok(loca), Ok(glyf)) = (
        table_slice(data, &tables, b"loca"),
        table_slice(data, &tables, b"glyf"),
    ) {
        let gcount = usize::from(glyph_count);
        let entry_size = if index_to_loc_fmt == 0 {
            2usize
        } else {
            4usize
        };
        let required_loca = gcount
            .checked_add(1)
            .and_then(|n| n.checked_mul(entry_size))
            .ok_or_else(|| "SFNT loca size overflow.".to_owned())?;
        if loca.len() < required_loca {
            return Err("SFNT loca table truncated for glyph count.".to_owned());
        }
        for gid in 0..gcount {
            let (off0, off1) = if index_to_loc_fmt == 0 {
                let a = read_u16(loca, gid * 2)?;
                let b = read_u16(loca, (gid + 1) * 2)?;
                (usize::from(a) * 2, usize::from(b) * 2)
            } else {
                let a = read_u32(loca, gid * 4)?;
                let b = read_u32(loca, (gid + 1) * 4)?;
                (a as usize, b as usize)
            };
            if off0 == off1 {
                continue;
            }
            if off0 > off1 || off1 > glyf.len() {
                return Err(format!(
                    "Invalid SFNT loca range for glyph {gid}: {off0}..{off1} (glyf len={}).",
                    glyf.len()
                ));
            }
            let gs = &glyf[off0..off1];
            if gs.len() < 10 {
                continue;
            }
            let num_contours = i16::from_be_bytes([gs[0], gs[1]]);
            if num_contours < -1 {
                return Err(format!(
                    "Invalid glyph {gid} numberOfContours {num_contours}."
                ));
            }
            if num_contours > 0 {
                let instr_off = 10 + (num_contours as usize) * 2;
                if instr_off + 2 > gs.len() {
                    return Err(format!("Truncated glyph {gid} instructionLength."));
                }
                let instr_len = read_u16(gs, instr_off)?;
                let instr_end = instr_off + 2 + usize::from(instr_len);
                if instr_end > gs.len() {
                    return Err(format!("Glyph {gid} instructions extend past glyph end."));
                }
                if instr_len > 0 {
                    hinted_glyph_count += 1;
                    max_seen_instr = max_seen_instr.max(instr_len);
                }
            }
        }
    }
    if maxp.len() >= 28 {
        let maxp_max_instr = read_u16(maxp, 26)?;
        if maxp_max_instr < max_seen_instr {
            return Err(format!(
                "SFNT maxp.maxSizeOfInstructions ({maxp_max_instr}) < glyph max ({max_seen_instr})."
            ));
        }
    }

    let (has_gdef, gdef_base_count, gdef_ligature_count, gdef_mark_count) =
        match table_slice(data, &tables, b"GDEF") {
            Ok(gdef) => {
                if gdef.len() < 12 {
                    return Err("SFNT GDEF table truncated (< 12 bytes).".to_owned());
                }
                let major = read_u16(gdef, 0)?;
                let minor = read_u16(gdef, 2)?;
                if major != 1 || minor != 0 {
                    return Err(format!("Unsupported GDEF version {major}.{minor}."));
                }
                let class_off = read_u16(gdef, 4)? as usize;
                let mut bases = 0usize;
                let mut ligs = 0usize;
                let mut marks = 0usize;
                if class_off != 0 {
                    if class_off.checked_add(4).is_none_or(|e| e > gdef.len()) {
                        return Err("SFNT GDEF glyphClassDefOffset out of bounds.".to_owned());
                    }
                    let fmt = read_u16(gdef, class_off)?;
                    if fmt != 2 {
                        return Err(format!("Unsupported GDEF ClassDef format {fmt}."));
                    }
                    let range_count = usize::from(read_u16(gdef, class_off + 2)?);
                    let ranges_end = class_off
                        .checked_add(4)
                        .and_then(|o| o.checked_add(range_count.checked_mul(6)?))
                        .ok_or_else(|| "SFNT GDEF ClassRangeRecord overflow.".to_owned())?;
                    if ranges_end > gdef.len() {
                        return Err("SFNT GDEF ClassRangeRecord array out of bounds.".to_owned());
                    }
                    let mut prev_end: Option<u16> = None;
                    for i in 0..range_count {
                        let rec = class_off + 4 + i * 6;
                        let start = read_u16(gdef, rec)?;
                        let end = read_u16(gdef, rec + 2)?;
                        let cls = read_u16(gdef, rec + 4)?;
                        if start > end || end >= glyph_count {
                            return Err(format!(
                                "Invalid GDEF range {start}..={end} (glyph_count={glyph_count})."
                            ));
                        }
                        if let Some(pe) = prev_end
                            && start <= pe
                        {
                            return Err(format!(
                                "Unsorted or overlapping GDEF range starting at {start} after {pe}."
                            ));
                        }
                        if !(1..=4).contains(&cls) {
                            return Err(format!("Invalid GDEF glyph class {cls}."));
                        }
                        let span = usize::from(end - start) + 1;
                        match cls {
                            1 => bases += span,
                            2 => ligs += span,
                            3 => marks += span,
                            _ => {}
                        }
                        prev_end = Some(end);
                    }
                }
                (true, bases, ligs, marks)
            }
            Err(_) => (false, 0, 0, 0),
        };
    let (has_gsub, gsub_lookup_count, gsub_scripts, gsub_features) =
        match table_slice(data, &tables, b"GSUB") {
            Ok(gsub) => {
                if gsub.len() < 10 {
                    return Err("SFNT GSUB table truncated (< 10 bytes).".to_owned());
                }
                let major = read_u16(gsub, 0)?;
                let minor = read_u16(gsub, 2)?;
                if major != 1 || (minor != 0 && minor != 1) {
                    return Err(format!("Unsupported GSUB version {major}.{minor}."));
                }
                let script_list_off = read_u16(gsub, 4)? as usize;
                let feat_list_off = read_u16(gsub, 6)? as usize;
                let lookup_list_off = read_u16(gsub, 8)? as usize;
                if script_list_off
                    .checked_add(2)
                    .is_none_or(|e| e > gsub.len())
                    || feat_list_off.checked_add(2).is_none_or(|e| e > gsub.len())
                    || lookup_list_off
                        .checked_add(2)
                        .is_none_or(|e| e > gsub.len())
                {
                    return Err("SFNT GSUB header offset out of bounds.".to_owned());
                }
                let script_count = usize::from(read_u16(gsub, script_list_off)?);
                if script_count > MAX_OTL_RECORDS {
                    return Err(format!("SFNT GSUB scriptCount {script_count} exceeds cap."));
                }
                let scripts_end = script_list_off
                    .checked_add(2)
                    .and_then(|o| o.checked_add(script_count.checked_mul(6)?))
                    .ok_or_else(|| "SFNT GSUB ScriptList overflow.".to_owned())?;
                if scripts_end > gsub.len() {
                    return Err("SFNT GSUB ScriptRecord out of bounds.".to_owned());
                }
                let mut scripts = Vec::with_capacity(script_count);
                for i in 0..script_count {
                    let rec = script_list_off + 2 + i * 6;
                    scripts.push(String::from_utf8_lossy(&gsub[rec..rec + 4]).into_owned());
                }
                let feat_count = usize::from(read_u16(gsub, feat_list_off)?);
                if feat_count > MAX_OTL_RECORDS {
                    return Err(format!("SFNT GSUB featureCount {feat_count} exceeds cap."));
                }
                let feats_end = feat_list_off
                    .checked_add(2)
                    .and_then(|o| o.checked_add(feat_count.checked_mul(6)?))
                    .ok_or_else(|| "SFNT GSUB FeatureList overflow.".to_owned())?;
                if feats_end > gsub.len() {
                    return Err("SFNT GSUB FeatureRecord out of bounds.".to_owned());
                }
                let mut feats = Vec::with_capacity(feat_count);
                for i in 0..feat_count {
                    let rec = feat_list_off + 2 + i * 6;
                    feats.push(String::from_utf8_lossy(&gsub[rec..rec + 4]).into_owned());
                }
                let lookup_count = read_u16(gsub, lookup_list_off)?;
                let lc = usize::from(lookup_count);
                if lc > MAX_OTL_LOOKUPS {
                    return Err(format!("SFNT GSUB lookupCount {lc} exceeds cap."));
                }
                let lookups_end = lookup_list_off
                    .checked_add(2)
                    .and_then(|o| o.checked_add(lc.checked_mul(2)?))
                    .ok_or_else(|| "SFNT GSUB LookupList overflow.".to_owned())?;
                if lookups_end > gsub.len() {
                    return Err("SFNT GSUB LookupList offset out of bounds.".to_owned());
                }
                for i in 0..lc {
                    let rel = usize::from(read_u16(gsub, lookup_list_off + 2 + i * 2)?);
                    let lk_off = lookup_list_off
                        .checked_add(rel)
                        .ok_or_else(|| "SFNT GSUB lookup offset overflow.".to_owned())?;
                    if lk_off.checked_add(6).is_none_or(|e| e > gsub.len()) {
                        return Err("SFNT GSUB Lookup table truncated (< 6 bytes).".to_owned());
                    }
                    let lk_type = read_u16(gsub, lk_off)?;
                    if !(1..=8).contains(&lk_type) {
                        return Err(format!("Invalid GSUB LookupType {lk_type}."));
                    }
                }
                (true, lookup_count, scripts, feats)
            }
            Err(_) => (false, 0, Vec::new(), Vec::new()),
        };
    let (has_gpos, gpos_lookup_count, gpos_features) = match table_slice(data, &tables, b"GPOS") {
        Ok(gpos) => {
            if gpos.len() < 10 {
                return Err("SFNT GPOS table truncated (< 10 bytes).".to_owned());
            }
            let major = read_u16(gpos, 0)?;
            let minor = read_u16(gpos, 2)?;
            if major != 1 || minor != 0 {
                return Err(format!("Unsupported GPOS version {major}.{minor}."));
            }
            let script_list_off = read_u16(gpos, 4)? as usize;
            let feat_list_off = read_u16(gpos, 6)? as usize;
            let lookup_list_off = read_u16(gpos, 8)? as usize;
            if script_list_off
                .checked_add(2)
                .is_none_or(|e| e > gpos.len())
                || feat_list_off.checked_add(2).is_none_or(|e| e > gpos.len())
                || lookup_list_off
                    .checked_add(2)
                    .is_none_or(|e| e > gpos.len())
            {
                return Err("SFNT GPOS header offset out of bounds.".to_owned());
            }
            let script_count = usize::from(read_u16(gpos, script_list_off)?);
            if script_count > MAX_OTL_RECORDS {
                return Err(format!("SFNT GPOS scriptCount {script_count} exceeds cap."));
            }
            let scripts_end = script_list_off
                .checked_add(2)
                .and_then(|o| o.checked_add(script_count.checked_mul(6)?))
                .ok_or_else(|| "SFNT GPOS ScriptList overflow.".to_owned())?;
            if scripts_end > gpos.len() {
                return Err("SFNT GPOS ScriptRecord out of bounds.".to_owned());
            }
            let feat_count = usize::from(read_u16(gpos, feat_list_off)?);
            if feat_count > MAX_OTL_RECORDS {
                return Err(format!("SFNT GPOS featureCount {feat_count} exceeds cap."));
            }
            let feats_end = feat_list_off
                .checked_add(2)
                .and_then(|o| o.checked_add(feat_count.checked_mul(6)?))
                .ok_or_else(|| "SFNT GPOS FeatureList overflow.".to_owned())?;
            if feats_end > gpos.len() {
                return Err("SFNT GPOS FeatureRecord out of bounds.".to_owned());
            }
            let mut feats = Vec::with_capacity(feat_count);
            for i in 0..feat_count {
                let rec = feat_list_off + 2 + i * 6;
                feats.push(String::from_utf8_lossy(&gpos[rec..rec + 4]).into_owned());
            }
            let lookup_count = read_u16(gpos, lookup_list_off)?;
            let lc = usize::from(lookup_count);
            if lc > MAX_OTL_LOOKUPS {
                return Err(format!("SFNT GPOS lookupCount {lc} exceeds cap."));
            }
            let lookups_end = lookup_list_off
                .checked_add(2)
                .and_then(|o| o.checked_add(lc.checked_mul(2)?))
                .ok_or_else(|| "SFNT GPOS LookupList overflow.".to_owned())?;
            if lookups_end > gpos.len() {
                return Err("SFNT GPOS LookupList offset out of bounds.".to_owned());
            }
            for i in 0..lc {
                let lo_rec = lookup_list_off + 2 + i * 2;
                let rel = usize::from(read_u16(gpos, lo_rec)?);
                let lk_off = lookup_list_off
                    .checked_add(rel)
                    .ok_or_else(|| "SFNT GPOS lookup offset overflow.".to_owned())?;
                if lk_off.checked_add(6).is_none_or(|e| e > gpos.len()) {
                    return Err("SFNT GPOS Lookup table truncated (< 6 bytes).".to_owned());
                }
                let lk_type = read_u16(gpos, lk_off)?;
                if !(1..=9).contains(&lk_type) {
                    return Err(format!("Invalid GPOS LookupType {lk_type}."));
                }
            }
            (true, lookup_count, feats)
        }
        Err(_) => (false, 0, Vec::new()),
    };
    let (has_kern, kern_pair_count) = match table_slice(data, &tables, b"kern") {
        Ok(kern) if kern.len() >= 18 => (true, read_u16(kern, 10)?),
        _ => (false, 0),
    };

    let table_tags: Vec<String> = tables
        .keys()
        .map(|t| String::from_utf8_lossy(t).into_owned())
        .collect();

    Ok(FontAuditReport {
        sha256: sha256_hex(data),
        byte_len: data.len(),
        upem,
        glyph_count,
        codepoint_count: codepoints.len(),
        is_fixed_pitch,
        is_italic,
        weight_class,
        min_advance: min_adv,
        max_advance: max_adv,
        has_gdef,
        gdef_base_count,
        gdef_ligature_count,
        gdef_mark_count,
        has_gsub,
        gsub_lookup_count,
        gsub_scripts,
        gsub_features,
        has_gpos,
        gpos_lookup_count,
        gpos_features,
        has_kern,
        kern_pair_count,
        table_tags,
        family,
        subfamily,
        full_name,
        postscript_name,
        license_records,
        sharbh_pua_present,
        astral_pua_present,
        powerline_present,
        pomicons_present,
        weather_present,
        font_logos_present,
        pua_total_present,
        box_drawing_present,
        has_hinting,
        hinted_glyph_count,
        latin_ext_present,
        greek_math_present,
        devanagari_present,
        checksum_valid,
    })
}

/// Extracts all `(platform_id, name_id, decoded_string)` records from an SFNT `name` table.
pub fn parse_name_records(name: &[u8]) -> Result<Vec<(u16, u16, String)>, String> {
    if name.len() < 6 {
        return Err("SFNT name table truncated.".to_owned());
    }
    let count = read_u16(name, 2)? as usize;
    if count > MAX_NAME_RECORDS {
        return Err(format!(
            "SFNT name record count {count} exceeds limit {MAX_NAME_RECORDS}."
        ));
    }
    let string_offset = read_u16(name, 4)? as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let rec = i
            .checked_mul(12)
            .and_then(|n| 6usize.checked_add(n))
            .ok_or_else(|| "SFNT name record offset overflow.".to_owned())?;
        let rec_end = rec
            .checked_add(12)
            .ok_or_else(|| "SFNT name record offset overflow.".to_owned())?;
        if rec_end > name.len() {
            return Err("SFNT name record truncated.".to_owned());
        }
        let platform_id = read_u16(name, rec)?;
        let name_id = read_u16(name, rec + 6)?;
        let len = read_u16(name, rec + 8)? as usize;
        let off = read_u16(name, rec + 10)? as usize;
        let start = string_offset
            .checked_add(off)
            .ok_or_else(|| "SFNT name string offset overflow.".to_owned())?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| "SFNT name string end overflow.".to_owned())?;
        if end > name.len() {
            return Err("SFNT name string extends past table end.".to_owned());
        }
        let raw = &name[start..end];
        let text = if platform_id == 3 || platform_id == 0 {
            let mut u16s = Vec::with_capacity(raw.len() / 2);
            let mut j = 0usize;
            while j + 1 < raw.len() {
                u16s.push(u16::from_be_bytes([raw[j], raw[j + 1]]));
                j += 2;
            }
            String::from_utf16_lossy(&u16s)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        out.push((platform_id, name_id, text));
    }
    Ok(out)
}

/// Parses all mapped Unicode codepoints from `cmap` Format 4 and Format 12 subtables.
pub fn parse_cmap_codepoints(cmap: &[u8]) -> Result<BTreeSet<u32>, String> {
    let mut out = BTreeSet::new();
    let num_tables = read_u16(cmap, 2)? as usize;
    if num_tables > MAX_CMAP_SUBTABLES {
        return Err(format!(
            "SFNT cmap subtable count {num_tables} exceeds limit {MAX_CMAP_SUBTABLES}."
        ));
    }
    for i in 0..num_tables {
        let rec = i
            .checked_mul(8)
            .and_then(|n| 4usize.checked_add(n))
            .ok_or_else(|| "SFNT cmap record offset overflow.".to_owned())?;
        let off = read_u32(cmap, rec + 4)? as usize;
        let fmt = read_u16(cmap, off)?;
        if fmt == 4 {
            let seg_count_x2 = read_u16(
                cmap,
                off.checked_add(6)
                    .ok_or_else(|| "SFNT cmap format 4 offset overflow.".to_owned())?,
            )? as usize;
            if seg_count_x2 == 0 || !seg_count_x2.is_multiple_of(2) {
                return Err(
                    "SFNT cmap format 4 segCountX2 must be a positive even value.".to_owned(),
                );
            }
            let seg_count = seg_count_x2 / 2;
            let end_base = off
                .checked_add(14)
                .ok_or_else(|| "SFNT cmap format 4 endCode offset overflow.".to_owned())?;
            let start_base = seg_count
                .checked_mul(2)
                .and_then(|n| n.checked_add(2))
                .and_then(|n| end_base.checked_add(n))
                .ok_or_else(|| "SFNT cmap format 4 startCode offset overflow.".to_owned())?;
            for s in 0..seg_count {
                let end = read_u16(cmap, end_base + s * 2)?;
                let start = read_u16(cmap, start_base + s * 2)?;
                if start > end {
                    return Err("SFNT cmap format 4 segment has start > end.".to_owned());
                }
                if start == 0xFFFF && end == 0xFFFF {
                    continue;
                }
                for cp in start..=end {
                    if !out.contains(&u32::from(cp)) && out.len() >= MAX_CMAP_CODEPOINTS {
                        return Err(format!(
                            "SFNT cmap exceeds maximum {MAX_CMAP_CODEPOINTS} codepoints."
                        ));
                    }
                    out.insert(u32::from(cp));
                }
            }
        } else if fmt == 12 {
            let num_groups = read_u32(
                cmap,
                off.checked_add(12)
                    .ok_or_else(|| "SFNT cmap format 12 offset overflow.".to_owned())?,
            )? as usize;
            if num_groups > MAX_CMAP_CODEPOINTS {
                return Err(format!(
                    "SFNT cmap format 12 group count {num_groups} exceeds limit {MAX_CMAP_CODEPOINTS}."
                ));
            }
            for g in 0..num_groups {
                let gb = g
                    .checked_mul(12)
                    .and_then(|n| n.checked_add(16))
                    .and_then(|n| off.checked_add(n))
                    .ok_or_else(|| "SFNT cmap format 12 group offset overflow.".to_owned())?;
                let start = read_u32(cmap, gb)?;
                let end = read_u32(cmap, gb + 4)?;
                if start > end || end > 0x10_FFFF || (end - start) > 65_536 {
                    return Err(format!(
                        "SFNT cmap format 12 group range invalid ({start}..={end})."
                    ));
                }
                for cp in start..=end {
                    if !out.contains(&cp) && out.len() >= MAX_CMAP_CODEPOINTS {
                        return Err(format!(
                            "SFNT cmap exceeds maximum {MAX_CMAP_CODEPOINTS} codepoints."
                        ));
                    }
                    out.insert(cp);
                }
            }
        }
    }
    Ok(out)
}

/// Parses full `codepoint -> gid` mapping from `cmap` Format 4 and Format 12 subtables.
pub fn parse_cmap_map(cmap: &[u8]) -> Result<BTreeMap<u32, u16>, String> {
    let mut out = BTreeMap::new();
    let num_tables = read_u16(cmap, 2)? as usize;
    if num_tables > MAX_CMAP_SUBTABLES {
        return Err(format!(
            "SFNT cmap subtable count {num_tables} exceeds limit {MAX_CMAP_SUBTABLES}."
        ));
    }
    for i in 0..num_tables {
        let rec = i
            .checked_mul(8)
            .and_then(|n| 4usize.checked_add(n))
            .ok_or_else(|| "SFNT cmap record offset overflow.".to_owned())?;
        let off = read_u32(cmap, rec + 4)? as usize;
        let fmt = read_u16(cmap, off)?;
        if fmt == 4 {
            let seg_count_x2 = read_u16(
                cmap,
                off.checked_add(6)
                    .ok_or_else(|| "SFNT cmap format 4 offset overflow.".to_owned())?,
            )? as usize;
            if seg_count_x2 == 0 || !seg_count_x2.is_multiple_of(2) {
                return Err(
                    "SFNT cmap format 4 segCountX2 must be a positive even value.".to_owned(),
                );
            }
            let seg_count = seg_count_x2 / 2;
            let seg_bytes = seg_count
                .checked_mul(2)
                .ok_or_else(|| "SFNT cmap format 4 segment size overflow.".to_owned())?;
            let end_base = off
                .checked_add(14)
                .ok_or_else(|| "SFNT cmap format 4 endCode offset overflow.".to_owned())?;
            let start_base = seg_bytes
                .checked_add(2)
                .and_then(|n| end_base.checked_add(n))
                .ok_or_else(|| "SFNT cmap format 4 startCode offset overflow.".to_owned())?;
            let delta_base = start_base
                .checked_add(seg_bytes)
                .ok_or_else(|| "SFNT cmap format 4 idDelta offset overflow.".to_owned())?;
            let range_base = delta_base
                .checked_add(seg_bytes)
                .ok_or_else(|| "SFNT cmap format 4 idRangeOffset overflow.".to_owned())?;
            for s in 0..seg_count {
                let end = read_u16(cmap, end_base + s * 2)?;
                let start = read_u16(cmap, start_base + s * 2)?;
                let delta = read_u16(cmap, delta_base + s * 2)? as i16;
                let range_off = read_u16(cmap, range_base + s * 2)? as usize;
                if start > end {
                    return Err("SFNT cmap format 4 segment has start > end.".to_owned());
                }
                if start == 0xFFFF && end == 0xFFFF {
                    continue;
                }
                for cp in start..=end {
                    let gid = if range_off == 0 {
                        (cp as i32 + delta as i32) as u16
                    } else {
                        let pos = s
                            .checked_mul(2)
                            .and_then(|n| range_base.checked_add(n))
                            .and_then(|n| n.checked_add(range_off))
                            .and_then(|n| n.checked_add(usize::from(cp - start) * 2))
                            .ok_or_else(|| {
                                "SFNT cmap format 4 glyphIndex offset overflow.".to_owned()
                            })?;
                        let raw = read_u16(cmap, pos)?;
                        if raw == 0 {
                            0
                        } else {
                            (raw as i32 + delta as i32) as u16
                        }
                    };
                    if gid != 0 {
                        if !out.contains_key(&u32::from(cp)) && out.len() >= MAX_CMAP_CODEPOINTS {
                            return Err(format!(
                                "SFNT cmap exceeds maximum {MAX_CMAP_CODEPOINTS} codepoints."
                            ));
                        }
                        out.entry(u32::from(cp)).or_insert(gid);
                    }
                }
            }
        } else if fmt == 12 {
            let num_groups = read_u32(
                cmap,
                off.checked_add(12)
                    .ok_or_else(|| "SFNT cmap format 12 offset overflow.".to_owned())?,
            )? as usize;
            if num_groups > MAX_CMAP_CODEPOINTS {
                return Err(format!(
                    "SFNT cmap format 12 group count {num_groups} exceeds limit {MAX_CMAP_CODEPOINTS}."
                ));
            }
            for g in 0..num_groups {
                let gb = g
                    .checked_mul(12)
                    .and_then(|n| n.checked_add(16))
                    .and_then(|n| off.checked_add(n))
                    .ok_or_else(|| "SFNT cmap format 12 group offset overflow.".to_owned())?;
                let start = read_u32(cmap, gb)?;
                let end = read_u32(cmap, gb + 4)?;
                let start_gid = read_u32(cmap, gb + 8)?;
                if start > end || end > 0x10_FFFF || (end - start) > 65_536 {
                    return Err(format!(
                        "SFNT cmap format 12 group range invalid ({start}..={end})."
                    ));
                }
                for cp in start..=end {
                    let gid = start_gid
                        .checked_add(cp - start)
                        .and_then(|val| u16::try_from(val).ok())
                        .ok_or_else(|| {
                            format!(
                                "SFNT cmap format 12 glyph ID overflow for codepoint U+{cp:04X}."
                            )
                        })?;
                    if gid != 0 {
                        if !out.contains_key(&cp) && out.len() >= MAX_CMAP_CODEPOINTS {
                            return Err(format!(
                                "SFNT cmap exceeds maximum {MAX_CMAP_CODEPOINTS} codepoints."
                            ));
                        }
                        out.insert(cp, gid);
                    }
                }
            }
        }
    }
    Ok(out)
}

pub fn table_slice<'a>(
    data: &'a [u8],
    tables: &SfntTableMap,
    tag: &[u8; 4],
) -> Result<&'a [u8], String> {
    let &(_, off, len) = tables
        .get(tag)
        .ok_or_else(|| format!("Missing SFNT table `{}`.", String::from_utf8_lossy(tag)))?;
    let start = off as usize;
    let end = start.checked_add(len as usize).ok_or_else(|| {
        format!(
            "SFNT table `{}` range overflow.",
            String::from_utf8_lossy(tag)
        )
    })?;
    data.get(start..end)
        .ok_or_else(|| format!("Truncated SFNT table `{}`.", String::from_utf8_lossy(tag)))
}

pub fn read_u16(data: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| format!("Offset overflow reading u16 at offset {off}."))?;
    let b = data
        .get(off..end)
        .ok_or_else(|| format!("Unexpected EOF reading u16 at offset {off}."))?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_i16(data: &[u8], off: usize) -> Result<i16, String> {
    Ok(i16::from_be_bytes(read_u16(data, off)?.to_be_bytes()))
}

pub fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| format!("Offset overflow reading u32 at offset {off}."))?;
    let b = data
        .get(off..end)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at offset {off}."))?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod hardening_unit_tests {
    use super::*;
    use crate::latin::{FontWeight, build_latin_and_symbols, build_notdef};
    use crate::{FontStyle, GlyphMetricMode};

    fn test_font() -> Vec<u8> {
        let meta = FontMetadata {
            family: "Test".to_owned(),
            subfamily: "Regular".to_owned(),
            full_name: "Test Regular".to_owned(),
            postscript_name: "Test-Regular".to_owned(),
            unique_id: "1.0;TEST;Test-Regular".to_owned(),
            version_str: "Version 1.0".to_owned(),
            weight_class: 400,
            is_italic: false,
            is_fixed_pitch: true,
            panose_proportion: 9,
            copyright: "Copyright Test".to_owned(),
            manufacturer: "Test".to_owned(),
            designer: "Test".to_owned(),
            description: "Test".to_owned(),
            vendor_url: "https://example.com".to_owned(),
            license_desc: "Apache-2.0".to_owned(),
            license_url: "https://www.apache.org/licenses/LICENSE-2.0".to_owned(),
        };
        let mut glyphs = vec![build_notdef(FontWeight::Regular)];
        glyphs.extend(build_latin_and_symbols(
            FontWeight::Regular,
            FontStyle::Upright,
            GlyphMetricMode::Mono,
        ));
        build_ttf(&meta, &glyphs, &[], &[]).unwrap_or_else(|e| panic!("build_ttf: {e}"))
    }

    fn mutate_table(base: &[u8], target: [u8; 4], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let map = parse_sfnt_tables(base).unwrap_or_else(|e| panic!("tables: {e}"));
        let mut f = Some(f);
        let mut tables = Vec::new();
        for &tag in map.keys() {
            let mut bytes = table_slice(base, &map, &tag)
                .unwrap_or_else(|e| panic!("slice: {e}"))
                .to_vec();
            if tag == target
                && let Some(cb) = f.take()
            {
                cb(&mut bytes);
            }
            tables.push((tag, bytes));
        }
        assemble_sfnt(&mut tables)
    }

    #[test]
    fn read_u16_and_u32_reject_offset_overflow_without_panicking() {
        assert!(read_u16(b"abcd", usize::MAX).is_err());
        assert!(read_u32(b"abcd", usize::MAX - 2).is_err());
    }

    #[test]
    fn verify_ttf_rejects_short_os2_and_extreme_win_metrics_without_panicking() {
        let base = test_font();
        let short_os2 = mutate_table(&base, *b"OS/2", |os2| os2.truncate(66));
        assert!(verify_ttf(&short_os2, true).is_err());

        let high_win_desc = mutate_table(&base, *b"OS/2", |os2| {
            os2[74..76].copy_from_slice(&0x7FF0u16.to_be_bytes());
            os2[76..78].copy_from_slice(&0x8000u16.to_be_bytes());
        });
        assert!(verify_ttf(&high_win_desc, true).is_err());
    }

    #[test]
    fn sanitize_terminal_display_strips_c1_csi_osc_and_dcs_sequences() {
        let raw = "ok\u{9B}31mRED\u{9D}0;title\u{9C}mid\u{90}dcs-payload\u{9C}end";
        assert_eq!(sanitize_terminal_display(raw), "okREDmidend");
    }
}
