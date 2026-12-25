//! Canonical 14-variant Sharbh Apache-2.0 Nerd Font suite builder and manifest verifier.

use crate::devanagari::{
    DEVA_ABOVE_MARKS, DEVA_BELOW_MARKS, DEVA_RAKAR_ANCHOR, DEVA_REPHA_ANCHOR, build_devanagari,
    build_devanagari_conjuncts, build_devanagari_half_forms, build_devanagari_matra_i_wide,
    build_devanagari_rakar_forms, build_devanagari_rakar_mark, build_devanagari_repha_mark,
};
use crate::latin::{
    FontStyle, FontWeight, GeneratedGlyph, GlyphMetricMode, build_latin_and_symbols, build_notdef,
};
use crate::ligatures::build_coding_ligatures;
use crate::nerd::build_nerd_font_glyphs;
use crate::scripts::build_extended_scripts;
use crate::sfnt::{
    BaseAnchorSpec, FontAuditReport, FontMetadata, GsubChainRule, GsubLigatureRule, GsubTables,
    KernPair, MarkAnchorSpec, MarkMarkAnchorSpec, build_ttf_full, verify_ttf,
};
use crate::svg::IconWidthMode;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const DEVA_MKMK_MARK2_ANCHORS: &[(u32, i16, i16)] = &[
    (0x0947, -120, 1360), // े: clean clearance to ँ in केँ and ं in में at 15 px
    (0x0948, -50, 1380),  // ै: clear separation for हैं
    (0x0945, -580, 1460), // ॅ: centered above candra for कॅं
];
const DEVA_REPHA_MKMK_MARK2: (i16, i16) = (-160, 1355); // clear separation in कर्मं and monotonic stacking in धर्में

/// Canonical Latin kerning pairs `(left_char, right_char, value_funits)` for proportional Normal UI Sans.
pub const LATIN_KERN_PAIRS: &[(char, char, i16)] = &[
    // A
    ('A', 'C', -35),
    ('A', 'G', -35),
    ('A', 'O', -35),
    ('A', 'Q', -35),
    ('A', 'T', -95),
    ('A', 'U', -30),
    ('A', 'V', -115),
    ('A', 'W', -90),
    ('A', 'Y', -115),
    ('A', 'v', -45),
    ('A', 'w', -35),
    ('A', 'y', -45),
    ('A', '\'', -75),
    // B
    ('B', 'A', -25),
    ('B', 'V', -35),
    ('B', 'W', -25),
    ('B', 'Y', -40),
    ('B', '.', -25),
    ('B', ',', -25),
    // C
    ('C', 'A', -20),
    ('C', 'O', -15),
    ('C', 'T', -25),
    ('C', 'V', -30),
    ('C', 'W', -20),
    ('C', 'Y', -35),
    ('C', '.', -20),
    ('C', ',', -20),
    // D
    ('D', 'A', -35),
    ('D', 'T', -35),
    ('D', 'V', -55),
    ('D', 'W', -40),
    ('D', 'Y', -60),
    ('D', '.', -45),
    ('D', ',', -45),
    // F
    ('F', 'A', -90),
    ('F', 'J', -70),
    ('F', 'a', -55),
    ('F', 'c', -45),
    ('F', 'e', -45),
    ('F', 'g', -40),
    ('F', 'o', -45),
    ('F', 'r', -30),
    ('F', 's', -30),
    ('F', 'u', -25),
    ('F', 'y', -20),
    ('F', '.', -105),
    ('F', ',', -105),
    // K
    ('K', 'C', -40),
    ('K', 'G', -40),
    ('K', 'O', -45),
    ('K', 'Q', -45),
    ('K', 'e', -25),
    ('K', 'o', -30),
    ('K', 'u', -20),
    ('K', 'v', -45),
    ('K', 'w', -35),
    ('K', 'y', -45),
    // L
    ('L', 'C', -45),
    ('L', 'G', -45),
    ('L', 'O', -45),
    ('L', 'Q', -45),
    ('L', 'T', -100),
    ('L', 'U', -30),
    ('L', 'V', -105),
    ('L', 'W', -85),
    ('L', 'Y', -110),
    ('L', 'v', -55),
    ('L', 'w', -45),
    ('L', 'y', -55),
    ('L', '\'', -85),
    // O
    ('O', 'A', -35),
    ('O', 'T', -40),
    ('O', 'V', -55),
    ('O', 'W', -40),
    ('O', 'X', -35),
    ('O', 'Y', -60),
    ('O', '.', -45),
    ('O', ',', -45),
    // P
    ('P', 'A', -95),
    ('P', 'J', -65),
    ('P', 'a', -35),
    ('P', 'e', -30),
    ('P', 'o', -30),
    ('P', 'r', -15),
    ('P', 'u', -15),
    ('P', '.', -120),
    ('P', ',', -120),
    // Q
    ('Q', 'T', -25),
    ('Q', 'U', -15),
    ('Q', 'V', -30),
    ('Q', 'W', -20),
    ('Q', 'Y', -35),
    // R
    ('R', 'C', -20),
    ('R', 'G', -20),
    ('R', 'O', -20),
    ('R', 'Q', -20),
    ('R', 'T', -30),
    ('R', 'U', -15),
    ('R', 'V', -45),
    ('R', 'W', -30),
    ('R', 'Y', -50),
    ('R', 'y', -20),
    ('R', '\'', -25),
    // T
    ('T', 'A', -95),
    ('T', 'C', -40),
    ('T', 'G', -40),
    ('T', 'J', -65),
    ('T', 'O', -55),
    ('T', 'Q', -55),
    ('T', 'a', -70),
    ('T', 'c', -70),
    ('T', 'e', -70),
    ('T', 'g', -65),
    ('T', 'h', -15),
    ('T', 'i', -15),
    ('T', 'm', -60),
    ('T', 'n', -60),
    ('T', 'o', -75),
    ('T', 'r', -60),
    ('T', 's', -65),
    ('T', 'u', -60),
    ('T', 'v', -55),
    ('T', 'w', -55),
    ('T', 'y', -60),
    ('T', 'z', -50),
    ('T', '.', -115),
    ('T', ',', -115),
    ('T', ':', -45),
    ('T', ';', -45),
    ('T', '-', -65),
    // V
    ('V', 'A', -115),
    ('V', 'C', -50),
    ('V', 'G', -50),
    ('V', 'J', -70),
    ('V', 'O', -55),
    ('V', 'Q', -55),
    ('V', 'a', -85),
    ('V', 'c', -80),
    ('V', 'e', -80),
    ('V', 'g', -75),
    ('V', 'i', -25),
    ('V', 'm', -65),
    ('V', 'n', -65),
    ('V', 'o', -80),
    ('V', 'r', -65),
    ('V', 's', -70),
    ('V', 'u', -65),
    ('V', 'v', -45),
    ('V', 'w', -40),
    ('V', 'y', -45),
    ('V', 'z', -60),
    ('V', '.', -120),
    ('V', ',', -120),
    ('V', ':', -55),
    ('V', ';', -55),
    ('V', '-', -75),
    // W
    ('W', 'A', -90),
    ('W', 'C', -35),
    ('W', 'G', -35),
    ('W', 'J', -55),
    ('W', 'O', -40),
    ('W', 'Q', -40),
    ('W', 'a', -70),
    ('W', 'c', -65),
    ('W', 'e', -65),
    ('W', 'g', -60),
    ('W', 'i', -20),
    ('W', 'm', -50),
    ('W', 'n', -50),
    ('W', 'o', -65),
    ('W', 'r', -50),
    ('W', 's', -55),
    ('W', 'u', -50),
    ('W', 'y', -35),
    ('W', '.', -100),
    ('W', ',', -100),
    ('W', ':', -45),
    ('W', ';', -45),
    ('W', '-', -55),
    // Y
    ('Y', 'A', -115),
    ('Y', 'C', -55),
    ('Y', 'G', -55),
    ('Y', 'J', -75),
    ('Y', 'O', -60),
    ('Y', 'Q', -60),
    ('Y', 'a', -90),
    ('Y', 'c', -85),
    ('Y', 'e', -85),
    ('Y', 'g', -80),
    ('Y', 'i', -30),
    ('Y', 'm', -70),
    ('Y', 'n', -70),
    ('Y', 'o', -85),
    ('Y', 'p', -70),
    ('Y', 'q', -80),
    ('Y', 'r', -70),
    ('Y', 's', -75),
    ('Y', 'u', -70),
    ('Y', 'v', -50),
    ('Y', 'w', -45),
    ('Y', 'y', -50),
    ('Y', 'z', -65),
    ('Y', '.', -125),
    ('Y', ',', -125),
    ('Y', ':', -60),
    ('Y', ';', -60),
    ('Y', '-', -80),
    // Lowercase pairs
    ('a', 'v', -25),
    ('a', 'w', -20),
    ('a', 'y', -25),
    ('a', '\'', -35),
    ('c', 'k', -15),
    ('c', 'y', -15),
    ('e', 'v', -20),
    ('e', 'w', -15),
    ('e', 'x', -15),
    ('e', 'y', -20),
    ('f', 'a', -25),
    ('f', 'e', -20),
    ('f', 'o', -20),
    ('f', '.', -50),
    ('f', ',', -50),
    ('f', '\'', 35),
    ('k', 'e', -20),
    ('k', 'o', -25),
    ('k', 'u', -15),
    ('k', 'y', -25),
    ('o', 'v', -25),
    ('o', 'w', -20),
    ('o', 'x', -20),
    ('o', 'y', -25),
    ('o', '.', -25),
    ('o', ',', -25),
    ('r', 'a', -20),
    ('r', 'c', -15),
    ('r', 'e', -15),
    ('r', 'g', -15),
    ('r', 'o', -15),
    ('r', 'q', -15),
    ('r', '.', -60),
    ('r', ',', -60),
    ('t', 'e', -15),
    ('t', 'o', -15),
    ('t', 'y', -15),
    ('v', 'a', -30),
    ('v', 'e', -20),
    ('v', 'o', -20),
    ('v', '.', -65),
    ('v', ',', -65),
    ('w', 'a', -25),
    ('w', 'e', -15),
    ('w', 'o', -15),
    ('w', '.', -55),
    ('w', ',', -55),
    ('y', 'a', -30),
    ('y', 'e', -20),
    ('y', 'o', -20),
    ('y', '.', -65),
    ('y', ',', -65),
];

/// Suite specification for one canonical Sharbh Nerd Font binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontVariantSpec {
    pub filename: &'static str,
    pub family: &'static str,
    pub weight: FontWeight,
    pub style: FontStyle,
    pub metric_mode: GlyphMetricMode,
    pub icon_mode: IconWidthMode,
    pub include_latin: bool,
    pub include_ligatures: bool,
    pub include_kern: bool,
    pub is_fixed_pitch: bool,
    pub panose_proportion: u8,
}

/// All 14 canonical Sharbh clean-room Apache-2.0 Nerd Font binaries.
pub const FONT_VARIANTS: &[FontVariantSpec] = &[
    // 1-4: Normal proportional UI sans with Normal-width Nerd Font icons and kern table
    FontVariantSpec {
        filename: "SharbhNerdFont-Regular.ttf",
        family: "Sharbh Nerd Font",
        weight: FontWeight::Regular,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Proportional,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: false,
        include_kern: true,
        is_fixed_pitch: false,
        panose_proportion: 3,
    },
    FontVariantSpec {
        filename: "SharbhNerdFont-Bold.ttf",
        family: "Sharbh Nerd Font",
        weight: FontWeight::Bold,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Proportional,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: false,
        include_kern: true,
        is_fixed_pitch: false,
        panose_proportion: 3,
    },
    FontVariantSpec {
        filename: "SharbhNerdFont-Italic.ttf",
        family: "Sharbh Nerd Font",
        weight: FontWeight::Regular,
        style: FontStyle::Italic,
        metric_mode: GlyphMetricMode::Proportional,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: false,
        include_kern: true,
        is_fixed_pitch: false,
        panose_proportion: 3,
    },
    FontVariantSpec {
        filename: "SharbhNerdFont-BoldItalic.ttf",
        family: "Sharbh Nerd Font",
        weight: FontWeight::Bold,
        style: FontStyle::Italic,
        metric_mode: GlyphMetricMode::Proportional,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: false,
        include_kern: true,
        is_fixed_pitch: false,
        panose_proportion: 3,
    },
    // 5-8: Monospace coding font with Normal-width (1.5x) Nerd Font icons and GSUB ligatures
    FontVariantSpec {
        filename: "SharbhMonoNerdFont-Regular.ttf",
        family: "Sharbh Mono Nerd Font",
        weight: FontWeight::Regular,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: false,
        panose_proportion: 9,
    },
    FontVariantSpec {
        filename: "SharbhMonoNerdFont-Bold.ttf",
        family: "Sharbh Mono Nerd Font",
        weight: FontWeight::Bold,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: false,
        panose_proportion: 9,
    },
    FontVariantSpec {
        filename: "SharbhMonoNerdFont-Italic.ttf",
        family: "Sharbh Mono Nerd Font",
        weight: FontWeight::Regular,
        style: FontStyle::Italic,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: false,
        panose_proportion: 9,
    },
    FontVariantSpec {
        filename: "SharbhMonoNerdFont-BoldItalic.ttf",
        family: "Sharbh Mono Nerd Font",
        weight: FontWeight::Bold,
        style: FontStyle::Italic,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Normal,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: false,
        panose_proportion: 9,
    },
    // 9-12: Strict single-cell monospace coding font with Mono icons and GSUB ligatures
    FontVariantSpec {
        filename: "SharbhMonoNerdFontMono-Regular.ttf",
        family: "Sharbh Mono Nerd Font Mono",
        weight: FontWeight::Regular,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Mono,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: true,
        panose_proportion: 9,
    },
    FontVariantSpec {
        filename: "SharbhMonoNerdFontMono-Bold.ttf",
        family: "Sharbh Mono Nerd Font Mono",
        weight: FontWeight::Bold,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Mono,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: true,
        panose_proportion: 9,
    },
    FontVariantSpec {
        filename: "SharbhMonoNerdFontMono-Italic.ttf",
        family: "Sharbh Mono Nerd Font Mono",
        weight: FontWeight::Regular,
        style: FontStyle::Italic,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Mono,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: true,
        panose_proportion: 9,
    },
    FontVariantSpec {
        filename: "SharbhMonoNerdFontMono-BoldItalic.ttf",
        family: "Sharbh Mono Nerd Font Mono",
        weight: FontWeight::Bold,
        style: FontStyle::Italic,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Mono,
        include_latin: true,
        include_ligatures: true,
        include_kern: false,
        is_fixed_pitch: true,
        panose_proportion: 9,
    },
    // 13-14: Symbols-only Apache-2.0 Nerd Font fallbacks (Normal & strict Mono)
    FontVariantSpec {
        filename: "SharbhSymbolsNerdFont-Regular.ttf",
        family: "Sharbh Symbols Nerd Font",
        weight: FontWeight::Regular,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Proportional,
        icon_mode: IconWidthMode::Normal,
        include_latin: false,
        include_ligatures: false,
        include_kern: false,
        is_fixed_pitch: false,
        panose_proportion: 3,
    },
    FontVariantSpec {
        filename: "SharbhSymbolsNerdFontMono-Regular.ttf",
        family: "Sharbh Symbols Nerd Font Mono",
        weight: FontWeight::Regular,
        style: FontStyle::Upright,
        metric_mode: GlyphMetricMode::Mono,
        icon_mode: IconWidthMode::Mono,
        include_latin: false,
        include_ligatures: false,
        include_kern: false,
        is_fixed_pitch: true,
        panose_proportion: 9,
    },
];

/// Compiled and independently audited font artifact.
#[derive(Debug, Clone)]
pub struct BuiltVariant {
    pub spec: FontVariantSpec,
    pub bytes: Vec<u8>,
    pub audit: FontAuditReport,
}

/// Builds and audits a single font variant.
///
/// # Errors
/// Returns an error if assembly or independent SFNT verification fails.
pub fn build_variant(spec: FontVariantSpec) -> Result<BuiltVariant, String> {
    let mut glyphs: Vec<GeneratedGlyph> = vec![build_notdef(spec.weight)];
    let mut cp_to_gid: BTreeMap<u32, u16> = BTreeMap::new();
    let mut gdef_classes: Vec<(u16, u16)> = vec![(0, 1)];

    let push_base_or_mark = |g: GeneratedGlyph,
                             glyphs: &mut Vec<GeneratedGlyph>,
                             cp_to_gid: &mut BTreeMap<u32, u16>,
                             gdef_classes: &mut Vec<(u16, u16)>| {
        let gid = glyphs.len() as u16;
        let cls = if g.advance == 0 && !g.outline.contours.is_empty() {
            3u16 // Mark
        } else {
            1u16 // Base
        };
        for &cp in &g.codepoints {
            cp_to_gid.entry(cp).or_insert(gid);
        }
        gdef_classes.push((gid, cls));
        glyphs.push(g);
    };

    if spec.include_latin {
        for g in build_latin_and_symbols(spec.weight, spec.style, spec.metric_mode) {
            push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
        }
        for g in build_extended_scripts(spec.weight, spec.style, spec.metric_mode) {
            push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
        }
        for g in build_devanagari(spec.weight, spec.style, spec.metric_mode) {
            push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
        }
    }

    // Keep PUA icons upright even in italic fonts so terminal columns/separators align.
    for g in build_nerd_font_glyphs(spec.weight, spec.icon_mode) {
        push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
    }

    let mut lig_rules = Vec::new();
    if spec.include_ligatures && spec.include_latin {
        for lig in build_coding_ligatures(spec.weight, spec.style) {
            let mut inputs = Vec::with_capacity(lig.sequence.len());
            let mut ok = true;
            for ch in lig.sequence.chars() {
                if let Some(&gid) = cp_to_gid.get(&(ch as u32)) {
                    inputs.push(gid);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && inputs.len() >= 2 {
                let out_gid = glyphs.len() as u16;
                gdef_classes.push((out_gid, 2)); // Ligature
                glyphs.push(lig.glyph);
                lig_rules.push(GsubLigatureRule {
                    inputs,
                    output: out_gid,
                });
            }
        }
    }

    let mut deva_akhn_rules = Vec::new();
    let mut deva_rphf_rules = Vec::new();
    let mut deva_blwf_rules = Vec::new();
    let mut deva_half_rules = Vec::new();
    let mut deva_vatu_rules = Vec::new();
    let mut deva_cjct_rules = Vec::new();
    let mut deva_pres_rules: Vec<GsubChainRule> = Vec::new();
    let mut mark_anchors: Vec<MarkAnchorSpec> = Vec::new();
    let mut base_anchors: Vec<BaseAnchorSpec> = Vec::new();
    let mut mkmk_mark1: Vec<MarkMarkAnchorSpec> = Vec::new();
    let mut mkmk_mark2: Vec<MarkMarkAnchorSpec> = Vec::new();
    if spec.include_latin {
        let repha_gid = glyphs.len() as u16;
        gdef_classes.push((repha_gid, 3)); // Mark
        glyphs.push(build_devanagari_repha_mark(spec.weight, spec.style));
        mark_anchors.push(MarkAnchorSpec {
            gid: repha_gid,
            class: 0,
            x: DEVA_REPHA_ANCHOR.0,
            y: DEVA_REPHA_ANCHOR.1,
        });

        let rakar_gid = glyphs.len() as u16;
        gdef_classes.push((rakar_gid, 3)); // Mark
        glyphs.push(build_devanagari_rakar_mark(spec.weight, spec.style));
        mark_anchors.push(MarkAnchorSpec {
            gid: rakar_gid,
            class: 1,
            x: DEVA_RAKAR_ANCHOR.0,
            y: DEVA_RAKAR_ANCHOR.1,
        });

        if let (Some(&ra_gid), Some(&virama_gid)) = (cp_to_gid.get(&0x0930), cp_to_gid.get(&0x094D))
        {
            deva_rphf_rules.push(GsubLigatureRule {
                inputs: vec![ra_gid, virama_gid],
                output: repha_gid,
            });
            deva_blwf_rules.push(GsubLigatureRule {
                inputs: vec![virama_gid, ra_gid],
                output: rakar_gid,
            });
        }

        let mut half_by_cp: BTreeMap<u32, u16> = BTreeMap::new();
        for half in build_devanagari_half_forms(spec.weight, spec.style, spec.metric_mode) {
            let mut inputs = Vec::with_capacity(half.sequence.len());
            let mut ok = true;
            for &cp in half.sequence {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    inputs.push(gid);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && inputs.len() >= 2 {
                let out_gid = glyphs.len() as u16;
                gdef_classes.push((out_gid, 2)); // Ligature
                glyphs.push(half.glyph);
                if let Some(&c_cp) = half.sequence.first() {
                    half_by_cp.insert(c_cp, out_gid);
                }
                deva_half_rules.push(GsubLigatureRule {
                    inputs,
                    output: out_gid,
                });
            }
        }

        let mut conj_gids: Vec<(u16, u16)> = Vec::new();
        let all_conjuncts = build_devanagari_conjuncts(spec.weight, spec.style, spec.metric_mode)
            .into_iter()
            .chain(build_devanagari_rakar_forms(
                spec.weight,
                spec.style,
                spec.metric_mode,
            ));
        for conj in all_conjuncts {
            let mut inputs = Vec::with_capacity(conj.sequence.len());
            let mut ok = true;
            for &cp in conj.sequence {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    inputs.push(gid);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && inputs.len() == 3 {
                let out_gid = glyphs.len() as u16;
                let adv = conj.glyph.advance;
                gdef_classes.push((out_gid, 2)); // Ligature
                glyphs.push(conj.glyph);
                conj_gids.push((out_gid, adv));
                let c1_cp = conj.sequence[0];
                let c2_cp = conj.sequence[2];
                if matches!(
                    conj.sequence,
                    [0x0915, 0x094D, 0x0937] | [0x091C, 0x094D, 0x091E]
                ) {
                    deva_akhn_rules.push(GsubLigatureRule {
                        inputs: inputs.clone(),
                        output: out_gid,
                    });
                }
                if c2_cp == 0x0930 {
                    // dev2 Indic shaper converts [virama, ra] -> deva_rakar in blwf before vatu.
                    deva_vatu_rules.push(GsubLigatureRule {
                        inputs: vec![inputs[0], rakar_gid],
                        output: out_gid,
                    });
                    deva_vatu_rules.push(GsubLigatureRule {
                        inputs,
                        output: out_gid,
                    });
                } else {
                    deva_cjct_rules.push(GsubLigatureRule {
                        inputs: inputs.clone(),
                        output: out_gid,
                    });
                    if let Some(&half_gid) = half_by_cp.get(&c1_cp) {
                        deva_cjct_rules.push(GsubLigatureRule {
                            inputs: vec![half_gid, inputs[2]],
                            output: out_gid,
                        });
                    }
                }
            }
        }
        for &(cp, x, y) in DEVA_ABOVE_MARKS {
            if let Some(&gid) = cp_to_gid.get(&cp) {
                mark_anchors.push(MarkAnchorSpec {
                    gid,
                    class: 0,
                    x,
                    y,
                });
            }
        }
        for &(cp, x, y) in DEVA_BELOW_MARKS {
            if let Some(&gid) = cp_to_gid.get(&cp) {
                mark_anchors.push(MarkAnchorSpec {
                    gid,
                    class: 1,
                    x,
                    y,
                });
            }
        }
        for cp in (0x0905u32..=0x0939)
            .chain(0x0958u32..=0x095F)
            .chain(std::iter::once(0x0972))
        {
            if let Some(&gid) = cp_to_gid.get(&cp) {
                let adv = glyphs[usize::from(gid)].advance;
                let cx = (adv / 2) as i16;
                base_anchors.push(BaseAnchorSpec {
                    gid,
                    anchors: [Some((cx, 1220)), Some((cx, 80))],
                });
            }
        }
        for (gid, adv) in conj_gids {
            let cx = (adv / 2) as i16;
            base_anchors.push(BaseAnchorSpec {
                gid,
                anchors: [Some((cx, 1220)), Some((cx, 80))],
            });
        }

        // Pre-base matra ि (`pres` ChainContextSubstFormat3) widens over half-forms and halant clusters.
        let matra_i_wide_gid = glyphs.len() as u16;
        gdef_classes.push((matra_i_wide_gid, 1)); // Base
        glyphs.push(build_devanagari_matra_i_wide(
            spec.weight,
            spec.style,
            spec.metric_mode,
        ));
        if let Some(&matra_i_gid) = cp_to_gid.get(&0x093F) {
            let mut half_gids: Vec<u16> = half_by_cp.values().copied().collect();
            half_gids.sort_unstable();
            half_gids.dedup();
            if !half_gids.is_empty() {
                deva_pres_rules.push(GsubChainRule {
                    input_gid: matra_i_gid,
                    replacement_gid: matra_i_wide_gid,
                    lookahead_sets: vec![half_gids],
                });
            }
            if let Some(&virama_gid) = cp_to_gid.get(&0x094D) {
                let mut cons_gids: Vec<u16> = (0x0915u32..=0x0939)
                    .chain(0x0958u32..=0x095F)
                    .filter_map(|cp| cp_to_gid.get(&cp).copied())
                    .collect();
                cons_gids.sort_unstable();
                cons_gids.dedup();
                if !cons_gids.is_empty() {
                    deva_pres_rules.push(GsubChainRule {
                        input_gid: matra_i_gid,
                        replacement_gid: matra_i_wide_gid,
                        lookahead_sets: vec![cons_gids, vec![virama_gid]],
                    });
                }
            }
        }

        // GPOS Lookup Type 6 (`mkmk`) mark-to-mark stacking above Shirorekha.
        for (cp, x, y) in [(0x0902u32, -580i16, 1220i16), (0x0901, -580, 1220)] {
            if let Some(&gid) = cp_to_gid.get(&cp) {
                mkmk_mark1.push(MarkMarkAnchorSpec { gid, x, y });
            }
        }
        mkmk_mark1.push(MarkMarkAnchorSpec {
            gid: repha_gid,
            x: DEVA_REPHA_ANCHOR.0,
            y: DEVA_REPHA_ANCHOR.1,
        });
        for &(cp, x, y) in DEVA_MKMK_MARK2_ANCHORS {
            if let Some(&gid) = cp_to_gid.get(&cp) {
                mkmk_mark2.push(MarkMarkAnchorSpec { gid, x, y });
            }
        }
        mkmk_mark2.push(MarkMarkAnchorSpec {
            gid: repha_gid,
            x: DEVA_REPHA_MKMK_MARK2.0,
            y: DEVA_REPHA_MKMK_MARK2.1,
        });
    }

    let mut kern_pairs = Vec::new();
    if spec.include_kern && spec.include_latin {
        for &(l, r, val) in LATIN_KERN_PAIRS {
            if let (Some(&lg), Some(&rg)) = (cp_to_gid.get(&(l as u32)), cp_to_gid.get(&(r as u32)))
            {
                kern_pairs.push(KernPair {
                    left: lg,
                    right: rg,
                    value: val,
                });
            }
        }
    }

    let subfamily = spec.style.subfamily(spec.weight);
    let file_suffix = spec.style.file_suffix(spec.weight);
    let full_name = format!("{} {subfamily}", spec.family);
    let ps_name = format!("{}-{file_suffix}", spec.family.replace(' ', ""));
    let version = env!("CARGO_PKG_VERSION");

    let meta = FontMetadata {
        family: spec.family.to_owned(),
        subfamily: subfamily.to_owned(),
        full_name: full_name.clone(),
        postscript_name: ps_name.clone(),
        unique_id: format!("{version};SRX ;{ps_name}"),
        version_str: format!("Version {version}"),
        weight_class: spec.weight.os2_weight_class(),
        is_italic: spec.style.is_italic(),
        is_fixed_pitch: spec.is_fixed_pitch,
        panose_proportion: spec.panose_proportion,
        copyright: "Copyright (c) 2026 Sarvex Jatasra and Sharbh Contributors".to_owned(),
        manufacturer: "Sharbh".to_owned(),
        designer: "Sarvex Jatasra".to_owned(),
        description:
            "Clean-room pure-Rust Apache-2.0 Nerd Font suite with Sharbh Trinity PUA glyphs."
                .to_owned(),
        vendor_url: "https://github.com/SharbhDev/sharbh".to_owned(),
        license_desc: "Apache-2.0 License".to_owned(),
        license_url: "https://www.apache.org/licenses/LICENSE-2.0".to_owned(),
    };

    let bytes = build_ttf_full(
        &meta,
        &glyphs,
        GsubTables {
            coding: &lig_rules,
            deva_akhn: &deva_akhn_rules,
            deva_rphf: &deva_rphf_rules,
            deva_blwf: &deva_blwf_rules,
            deva_half: &deva_half_rules,
            deva_vatu: &deva_vatu_rules,
            deva_cjct: &deva_cjct_rules,
            deva_pres: &deva_pres_rules,
        },
        &kern_pairs,
        &mark_anchors,
        &base_anchors,
        &mkmk_mark1,
        &mkmk_mark2,
        &gdef_classes,
    )?;
    let audit = verify_ttf(&bytes, true)?;

    if audit.sharbh_pua_present != 55 {
        return Err(format!(
            "{}: expected 55 Sharbh PUA glyphs, found {}",
            spec.filename, audit.sharbh_pua_present
        ));
    }
    if audit.pua_total_present < 500 {
        return Err(format!(
            "{}: expected >= 500 total PUA glyphs, found {}",
            spec.filename, audit.pua_total_present
        ));
    }
    if audit.is_fixed_pitch != spec.is_fixed_pitch {
        return Err(format!(
            "{}: post.isFixedPitch mismatch (got {}, expected {})",
            spec.filename, audit.is_fixed_pitch, spec.is_fixed_pitch
        ));
    }
    if audit.is_italic != spec.style.is_italic() {
        return Err(format!(
            "{}: head.macStyle italic mismatch (got {}, expected {})",
            spec.filename,
            audit.is_italic,
            spec.style.is_italic()
        ));
    }
    if !audit.has_gdef || audit.gdef_base_count == 0 {
        return Err(format!(
            "{}: expected GDEF table with base glyphs",
            spec.filename
        ));
    }
    if spec.include_latin {
        if audit.gdef_ligature_count < 31 || audit.gdef_mark_count < 13 {
            return Err(format!(
                "{}: unexpected GDEF counts (ligatures={}, marks={})",
                spec.filename, audit.gdef_ligature_count, audit.gdef_mark_count
            ));
        }
        if audit.hinted_glyph_count < 250 {
            return Err(format!(
                "{}: expected >= 250 per-glyph hinted glyphs, found {}",
                spec.filename, audit.hinted_glyph_count
            ));
        }
        if !audit.has_gsub
            || !audit.gsub_scripts.iter().any(|s| s == "dev2")
            || !audit.gsub_scripts.iter().any(|s| s == "deva")
        {
            return Err(format!(
                "{}: expected Devanagari GSUB scripts (dev2, deva), found {:?}",
                spec.filename, audit.gsub_scripts
            ));
        }
        for req_feat in ["akhn", "blwf", "cjct", "half", "pres", "rphf", "vatu"] {
            if !audit.gsub_features.iter().any(|f| f == req_feat) {
                return Err(format!(
                    "{}: missing Devanagari GSUB feature `{req_feat}` in {:?}",
                    spec.filename, audit.gsub_features
                ));
            }
        }
        let expected_min_gsub = if spec.include_ligatures { 9 } else { 8 };
        if audit.gsub_lookup_count < expected_min_gsub {
            return Err(format!(
                "{}: expected >= {expected_min_gsub} GSUB lookups, found {}",
                spec.filename, audit.gsub_lookup_count
            ));
        }
        if !audit.has_gpos
            || !audit.gpos_features.iter().any(|f| f == "mark")
            || !audit.gpos_features.iter().any(|f| f == "mkmk")
        {
            return Err(format!(
                "{}: expected GPOS mark + mkmk positioning tables, found {:?}",
                spec.filename, audit.gpos_features
            ));
        }
        let expected_min_gpos = if spec.include_kern { 3 } else { 2 };
        if audit.gpos_lookup_count < expected_min_gpos {
            return Err(format!(
                "{}: expected >= {expected_min_gpos} GPOS lookups, found {}",
                spec.filename, audit.gpos_lookup_count
            ));
        }
    }
    if spec.include_ligatures
        && (audit.gsub_lookup_count < 9 || !audit.gsub_scripts.iter().any(|s| s == "latn"))
    {
        return Err(format!(
            "{}: expected coding + Devanagari GSUB lookups (>= 9, latn), found {} ({:?})",
            spec.filename, audit.gsub_lookup_count, audit.gsub_scripts
        ));
    }
    if spec.include_kern
        && (audit.gpos_lookup_count < 3 || !audit.gpos_features.iter().any(|f| f == "kern"))
    {
        return Err(format!(
            "{}: expected GPOS kern + mark + mkmk lookups (>= 3), found {} ({:?})",
            spec.filename, audit.gpos_lookup_count, audit.gpos_features
        ));
    }
    if !audit.has_hinting {
        return Err(format!(
            "{}: expected TrueType hinting tables (gasp, cvt , fpgm, prep)",
            spec.filename
        ));
    }
    if spec.include_latin {
        if audit.latin_ext_present < 120 {
            return Err(format!(
                "{}: expected >= 120 Extended Latin glyphs, found {}",
                spec.filename, audit.latin_ext_present
            ));
        }
        if audit.greek_math_present < 80 {
            return Err(format!(
                "{}: expected >= 80 Greek/Math glyphs, found {}",
                spec.filename, audit.greek_math_present
            ));
        }
        if audit.devanagari_present < 85 {
            return Err(format!(
                "{}: expected >= 85 Devanagari glyphs, found {}",
                spec.filename, audit.devanagari_present
            ));
        }
    }
    if spec.include_kern && audit.kern_pair_count == 0 {
        return Err(format!("{}: expected kern pairs table", spec.filename));
    }

    Ok(BuiltVariant { spec, bytes, audit })
}

/// Builds and verifies all 14 canonical Sharbh Nerd Font binaries.
///
/// # Errors
/// Returns the first build or verification error encountered.
pub fn build_all_variants() -> Result<Vec<BuiltVariant>, String> {
    let mut out = Vec::with_capacity(FONT_VARIANTS.len());
    for &spec in FONT_VARIANTS {
        out.push(build_variant(spec)?);
    }
    Ok(out)
}

/// Renders deterministic TOML manifest for `brand/fonts/sharbh/MANIFEST.toml`.
#[must_use]
pub fn render_manifest_toml(variants: &[BuiltVariant]) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Sharbh clean-room Apache-2.0 Nerd Font build manifest."
    );
    let _ = writeln!(
        out,
        "# Generated deterministically by `cargo xtask font sync-manifest`."
    );
    let _ = writeln!(
        out,
        "# Font binaries are emitted into gitignored `dist/fonts/`."
    );
    let _ = writeln!(out, "schema_version = 1");
    let _ = writeln!(out, "version = \"{version}\"");
    let _ = writeln!(out, "spdx = \"Apache-2.0\"");
    let _ = writeln!(out, "generator = \"crates/srx-font\"");
    let _ = writeln!(out, "sharbh_pua_range = \"U+E900..=U+E936\"");
    let _ = writeln!(out, "variant_count = {}", variants.len());

    for v in variants {
        let _ = writeln!(out);
        let _ = writeln!(out, "[[fonts]]");
        let _ = writeln!(out, "file = \"{}\"", v.spec.filename);
        let _ = writeln!(out, "family = \"{}\"", v.spec.family);
        let _ = writeln!(out, "weight = {}", v.spec.weight.os2_weight_class());
        let _ = writeln!(out, "italic = {}", v.audit.is_italic);
        let _ = writeln!(
            out,
            "subfamily = \"{}\"",
            v.spec.style.subfamily(v.spec.weight)
        );
        let _ = writeln!(out, "fixed_pitch = {}", v.audit.is_fixed_pitch);
        let _ = writeln!(out, "hinted_glyphs = {}", v.audit.hinted_glyph_count);
        let _ = writeln!(out, "has_gdef = {}", v.audit.has_gdef);
        let _ = writeln!(out, "gdef_marks = {}", v.audit.gdef_mark_count);
        let _ = writeln!(out, "has_gsub = {}", v.audit.has_gsub);
        let _ = writeln!(out, "gsub_lookups = {}", v.audit.gsub_lookup_count);
        let _ = writeln!(out, "has_gpos = {}", v.audit.has_gpos);
        let _ = writeln!(out, "gpos_lookups = {}", v.audit.gpos_lookup_count);
        let _ = writeln!(out, "has_kern = {}", v.audit.has_kern);
        let _ = writeln!(out, "kern_pairs = {}", v.audit.kern_pair_count);
        let _ = writeln!(out, "spdx = \"Apache-2.0\"");
        let _ = writeln!(out, "bytes = {}", v.audit.byte_len);
        let _ = writeln!(out, "glyphs = {}", v.audit.glyph_count);
        let _ = writeln!(out, "codepoints = {}", v.audit.codepoint_count);
        let _ = writeln!(out, "pua_total = {}", v.audit.pua_total_present);
        let _ = writeln!(out, "sharbh_pua = {}", v.audit.sharbh_pua_present);
        let _ = writeln!(out, "astral_pua = {}", v.audit.astral_pua_present);
        let _ = writeln!(out, "powerline = {}", v.audit.powerline_present);
        let _ = writeln!(out, "pomicons = {}", v.audit.pomicons_present);
        let _ = writeln!(out, "weather = {}", v.audit.weather_present);
        let _ = writeln!(out, "font_logos = {}", v.audit.font_logos_present);
        let _ = writeln!(out, "box_drawing = {}", v.audit.box_drawing_present);
        let _ = writeln!(out, "sha256 = \"{}\"", v.audit.sha256);
    }
    out
}

const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_manifest_token(raw: &str) -> String {
    let mut out = String::new();
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= 64 {
            out.push_str("...");
            break;
        }
        if ch.is_control() || is_invisible_format(ch) {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_toml_quoted_str(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') {
        return None;
    }
    Some(inner)
}

/// Parses `(file -> sha256)` entries from `brand/fonts/sharbh/MANIFEST.toml`.
///
/// # Errors
/// Returns an error if the manifest fails basic validation or contains `OFL`.
pub fn parse_manifest_hashes(text: &str) -> Result<BTreeMap<String, String>, String> {
    let upper = text.to_ascii_uppercase();
    if upper.contains("OFL") || upper.contains("OPEN FONT LICENSE") {
        return Err("Manifest references forbidden OFL license.".to_owned());
    }
    let mut map = BTreeMap::new();
    let mut in_fonts_section = false;
    let mut cur_file: Option<String> = None;
    let mut cur_sha: Option<String> = None;
    let flush = |f: &mut Option<String>,
                 s: &mut Option<String>,
                 out: &mut BTreeMap<String, String>|
     -> Result<(), String> {
        match (f.take(), s.take()) {
            (None, None) => Ok(()),
            (Some(file), Some(sha)) => {
                if file.is_empty()
                    || file == "."
                    || file.len() > 128
                    || file.trim().len() != file.len()
                    || file.contains('/')
                    || file.contains('\\')
                    || file.contains("..")
                    || file.contains('\0')
                    || file
                        .chars()
                        .any(|c| c.is_control() || is_invisible_format(c))
                {
                    return Err(format!(
                        "Manifest contains invalid font filename `{}`.",
                        sanitize_manifest_token(&file)
                    ));
                }
                if sha.len() != 64
                    || !sha.bytes().all(|b| b.is_ascii_hexdigit())
                    || sha.bytes().all(|b| b == b'0')
                {
                    return Err(format!(
                        "Manifest contains invalid sha256 for `{}`.",
                        sanitize_manifest_token(&file)
                    ));
                }
                if out.insert(file.clone(), sha).is_some() {
                    return Err(format!(
                        "Manifest contains duplicate entry for `{}`.",
                        sanitize_manifest_token(&file)
                    ));
                }
                Ok(())
            }
            (Some(file), None) => Err(format!(
                "Manifest entry `{}` is missing sha256.",
                sanitize_manifest_token(&file)
            )),
            (None, Some(_)) => Err("Manifest entry is missing file field.".to_owned()),
        }
    };
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line == "[[fonts]]" {
            flush(&mut cur_file, &mut cur_sha, &mut map)?;
            in_fonts_section = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut cur_file, &mut cur_sha, &mut map)?;
            in_fonts_section = false;
            continue;
        }
        if !in_fonts_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if key == "file" {
                if cur_file.is_some() {
                    return Err("Manifest entry contains duplicate `file` field.".to_owned());
                }
                let val = parse_toml_quoted_str(v.trim())
                    .ok_or_else(|| "Manifest contains malformed quoted `file` field.".to_owned())?;
                cur_file = Some(val.to_owned());
            } else if key == "sha256" {
                if cur_sha.is_some() {
                    return Err("Manifest entry contains duplicate `sha256` field.".to_owned());
                }
                let val = parse_toml_quoted_str(v.trim()).ok_or_else(|| {
                    "Manifest contains malformed quoted `sha256` field.".to_owned()
                })?;
                cur_sha = Some(val.to_owned());
            }
        }
    }
    flush(&mut cur_file, &mut cur_sha, &mut map)?;
    Ok(map)
}

/// Webfont `unicode-range` slice selector for zero-dependency SFNT subsetting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebSubsetSlice {
    Latin,
    Scripts,
    Symbols,
}

impl WebSubsetSlice {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::Scripts => "scripts",
            Self::Symbols => "symbols",
        }
    }

    #[must_use]
    pub const fn unicode_range(self) -> &'static str {
        match self {
            Self::Latin => {
                "U+0020-007E, U+00A0, U+00B0-00B7, U+00D7, U+00F7, U+2013-2026, U+2190-2195, U+2500-259F, U+2610-27F3"
            }
            Self::Scripts => {
                "U+00A1-017F, U+0391-03C9, U+0900-097F, U+1E00-1EFF, U+20AC, U+2102, U+2115, U+211A, U+211D, U+2124, U+2200-22FF"
            }
            Self::Symbols => "U+23FB-23FE, U+2B58, U+E000-F8FF, U+F0000-FFFFF",
        }
    }
}

/// Specification for one deterministic webfont SFNT subset emitted by `srx-font web-subset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSubsetSpec {
    pub variant_filename: &'static str,
    pub slice: WebSubsetSlice,
    pub filename: &'static str,
}

/// Canonical 19 webfont slices for `sharbh.dev` and `gh-pages` (`unicode-range` split).
pub const WEB_SUBSET_SPECS: &[WebSubsetSpec] = &[
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-Regular.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhNerdFont-Regular-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-Regular.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhNerdFont-Regular-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-Bold.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhNerdFont-Bold-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-Bold.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhNerdFont-Bold-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-Italic.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhNerdFont-Italic-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-Italic.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhNerdFont-Italic-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-BoldItalic.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhNerdFont-BoldItalic-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhNerdFont-BoldItalic.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhNerdFont-BoldItalic-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-Regular.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhMonoNerdFont-Regular-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-Regular.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhMonoNerdFont-Regular-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-Bold.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhMonoNerdFont-Bold-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-Bold.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhMonoNerdFont-Bold-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-Italic.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhMonoNerdFont-Italic-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-Italic.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhMonoNerdFont-Italic-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-BoldItalic.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhMonoNerdFont-BoldItalic-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFont-BoldItalic.ttf",
        slice: WebSubsetSlice::Scripts,
        filename: "SharbhMonoNerdFont-BoldItalic-scripts.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhMonoNerdFontMono-Regular.ttf",
        slice: WebSubsetSlice::Latin,
        filename: "SharbhMonoNerdFontMono-Regular-latin.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhSymbolsNerdFont-Regular.ttf",
        slice: WebSubsetSlice::Symbols,
        filename: "SharbhSymbolsNerdFont-Regular-symbols.ttf",
    },
    WebSubsetSpec {
        variant_filename: "SharbhSymbolsNerdFontMono-Regular.ttf",
        slice: WebSubsetSlice::Symbols,
        filename: "SharbhSymbolsNerdFontMono-Regular-symbols.ttf",
    },
];

/// Compiled and verified webfont subset artifact.
#[derive(Debug, Clone)]
pub struct BuiltWebSubset {
    pub spec: WebSubsetSpec,
    pub variant: FontVariantSpec,
    pub bytes: Vec<u8>,
    pub audit: FontAuditReport,
}

/// Builds and independently verifies one compact SFNT webfont slice.
///
/// # Errors
/// Returns an error if the parent variant is unknown or SFNT verification fails.
pub fn build_web_subset(sub: WebSubsetSpec) -> Result<BuiltWebSubset, String> {
    let variant = *FONT_VARIANTS
        .iter()
        .find(|v| v.filename == sub.variant_filename)
        .ok_or_else(|| format!("Unknown parent font variant `{}`.", sub.variant_filename))?;

    let mut glyphs: Vec<GeneratedGlyph> = vec![build_notdef(variant.weight)];
    let mut cp_to_gid: BTreeMap<u32, u16> = BTreeMap::new();
    let mut gdef_classes: Vec<(u16, u16)> = vec![(0, 1)];
    let push_base_or_mark = |g: GeneratedGlyph,
                             glyphs: &mut Vec<GeneratedGlyph>,
                             cp_to_gid: &mut BTreeMap<u32, u16>,
                             gdef_classes: &mut Vec<(u16, u16)>| {
        let gid = glyphs.len() as u16;
        let cls = if g.advance == 0 && !g.outline.contours.is_empty() {
            3u16
        } else {
            1u16
        };
        for &cp in &g.codepoints {
            cp_to_gid.entry(cp).or_insert(gid);
        }
        gdef_classes.push((gid, cls));
        glyphs.push(g);
    };

    let mut lig_rules = Vec::new();
    let mut deva_akhn_rules = Vec::new();
    let mut deva_rphf_rules = Vec::new();
    let mut deva_blwf_rules = Vec::new();
    let mut deva_half_rules = Vec::new();
    let mut deva_vatu_rules = Vec::new();
    let mut deva_cjct_rules = Vec::new();
    let mut deva_pres_rules: Vec<GsubChainRule> = Vec::new();
    let mut mark_anchors: Vec<MarkAnchorSpec> = Vec::new();
    let mut base_anchors: Vec<BaseAnchorSpec> = Vec::new();
    let mut mkmk_mark1: Vec<MarkMarkAnchorSpec> = Vec::new();
    let mut mkmk_mark2: Vec<MarkMarkAnchorSpec> = Vec::new();
    let mut kern_pairs = Vec::new();

    match sub.slice {
        WebSubsetSlice::Latin => {
            for g in build_latin_and_symbols(variant.weight, variant.style, variant.metric_mode) {
                push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
            }
            if variant.include_ligatures {
                for lig in build_coding_ligatures(variant.weight, variant.style) {
                    let mut inputs = Vec::with_capacity(lig.sequence.len());
                    let mut ok = true;
                    for ch in lig.sequence.chars() {
                        if let Some(&gid) = cp_to_gid.get(&(ch as u32)) {
                            inputs.push(gid);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok && inputs.len() >= 2 {
                        let out_gid = glyphs.len() as u16;
                        gdef_classes.push((out_gid, 2));
                        glyphs.push(lig.glyph);
                        lig_rules.push(GsubLigatureRule {
                            inputs,
                            output: out_gid,
                        });
                    }
                }
            }
            if variant.include_kern {
                for &(l, r, val) in LATIN_KERN_PAIRS {
                    if let (Some(&lg), Some(&rg)) =
                        (cp_to_gid.get(&(l as u32)), cp_to_gid.get(&(r as u32)))
                    {
                        kern_pairs.push(KernPair {
                            left: lg,
                            right: rg,
                            value: val,
                        });
                    }
                }
            }
        }
        WebSubsetSlice::Scripts => {
            for g in build_extended_scripts(variant.weight, variant.style, variant.metric_mode) {
                push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
            }
            for g in build_devanagari(variant.weight, variant.style, variant.metric_mode) {
                push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
            }
            let repha_gid = glyphs.len() as u16;
            gdef_classes.push((repha_gid, 3));
            glyphs.push(build_devanagari_repha_mark(variant.weight, variant.style));
            mark_anchors.push(MarkAnchorSpec {
                gid: repha_gid,
                class: 0,
                x: DEVA_REPHA_ANCHOR.0,
                y: DEVA_REPHA_ANCHOR.1,
            });
            let rakar_gid = glyphs.len() as u16;
            gdef_classes.push((rakar_gid, 3));
            glyphs.push(build_devanagari_rakar_mark(variant.weight, variant.style));
            mark_anchors.push(MarkAnchorSpec {
                gid: rakar_gid,
                class: 1,
                x: DEVA_RAKAR_ANCHOR.0,
                y: DEVA_RAKAR_ANCHOR.1,
            });
            if let (Some(&ra_gid), Some(&virama_gid)) =
                (cp_to_gid.get(&0x0930), cp_to_gid.get(&0x094D))
            {
                deva_rphf_rules.push(GsubLigatureRule {
                    inputs: vec![ra_gid, virama_gid],
                    output: repha_gid,
                });
                deva_blwf_rules.push(GsubLigatureRule {
                    inputs: vec![virama_gid, ra_gid],
                    output: rakar_gid,
                });
            }
            let mut half_by_cp: BTreeMap<u32, u16> = BTreeMap::new();
            for half in
                build_devanagari_half_forms(variant.weight, variant.style, variant.metric_mode)
            {
                let mut inputs = Vec::with_capacity(half.sequence.len());
                let mut ok = true;
                for &cp in half.sequence {
                    if let Some(&gid) = cp_to_gid.get(&cp) {
                        inputs.push(gid);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && inputs.len() >= 2 {
                    let out_gid = glyphs.len() as u16;
                    gdef_classes.push((out_gid, 2));
                    glyphs.push(half.glyph);
                    if let Some(&c_cp) = half.sequence.first() {
                        half_by_cp.insert(c_cp, out_gid);
                    }
                    deva_half_rules.push(GsubLigatureRule {
                        inputs,
                        output: out_gid,
                    });
                }
            }
            let mut conj_gids: Vec<(u16, u16)> = Vec::new();
            let all_conjuncts =
                build_devanagari_conjuncts(variant.weight, variant.style, variant.metric_mode)
                    .into_iter()
                    .chain(build_devanagari_rakar_forms(
                        variant.weight,
                        variant.style,
                        variant.metric_mode,
                    ));
            for conj in all_conjuncts {
                let mut inputs = Vec::with_capacity(conj.sequence.len());
                let mut ok = true;
                for &cp in conj.sequence {
                    if let Some(&gid) = cp_to_gid.get(&cp) {
                        inputs.push(gid);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && inputs.len() == 3 {
                    let out_gid = glyphs.len() as u16;
                    let adv = conj.glyph.advance;
                    gdef_classes.push((out_gid, 2));
                    glyphs.push(conj.glyph);
                    conj_gids.push((out_gid, adv));
                    let c1_cp = conj.sequence[0];
                    let c2_cp = conj.sequence[2];
                    if matches!(
                        conj.sequence,
                        [0x0915, 0x094D, 0x0937] | [0x091C, 0x094D, 0x091E]
                    ) {
                        deva_akhn_rules.push(GsubLigatureRule {
                            inputs: inputs.clone(),
                            output: out_gid,
                        });
                    }
                    if c2_cp == 0x0930 {
                        deva_vatu_rules.push(GsubLigatureRule {
                            inputs: vec![inputs[0], rakar_gid],
                            output: out_gid,
                        });
                        deva_vatu_rules.push(GsubLigatureRule {
                            inputs,
                            output: out_gid,
                        });
                    } else {
                        deva_cjct_rules.push(GsubLigatureRule {
                            inputs: inputs.clone(),
                            output: out_gid,
                        });
                        if let Some(&half_gid) = half_by_cp.get(&c1_cp) {
                            deva_cjct_rules.push(GsubLigatureRule {
                                inputs: vec![half_gid, inputs[2]],
                                output: out_gid,
                            });
                        }
                    }
                }
            }
            for &(cp, x, y) in DEVA_ABOVE_MARKS {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    mark_anchors.push(MarkAnchorSpec {
                        gid,
                        class: 0,
                        x,
                        y,
                    });
                }
            }
            for &(cp, x, y) in DEVA_BELOW_MARKS {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    mark_anchors.push(MarkAnchorSpec {
                        gid,
                        class: 1,
                        x,
                        y,
                    });
                }
            }
            for cp in (0x0905u32..=0x0939)
                .chain(0x0958u32..=0x095F)
                .chain(std::iter::once(0x0972))
            {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    let adv = glyphs[usize::from(gid)].advance;
                    let cx = (adv / 2) as i16;
                    base_anchors.push(BaseAnchorSpec {
                        gid,
                        anchors: [Some((cx, 1220)), Some((cx, 80))],
                    });
                }
            }
            for (gid, adv) in conj_gids {
                let cx = (adv / 2) as i16;
                base_anchors.push(BaseAnchorSpec {
                    gid,
                    anchors: [Some((cx, 1220)), Some((cx, 80))],
                });
            }
            let matra_i_wide_gid = glyphs.len() as u16;
            gdef_classes.push((matra_i_wide_gid, 1));
            glyphs.push(build_devanagari_matra_i_wide(
                variant.weight,
                variant.style,
                variant.metric_mode,
            ));
            if let Some(&matra_i_gid) = cp_to_gid.get(&0x093F) {
                let mut half_gids: Vec<u16> = half_by_cp.values().copied().collect();
                half_gids.sort_unstable();
                half_gids.dedup();
                if !half_gids.is_empty() {
                    deva_pres_rules.push(GsubChainRule {
                        input_gid: matra_i_gid,
                        replacement_gid: matra_i_wide_gid,
                        lookahead_sets: vec![half_gids],
                    });
                }
                if let Some(&virama_gid) = cp_to_gid.get(&0x094D) {
                    let mut cons_gids: Vec<u16> = (0x0915u32..=0x0939)
                        .chain(0x0958u32..=0x095F)
                        .filter_map(|cp| cp_to_gid.get(&cp).copied())
                        .collect();
                    cons_gids.sort_unstable();
                    cons_gids.dedup();
                    if !cons_gids.is_empty() {
                        deva_pres_rules.push(GsubChainRule {
                            input_gid: matra_i_gid,
                            replacement_gid: matra_i_wide_gid,
                            lookahead_sets: vec![cons_gids, vec![virama_gid]],
                        });
                    }
                }
            }
            for (cp, x, y) in [(0x0902u32, -580i16, 1220i16), (0x0901, -580, 1220)] {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    mkmk_mark1.push(MarkMarkAnchorSpec { gid, x, y });
                }
            }
            mkmk_mark1.push(MarkMarkAnchorSpec {
                gid: repha_gid,
                x: DEVA_REPHA_ANCHOR.0,
                y: DEVA_REPHA_ANCHOR.1,
            });
            for &(cp, x, y) in DEVA_MKMK_MARK2_ANCHORS {
                if let Some(&gid) = cp_to_gid.get(&cp) {
                    mkmk_mark2.push(MarkMarkAnchorSpec { gid, x, y });
                }
            }
            mkmk_mark2.push(MarkMarkAnchorSpec {
                gid: repha_gid,
                x: DEVA_REPHA_MKMK_MARK2.0,
                y: DEVA_REPHA_MKMK_MARK2.1,
            });
        }
        WebSubsetSlice::Symbols => {
            for g in build_nerd_font_glyphs(variant.weight, variant.icon_mode) {
                push_base_or_mark(g, &mut glyphs, &mut cp_to_gid, &mut gdef_classes);
            }
        }
    }

    let subfamily = variant.style.subfamily(variant.weight);
    let file_suffix = variant.style.file_suffix(variant.weight);
    let full_name = format!("{} {subfamily}", variant.family);
    let ps_name = format!(
        "{}-{file_suffix}-{}",
        variant.family.replace(' ', ""),
        sub.slice.slug()
    );
    let version = env!("CARGO_PKG_VERSION");

    let meta = FontMetadata {
        family: variant.family.to_owned(),
        subfamily: subfamily.to_owned(),
        full_name,
        postscript_name: ps_name.clone(),
        unique_id: format!("{version};SRX ;{ps_name}"),
        version_str: format!("Version {version}"),
        weight_class: variant.weight.os2_weight_class(),
        is_italic: variant.style.is_italic(),
        is_fixed_pitch: variant.is_fixed_pitch,
        panose_proportion: variant.panose_proportion,
        copyright: "Copyright (c) 2026 Sarvex Jatasra and Sharbh Contributors".to_owned(),
        manufacturer: "Sharbh".to_owned(),
        designer: "Sarvex Jatasra".to_owned(),
        description:
            "Clean-room pure-Rust Apache-2.0 Nerd Font web subset with Sharbh Trinity glyphs."
                .to_owned(),
        vendor_url: "https://github.com/SharbhDev/sharbh".to_owned(),
        license_desc: "Apache-2.0 License".to_owned(),
        license_url: "https://www.apache.org/licenses/LICENSE-2.0".to_owned(),
    };

    let bytes = build_ttf_full(
        &meta,
        &glyphs,
        GsubTables {
            coding: &lig_rules,
            deva_akhn: &deva_akhn_rules,
            deva_rphf: &deva_rphf_rules,
            deva_blwf: &deva_blwf_rules,
            deva_half: &deva_half_rules,
            deva_vatu: &deva_vatu_rules,
            deva_cjct: &deva_cjct_rules,
            deva_pres: &deva_pres_rules,
        },
        &kern_pairs,
        &mark_anchors,
        &base_anchors,
        &mkmk_mark1,
        &mkmk_mark2,
        &gdef_classes,
    )?;
    let audit = verify_ttf(&bytes, true)?;
    Ok(BuiltWebSubset {
        spec: sub,
        variant,
        bytes,
        audit,
    })
}

/// Builds and verifies all 19 canonical webfont SFNT slices.
///
/// # Errors
/// Returns the first build or verification error encountered.
pub fn build_all_web_subsets() -> Result<Vec<BuiltWebSubset>, String> {
    let mut out = Vec::with_capacity(WEB_SUBSET_SPECS.len());
    for &sub in WEB_SUBSET_SPECS {
        out.push(build_web_subset(sub)?);
    }
    Ok(out)
}

/// Renders deterministic `web-manifest.toml` consumed by `srx-site --fonts-dir`.
#[must_use]
pub fn render_web_manifest_toml(subsets: &[BuiltWebSubset]) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Sharbh clean-room Apache-2.0 webfont subset manifest."
    );
    let _ = writeln!(
        out,
        "# Generated deterministically by `cargo xtask font web-subset`."
    );
    let _ = writeln!(out, "schema_version = 1");
    let _ = writeln!(out, "version = \"{version}\"");
    let _ = writeln!(out, "spdx = \"Apache-2.0\"");
    let _ = writeln!(out, "subset_count = {}", subsets.len());

    for s in subsets {
        let style = if s.variant.style.is_italic() {
            "italic"
        } else {
            "normal"
        };
        let _ = writeln!(out);
        let _ = writeln!(out, "[[subset]]");
        let _ = writeln!(out, "filename = \"{}\"", s.spec.filename);
        let _ = writeln!(out, "family = \"{}\"", s.variant.family);
        let _ = writeln!(out, "weight = {}", s.variant.weight.os2_weight_class());
        let _ = writeln!(out, "style = \"{style}\"");
        let _ = writeln!(out, "slice = \"{}\"", s.spec.slice.slug());
        let _ = writeln!(out, "unicode_range = \"{}\"", s.spec.slice.unicode_range());
        let _ = writeln!(out, "bytes = {}", s.audit.byte_len);
        let _ = writeln!(out, "glyphs = {}", s.audit.glyph_count);
        let _ = writeln!(out, "sha256 = \"{}\"", s.audit.sha256);
    }
    out
}

#[cfg(test)]
mod manifest_hardening_tests {
    use super::parse_manifest_hashes;

    #[test]
    fn rejects_duplicate_fields_malformed_quotes_and_non_font_sections() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);

        // Duplicate sha256 inside one [[fonts]] entry must fail instead of overwriting.
        let dup_sha =
            format!("[[fonts]]\nfile = \"A.ttf\"\nsha256 = \"{sha_a}\"\nsha256 = \"{sha_b}\"\n");
        assert!(parse_manifest_hashes(&dup_sha).is_err());

        // Duplicate file inside one [[fonts]] entry must fail instead of overwriting.
        let dup_file =
            format!("[[fonts]]\nfile = \"A.ttf\"\nfile = \"B.ttf\"\nsha256 = \"{sha_a}\"\n");
        assert!(parse_manifest_hashes(&dup_file).is_err());

        // Malformed / unquoted values must be rejected.
        let unquoted = format!("[[fonts]]\nfile = A.ttf\nsha256 = \"{sha_a}\"\n");
        assert!(parse_manifest_hashes(&unquoted).is_err());
        let unbalanced = format!("[[fonts]]\nfile = \"A.ttf\nsha256 = \"{sha_a}\"\n");
        assert!(parse_manifest_hashes(&unbalanced).is_err());

        // Entries outside [[fonts]] (top-level or [[subset]]) must not hijack font hashes.
        let mixed = format!(
            "file = \"Top.ttf\"\nsha256 = \"{sha_b}\"\n[[fonts]]\nfile = \"Real.ttf\"\nsha256 = \"{sha_a}\"\n[[subset]]\nfile = \"Sub.ttf\"\nsha256 = \"{sha_b}\"\n"
        );
        let Ok(parsed) = parse_manifest_hashes(&mixed) else {
            panic!("valid [[fonts]] block alongside [[subset]] must parse");
        };
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.get("Real.ttf"), Some(&sha_a));
    }

    #[test]
    fn rejects_invisible_format_and_sanitizes_invalid_filename_errors() {
        let sha_a = "a".repeat(64);
        let poisoned = format!(
            "[[fonts]]\nfile = \"Bad\x1b[31m\u{202E}\u{3164}.ttf\"\nsha256 = \"{sha_a}\"\n"
        );
        let Err(err) = parse_manifest_hashes(&poisoned) else {
            panic!("filename with ANSI/BiDi/Hangul filler must be rejected");
        };
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\u{202E}'));
        assert!(!err.contains('\u{3164}'));

        let padded = format!("[[fonts]]\nfile = \" Space.ttf \"\nsha256 = \"{sha_a}\"\n");
        assert!(parse_manifest_hashes(&padded).is_err());

        let dot = format!("[[fonts]]\nfile = \".\"\nsha256 = \"{sha_a}\"\n");
        assert!(parse_manifest_hashes(&dot).is_err());
    }
}
