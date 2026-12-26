use srx_font::latin::{FontStyle, FontWeight, build_latin_and_symbols, build_notdef};
use srx_font::sfnt::{
    FontMetadata, KernPair, build_ttf, parse_cmap_map, parse_sfnt_tables, read_u16, table_slice,
    verify_ttf,
};
use srx_font::{
    FONT_VARIANTS, GO_SIDECAR_FILES, GlyphMetricMode, MONO_ADVANCE, NERD_V3_COMPAT_SPECS,
    NORMAL_ICON_ADVANCE, SHARBH_PUA_END, SHARBH_PUA_SPECS, SHARBH_PUA_START, build_all_variants,
    build_devanagari, build_extended_scripts, parse_manifest_hashes, patch_go_suite,
    patch_ttf_pair, render_icon_preview_html, render_manifest_toml, render_specimen_html,
};
use std::collections::HashSet;

#[test]
fn pua_catalog_has_300_plus_unique_codepoints() {
    let mut seen = HashSet::new();
    for &(cp, name, _) in SHARBH_PUA_SPECS {
        assert!(seen.insert(cp), "duplicate Sharbh PUA U+{cp:04X} ({name})");
    }
    for &(cp, name, _) in NERD_V3_COMPAT_SPECS {
        assert!(seen.insert(cp), "duplicate compat PUA U+{cp:04X} ({name})");
    }
    assert!(
        seen.len() >= 450,
        "expected >= 450 unique PUA entries, got {}",
        seen.len()
    );
}

#[test]
fn builds_all_14_variants_deterministically_with_apache2_metadata() {
    let run1 = build_all_variants().unwrap_or_else(|e| panic!("build 1 failed: {e}"));
    let run2 = build_all_variants().unwrap_or_else(|e| panic!("build 2 failed: {e}"));
    assert_eq!(run1.len(), 14);
    assert_eq!(FONT_VARIANTS.len(), 14);

    for (a, b) in run1.iter().zip(run2.iter()) {
        assert_eq!(a.spec.filename, b.spec.filename);
        assert_eq!(
            a.audit.sha256, b.audit.sha256,
            "non-deterministic build for {}",
            a.spec.filename
        );
        assert_eq!(a.bytes, b.bytes);
        assert!(a.audit.checksum_valid);
        assert_eq!(a.audit.upem, 2048);
        assert_eq!(a.audit.sharbh_pua_present, 55);
        assert!(a.audit.pua_total_present >= 500);
        assert!(a.audit.astral_pua_present >= 70);
        assert!(a.audit.powerline_present >= 35);
        assert!(a.audit.pomicons_present == 11);
        assert!(a.audit.weather_present >= 20);
        assert!(a.audit.font_logos_present >= 20);
        assert_eq!(a.audit.is_italic, a.spec.style.is_italic());
        assert_eq!(a.audit.has_kern, a.spec.include_kern);
        assert!(
            a.audit.has_gasp,
            "missing gasp table on {}",
            a.spec.filename
        );
        assert!(
            !a.audit.has_hinting,
            "Stage 1 unhinted baseline must omit cvt/fpgm/prep on {}",
            a.spec.filename
        );
        assert_eq!(
            a.audit.hinted_glyph_count, 0,
            "Stage 1 unhinted baseline must emit 0 bytecode hints on {}",
            a.spec.filename
        );
        assert!(
            a.audit.table_tags.iter().any(|t| t == "gasp"),
            "missing table `gasp` on {}",
            a.spec.filename
        );
        if a.spec.include_latin {
            assert!(a.audit.has_gsub, "{}: missing GSUB", a.spec.filename);
            assert!(
                a.audit.gsub_scripts.iter().any(|s| s == "dev2")
                    && a.audit.gsub_scripts.iter().any(|s| s == "deva"),
                "{}: missing dev2/deva scripts in {:?}",
                a.spec.filename,
                a.audit.gsub_scripts
            );
            if a.spec.include_ligatures {
                assert_eq!(a.audit.gsub_lookup_count, 9);
                assert!(a.audit.gsub_scripts.iter().any(|s| s == "latn"));
            } else {
                assert_eq!(a.audit.gsub_lookup_count, 8);
                assert!(!a.audit.gsub_scripts.iter().any(|s| s == "latn"));
            }
            for req in ["akhn", "blwf", "cjct", "half", "pres", "rphf", "vatu"] {
                assert!(
                    a.audit.gsub_features.iter().any(|f| f == req),
                    "{}: missing GSUB feature {req} in {:?}",
                    a.spec.filename,
                    a.audit.gsub_features
                );
            }
            assert!(a.audit.has_gdef, "{}: missing GDEF", a.spec.filename);
            assert!(a.audit.gdef_ligature_count >= 31);
            assert!(a.audit.gdef_mark_count >= 13);
            assert!(a.audit.has_gpos, "{}: missing GPOS", a.spec.filename);
            assert!(a.audit.gpos_features.iter().any(|f| f == "mark"));
            assert!(a.audit.gpos_features.iter().any(|f| f == "mkmk"));
            if a.spec.include_kern {
                assert_eq!(a.audit.gpos_lookup_count, 3);
                assert!(a.audit.gpos_features.iter().any(|f| f == "kern"));
            } else {
                assert_eq!(a.audit.gpos_lookup_count, 2);
                assert!(!a.audit.gpos_features.iter().any(|f| f == "kern"));
            }
            assert!(
                a.audit.latin_ext_present >= 120,
                "{}: latin_ext_present={}",
                a.spec.filename,
                a.audit.latin_ext_present
            );
            assert!(
                a.audit.greek_math_present >= 80,
                "{}: greek_math_present={}",
                a.spec.filename,
                a.audit.greek_math_present
            );
            assert!(
                a.audit.devanagari_present >= 85,
                "{}: devanagari_present={}",
                a.spec.filename,
                a.audit.devanagari_present
            );
        } else {
            assert!(!a.audit.has_gsub);
            assert_eq!(a.audit.gsub_lookup_count, 0);
            assert!(!a.audit.has_gpos);
            assert_eq!(a.audit.gpos_lookup_count, 0);
        }
        assert!(
            a.audit
                .license_records
                .iter()
                .any(|(_, id, txt)| *id == 13 && txt == "Apache-2.0 License"),
            "missing Apache-2.0 License name[13] on {}",
            a.spec.filename
        );
        for (_, _, txt) in &a.audit.license_records {
            let up = txt.to_ascii_uppercase();
            assert!(!up.contains("OFL") && !up.contains("OPEN FONT LICENSE"));
        }
    }

    // Verify Italic post.italicAngle matches -9.5 deg (-622_592 Fixed 16.16).
    let italic = run1
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Italic.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Italic.ttf"));
    let t = parse_sfnt_tables(&italic.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let post = table_slice(&italic.bytes, &t, b"post").unwrap_or(&[]);
    let angle = i32::from_be_bytes([post[4], post[5], post[6], post[7]]);
    assert_eq!(angle, (-9.5_f64 * 65536.0).round() as i32);

    // Manifest round-trip parity.
    let manifest = render_manifest_toml(&run1);
    let parsed = parse_manifest_hashes(&manifest).unwrap_or_else(|e| panic!("manifest parse: {e}"));
    assert_eq!(parsed.len(), 14);
    for v in &run1 {
        assert_eq!(parsed.get(v.spec.filename), Some(&v.audit.sha256));
    }

    // Specimen HTML includes all 14 filenames and U+E900..=U+E936.
    let html = render_specimen_html(&run1);
    for v in &run1 {
        assert!(
            html.contains(v.spec.filename),
            "specimen missing {}",
            v.spec.filename
        );
    }
    assert!(html.contains("U+E900") && html.contains("U+E936"));
    assert!(html.contains("शरभ") && html.contains("Śarabheśvara"));

    // Verify zero duplicate codepoints across latin + extended scripts + devanagari.
    let mut seen_cp = HashSet::new();
    for g in build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
    ) {
        for cp in g.codepoints {
            assert!(seen_cp.insert(cp), "dup latin cp U+{cp:04X}");
        }
    }
    for g in build_extended_scripts(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
    ) {
        for cp in g.codepoints {
            assert!(seen_cp.insert(cp), "dup extended script cp U+{cp:04X}");
        }
    }
    for g in build_devanagari(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
    ) {
        for cp in g.codepoints {
            assert!(seen_cp.insert(cp), "dup devanagari cp U+{cp:04X}");
        }
    }
    for ch in [
        'श', 'र', 'भ', 'ॐ', '।', '॥', '०', '९', 'Ś', 'ā', 'ṇ', 'ṛ', 'Ω', 'λ', '∀', '≠', '≤', '≥',
        '€',
    ] {
        assert!(
            seen_cp.contains(&(ch as u32)),
            "missing expected char '{ch}' (U+{:04X})",
            ch as u32
        );
    }

    // Verify Strict Mono preserves exact MONO_ADVANCE for every cmap-mapped spacing glyph
    // (combining marks stay 0, and unmapped multi-cell GSUB ligatures are 2*1200 / 3*1200).
    let strict = run1
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFontMono-Regular.ttf")
        .unwrap_or_else(|| panic!("missing strict mono"));
    assert_eq!(strict.audit.min_advance, MONO_ADVANCE);
    let st = parse_sfnt_tables(&strict.bytes).unwrap_or_else(|e| panic!("strict tables: {e}"));
    let sc = parse_cmap_map(table_slice(&strict.bytes, &st, b"cmap").unwrap_or(&[]))
        .unwrap_or_else(|e| panic!("strict cmap: {e}"));
    let sh = table_slice(&strict.bytes, &st, b"hmtx").unwrap_or(&[]);
    for (&cp, &gid) in &sc {
        let adv = read_u16(sh, (gid as usize) * 4).unwrap_or(0);
        assert!(
            adv == 0 || adv == MONO_ADVANCE,
            "strict mono cp U+{cp:04X} has unexpected advance {adv}"
        );
    }
}

#[test]
fn normal_proportional_and_mono_metrics_are_distinct_and_accurate() {
    let variants = build_all_variants().unwrap_or_else(|e| panic!("build failed: {e}"));

    let normal = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    assert!(!normal.audit.is_fixed_pitch);
    assert!(normal.audit.has_gsub);
    assert_eq!(normal.audit.gsub_lookup_count, 8);
    assert!(!normal.audit.gsub_scripts.iter().any(|s| s == "latn"));
    assert!(normal.audit.has_gpos && normal.audit.gpos_lookup_count == 3);
    assert!(normal.audit.has_kern && normal.audit.kern_pair_count >= 40);
    let tables = parse_sfnt_tables(&normal.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let cmap = parse_cmap_map(table_slice(&normal.bytes, &tables, b"cmap").unwrap_or(&[]))
        .unwrap_or_else(|e| panic!("cmap: {e}"));
    let hmtx = table_slice(&normal.bytes, &tables, b"hmtx").unwrap_or(&[]);
    let adv_of = |cp: u32| -> u16 {
        let gid = *cmap.get(&cp).unwrap_or(&0) as usize;
        read_u16(hmtx, gid * 4).unwrap_or(0)
    };
    let adv_i = adv_of(b'i' as u32);
    let adv_n = adv_of(b'n' as u32);
    let adv_w = adv_of(b'W' as u32);
    assert!(adv_i < adv_n && adv_n < adv_w);
    assert_eq!(adv_of(0xE900), NORMAL_ICON_ADVANCE);
    assert_eq!(adv_of(0xF1617), NORMAL_ICON_ADVANCE);
    assert_eq!(normal.audit.box_drawing_present, 128);

    let mono_normal_icons = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFont-Regular.ttf"));
    assert!(mono_normal_icons.audit.has_gsub);
    assert!(!mono_normal_icons.audit.has_kern);
    let t2 = parse_sfnt_tables(&mono_normal_icons.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let c2 = parse_cmap_map(table_slice(&mono_normal_icons.bytes, &t2, b"cmap").unwrap_or(&[]))
        .unwrap_or_else(|e| panic!("cmap: {e}"));
    let h2 = table_slice(&mono_normal_icons.bytes, &t2, b"hmtx").unwrap_or(&[]);
    for cp in 0x20u32..=0x7Eu32 {
        let gid = *c2.get(&cp).unwrap_or(&0) as usize;
        assert_eq!(read_u16(h2, gid * 4).unwrap_or(0), MONO_ADVANCE);
    }

    let strict_mono = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFontMono-BoldItalic.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFontMono-BoldItalic.ttf"));
    assert!(strict_mono.audit.is_fixed_pitch);
    assert!(strict_mono.audit.is_italic);
    assert_eq!(strict_mono.audit.weight_class, 700);
    assert!(strict_mono.audit.has_gsub);
    let t3 = parse_sfnt_tables(&strict_mono.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let c3 = parse_cmap_map(table_slice(&strict_mono.bytes, &t3, b"cmap").unwrap_or(&[]))
        .unwrap_or_else(|e| panic!("cmap: {e}"));
    let h3 = table_slice(&strict_mono.bytes, &t3, b"hmtx").unwrap_or(&[]);
    for cp in 0x20u32..=0x7Eu32 {
        let gid = *c3.get(&cp).unwrap_or(&0) as usize;
        assert_eq!(read_u16(h3, gid * 4).unwrap_or(0), MONO_ADVANCE);
    }
    for cp in SHARBH_PUA_START..=SHARBH_PUA_END {
        let gid = *c3.get(&cp).unwrap_or(&0) as usize;
        assert_eq!(read_u16(h3, gid * 4).unwrap_or(0), MONO_ADVANCE);
    }
}

#[test]
fn patcher_emits_normal_and_mono_pair_and_rejects_ofl() {
    let mut glyphs = vec![build_notdef(FontWeight::Regular)];
    glyphs.extend(build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    ));

    let bsd_meta = FontMetadata {
        family: "Go Mono Test".to_owned(),
        subfamily: "Regular".to_owned(),
        full_name: "Go Mono Test Regular".to_owned(),
        postscript_name: "GoMonoTest-Regular".to_owned(),
        unique_id: "1.0;TEST;GoMonoTest-Regular".to_owned(),
        version_str: "Version 1.0".to_owned(),
        weight_class: 400,
        is_italic: false,
        is_fixed_pitch: true,
        panose_proportion: 9,
        copyright: "Copyright (c) Bigelow & Holmes".to_owned(),
        manufacturer: "Bigelow & Holmes".to_owned(),
        designer: "Bigelow & Holmes".to_owned(),
        description: "Test BSD-3-Clause base font.".to_owned(),
        vendor_url: "https://go.dev".to_owned(),
        license_desc: "BSD-3-Clause".to_owned(),
        license_url: "https://opensource.org/license/bsd-3-clause".to_owned(),
    };
    let base_bsd =
        build_ttf(&bsd_meta, &glyphs, &[], &[]).unwrap_or_else(|e| panic!("base bsd: {e}"));
    let pair = patch_ttf_pair(&base_bsd, true).unwrap_or_else(|e| panic!("patch failed: {e}"));
    assert_eq!(pair.normal_filename, "GoMonoTestNerdFont-Regular.ttf");
    assert_eq!(pair.mono_filename, "GoMonoTestNerdFontMono-Regular.ttf");

    let n_audit = verify_ttf(&pair.normal_bytes, true).unwrap_or_else(|e| panic!("verify n: {e}"));
    let m_audit = verify_ttf(&pair.mono_bytes, true).unwrap_or_else(|e| panic!("verify m: {e}"));
    assert_eq!(n_audit.sharbh_pua_present, 55);
    assert_eq!(m_audit.sharbh_pua_present, 55);
    assert!(m_audit.pua_total_present >= 300);
    assert!(m_audit.is_fixed_pitch);

    let mut ofl_meta = bsd_meta;
    ofl_meta.license_desc = "SIL Open Font License 1.1 (OFL-1.1)".to_owned();
    let base_ofl =
        build_ttf(&ofl_meta, &glyphs, &[], &[]).unwrap_or_else(|e| panic!("base ofl: {e}"));
    assert!(verify_ttf(&base_ofl, true).is_err());
    assert!(patch_ttf_pair(&base_ofl, true).is_err());
    assert!(verify_ttf(&base_ofl, false).is_ok());
}

fn synthetic_bsd3_go_font(
    family: &str,
    subfamily: &str,
    weight: FontWeight,
    style: FontStyle,
    mode: GlyphMetricMode,
    license_desc: &str,
) -> Vec<u8> {
    let mut glyphs = vec![build_notdef(weight)];
    glyphs.extend(build_latin_and_symbols(weight, style, mode));
    let mut kern_pairs = Vec::new();
    if matches!(mode, GlyphMetricMode::Proportional) {
        let find_gid = |cp: u32| -> Option<u16> {
            glyphs
                .iter()
                .position(|g| g.codepoints.contains(&cp))
                .and_then(|idx| u16::try_from(idx).ok())
        };
        if let (Some(a), Some(v)) = (find_gid(b'A' as u32), find_gid(b'V' as u32)) {
            kern_pairs.push(KernPair {
                left: a,
                right: v,
                value: -90,
            });
        }
        if let (Some(t), Some(o)) = (find_gid(b'T' as u32), find_gid(b'o' as u32)) {
            kern_pairs.push(KernPair {
                left: t,
                right: o,
                value: -60,
            });
        }
    }
    let ps = format!("{}-{}", family.replace(' ', ""), subfamily.replace(' ', ""));
    let meta = FontMetadata {
        family: family.to_owned(),
        subfamily: subfamily.to_owned(),
        full_name: format!("{family} {subfamily}"),
        postscript_name: ps.clone(),
        unique_id: format!("1.0;GO;{ps}"),
        version_str: "Version 1.0".to_owned(),
        weight_class: weight.os2_weight_class(),
        is_italic: style.is_italic(),
        is_fixed_pitch: matches!(mode, GlyphMetricMode::Mono),
        panose_proportion: if matches!(mode, GlyphMetricMode::Mono) {
            9
        } else {
            4
        },
        copyright: "Copyright (c) 2016 The Go Authors / Bigelow & Holmes Inc.".to_owned(),
        manufacturer: "Bigelow & Holmes".to_owned(),
        designer: "Charles Bigelow and Kris Holmes".to_owned(),
        description: "Test BSD-3-Clause Go typeface for Sharbh patcher verification.".to_owned(),
        vendor_url: "https://go.dev/blog/go-fonts".to_owned(),
        license_desc: license_desc.to_owned(),
        license_url: "https://opensource.org/license/bsd-3-clause".to_owned(),
    };
    build_ttf(&meta, &glyphs, &[], &kern_pairs)
        .unwrap_or_else(|e| panic!("build synthetic {family} {subfamily}: {e}"))
}

#[test]
fn go_suite_end_to_end_bsd3_patch_manifest_and_ofl_rejection() {
    let go_reg = synthetic_bsd3_go_font(
        "Go",
        "Regular",
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
        "BSD-3-Clause",
    );
    let go_bold = synthetic_bsd3_go_font(
        "Go",
        "Bold",
        FontWeight::Bold,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
        "BSD-3-Clause",
    );
    let go_mono = synthetic_bsd3_go_font(
        "Go Mono",
        "Regular",
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
        "BSD-3-Clause",
    );
    let go_mono_bold = synthetic_bsd3_go_font(
        "Go Mono",
        "Bold",
        FontWeight::Bold,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
        "BSD-3-Clause",
    );

    let suite1 = patch_go_suite(&go_reg, &go_bold, &go_mono, &go_mono_bold, true)
        .unwrap_or_else(|e| panic!("patch_go_suite run 1: {e}"));
    let suite2 = patch_go_suite(&go_reg, &go_bold, &go_mono, &go_mono_bold, true)
        .unwrap_or_else(|e| panic!("patch_go_suite run 2: {e}"));

    assert_eq!(suite1.sidecar_files.len(), 4);
    assert_eq!(suite1.paired_files.len(), 8);
    assert_eq!(suite1.sidecar_manifest_toml, suite2.sidecar_manifest_toml);

    for (a, b) in suite1.sidecar_files.iter().zip(suite2.sidecar_files.iter()) {
        assert_eq!(a.filename, b.filename);
        assert_eq!(a.audit.sha256, b.audit.sha256);
        assert_eq!(a.bytes, b.bytes);
        assert!(GO_SIDECAR_FILES.contains(&a.filename.as_str()));
        let verified = verify_ttf(&a.bytes, true)
            .unwrap_or_else(|e| panic!("verify patched {}: {e}", a.filename));
        assert_eq!(verified.sharbh_pua_present, 55);
        assert!(verified.pua_total_present >= 300);
        assert!(verified.astral_pua_present >= 50);
        assert!(verified.powerline_present >= 35);
        assert!(
            verified
                .license_records
                .iter()
                .any(|(_, id, txt)| *id == 13 && txt == "BSD-3-Clause"),
            "missing BSD-3-Clause on {}",
            a.filename
        );
        assert!(
            verified
                .license_records
                .iter()
                .any(|(_, id, txt)| *id == 0 && txt.contains("Bigelow & Holmes")),
            "missing Bigelow & Holmes copyright on {}",
            a.filename
        );
        for (_, _, txt) in &verified.license_records {
            let up = txt.to_ascii_uppercase();
            assert!(!up.contains("OFL") && !up.contains("OPEN FONT LICENSE"));
        }
    }

    // Proportional Go-Regular/Go-Bold retain proportional widths and kern.
    for prop_name in ["Go-Regular.ttf", "Go-Bold.ttf"] {
        let item = suite1
            .sidecar_files
            .iter()
            .find(|f| f.filename == prop_name)
            .unwrap_or_else(|| panic!("missing {prop_name}"));
        assert!(item.audit.has_kern, "{prop_name} should preserve kern");
        assert!(!item.audit.is_fixed_pitch);
        let tables = parse_sfnt_tables(&item.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
        let cmap = parse_cmap_map(table_slice(&item.bytes, &tables, b"cmap").unwrap_or(&[]))
            .unwrap_or_else(|e| panic!("cmap: {e}"));
        let hmtx = table_slice(&item.bytes, &tables, b"hmtx").unwrap_or(&[]);
        let adv = |cp: u32| -> u16 {
            let gid = *cmap.get(&cp).unwrap_or(&0) as usize;
            read_u16(hmtx, gid * 4).unwrap_or(0)
        };
        assert!(adv(b'i' as u32) < adv(b'n' as u32) && adv(b'n' as u32) < adv(b'W' as u32));
    }

    // Fixed-pitch Go-Mono/Go-Mono-Bold stay single-cell across Sharbh PUA icons.
    for mono_name in ["Go-Mono.ttf", "Go-Mono-Bold.ttf"] {
        let item = suite1
            .sidecar_files
            .iter()
            .find(|f| f.filename == mono_name)
            .unwrap_or_else(|| panic!("missing {mono_name}"));
        assert!(item.audit.is_fixed_pitch, "{mono_name} must be fixed pitch");
        let tables = parse_sfnt_tables(&item.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
        let cmap = parse_cmap_map(table_slice(&item.bytes, &tables, b"cmap").unwrap_or(&[]))
            .unwrap_or_else(|e| panic!("cmap: {e}"));
        let hmtx = table_slice(&item.bytes, &tables, b"hmtx").unwrap_or(&[]);
        for cp in SHARBH_PUA_START..=SHARBH_PUA_END {
            let gid = *cmap.get(&cp).unwrap_or(&0) as usize;
            assert_eq!(read_u16(hmtx, gid * 4).unwrap_or(0), MONO_ADVANCE);
        }
    }

    let expected_pairs = [
        "GoNerdFont-Regular.ttf",
        "GoNerdFontMono-Regular.ttf",
        "GoNerdFont-Bold.ttf",
        "GoNerdFontMono-Bold.ttf",
        "GoMonoNerdFont-Regular.ttf",
        "GoMonoNerdFontMono-Regular.ttf",
        "GoMonoNerdFont-Bold.ttf",
        "GoMonoNerdFontMono-Bold.ttf",
    ];
    for expected in expected_pairs {
        assert!(
            suite1.paired_files.iter().any(|f| f.filename == expected),
            "missing paired output {expected}"
        );
    }

    let parsed = parse_manifest_hashes(&suite1.sidecar_manifest_toml)
        .unwrap_or_else(|e| panic!("parse sidecar manifest: {e}"));
    assert_eq!(parsed.len(), 4);
    for item in &suite1.sidecar_files {
        assert_eq!(parsed.get(&item.filename), Some(&item.audit.sha256));
    }

    // Fail-closed negative checks: OFL-1.1 input and truncated input.
    let ofl_mono_bold = synthetic_bsd3_go_font(
        "Go Mono",
        "Bold",
        FontWeight::Bold,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
        "SIL Open Font License 1.1 (OFL-1.1)",
    );
    let ofl_err = match patch_go_suite(&go_reg, &go_bold, &go_mono, &ofl_mono_bold, true) {
        Ok(_) => panic!("expected patch_go_suite to reject OFL-1.1 input"),
        Err(msg) => msg,
    };
    assert!(ofl_err.to_ascii_uppercase().contains("OFL"));
    assert!(patch_go_suite(&go_reg, &go_bold, &go_mono, b"not-a-ttf", true).is_err());
}

#[test]
fn patcher_preserves_italic_angle_on_go_italic() {
    let go_italic = synthetic_bsd3_go_font(
        "Go",
        "Italic",
        FontWeight::Regular,
        FontStyle::Italic,
        GlyphMetricMode::Proportional,
        "BSD-3-Clause",
    );
    let pair = patch_ttf_pair(&go_italic, true).unwrap_or_else(|e| panic!("patch italic: {e}"));
    for bytes in [&pair.normal_bytes, &pair.mono_bytes] {
        let audit = verify_ttf(bytes, true).unwrap_or_else(|e| panic!("verify italic: {e}"));
        assert!(audit.is_italic);
        let tables = parse_sfnt_tables(bytes).unwrap_or_else(|e| panic!("tables: {e}"));
        let post = table_slice(bytes, &tables, b"post").unwrap_or(&[]);
        let angle = i32::from_be_bytes([post[4], post[5], post[6], post[7]]);
        assert_eq!(angle, (-9.5_f64 * 65536.0).round() as i32);
    }
}

#[test]
fn cli_patch_go_end_to_end_writes_sidecars_manifest_and_rejects_ofl() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base =
        std::env::temp_dir().join(format!("srx-font-patch-go-{}-{stamp}", std::process::id()));
    let in_dir = base.join("in");
    let out_dir = base.join("out");
    std::fs::create_dir_all(&in_dir).unwrap_or_else(|e| panic!("mkdir in: {e}"));

    let go_reg = synthetic_bsd3_go_font(
        "Go",
        "Regular",
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
        "BSD-3-Clause",
    );
    let go_bold = synthetic_bsd3_go_font(
        "Go",
        "Bold",
        FontWeight::Bold,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
        "BSD-3-Clause",
    );
    let go_mono = synthetic_bsd3_go_font(
        "Go Mono",
        "Regular",
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
        "BSD-3-Clause",
    );
    let go_mono_bold = synthetic_bsd3_go_font(
        "Go Mono",
        "Bold",
        FontWeight::Bold,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
        "BSD-3-Clause",
    );
    std::fs::write(in_dir.join("Go-Regular.ttf"), &go_reg).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(in_dir.join("Go-Bold.ttf"), &go_bold).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(in_dir.join("Go-Mono.ttf"), &go_mono).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(in_dir.join("Go-Mono-Bold.ttf"), &go_mono_bold)
        .unwrap_or_else(|e| panic!("{e}"));

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_srx-font"))
        .args([
            "patch-go",
            "--input-dir",
            &in_dir.to_string_lossy(),
            "--out-dir",
            &out_dir.to_string_lossy(),
            "--emit-pairs",
        ])
        .status()
        .unwrap_or_else(|e| panic!("run srx-font patch-go: {e}"));
    assert!(status.success());

    for file in GO_SIDECAR_FILES {
        assert!(out_dir.join(file).is_file(), "missing sidecar {file}");
    }
    assert!(out_dir.join("MANIFEST.toml").is_file());
    let pair_count = std::fs::read_dir(out_dir.join("pairs"))
        .unwrap_or_else(|e| panic!("read pairs dir: {e}"))
        .flatten()
        .count();
    assert_eq!(pair_count, 8);

    // Replace one input with OFL-1.1 and verify fail-closed non-zero exit.
    let ofl_font = synthetic_bsd3_go_font(
        "Go Mono",
        "Bold",
        FontWeight::Bold,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
        "SIL Open Font License 1.1 (OFL-1.1)",
    );
    std::fs::write(in_dir.join("Go-Mono-Bold.ttf"), &ofl_font).unwrap_or_else(|e| panic!("{e}"));
    let fail_out = base.join("out-fail");
    let fail_status = std::process::Command::new(env!("CARGO_BIN_EXE_srx-font"))
        .args([
            "patch-go",
            "--input-dir",
            &in_dir.to_string_lossy(),
            "--out-dir",
            &fail_out.to_string_lossy(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("run srx-font patch-go fail: {e}"));
    assert!(!fail_status.success());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn stage4_per_glyph_bytecode_hinting_and_devanagari_conjuncts_verify_cleanly() {
    use srx_font::build_devanagari_conjuncts;
    use srx_font::sfnt::read_u32;

    let variants = build_all_variants().unwrap_or_else(|e| panic!("build failed: {e}"));
    let normal = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    let strict = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFontMono-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFontMono-Regular.ttf"));

    // Stage 1 unhinted baseline: single gasp range (0xFFFF, 0x000A), zero cvt/fpgm/prep, zero glyph bytecode.
    let tables = parse_sfnt_tables(&normal.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let gasp = table_slice(&normal.bytes, &tables, b"gasp").unwrap_or(&[]);
    assert_eq!(gasp.len(), 8);
    assert_eq!(read_u16(gasp, 0).unwrap_or(0), 1);
    assert_eq!(read_u16(gasp, 2).unwrap_or(0), 1);
    assert_eq!(read_u16(gasp, 4).unwrap_or(0), 0xFFFF);
    assert_eq!(read_u16(gasp, 6).unwrap_or(0), 0x000A);
    assert!(!tables.contains_key(b"cvt "));
    assert!(!tables.contains_key(b"fpgm"));
    assert!(!tables.contains_key(b"prep"));
    let mono_reg = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFont-Regular.ttf"));
    assert!(
        mono_reg.bytes.len() < 450_000,
        "continuous Bezier ribbon engine should shrink Mono Regular below 450 KiB (got {} B)",
        mono_reg.bytes.len()
    );

    // Helper to read raw glyph instruction slice via long loca.
    let head = table_slice(&normal.bytes, &tables, b"head").unwrap_or(&[]);
    let loca = table_slice(&normal.bytes, &tables, b"loca").unwrap_or(&[]);
    let glyf = table_slice(&normal.bytes, &tables, b"glyf").unwrap_or(&[]);
    let cmap = parse_cmap_map(table_slice(&normal.bytes, &tables, b"cmap").unwrap_or(&[]))
        .unwrap_or_else(|e| panic!("cmap: {e}"));
    let loc_fmt = read_u16(head, 50).unwrap_or(1);

    let instr_of = |cp: u32| -> Vec<u8> {
        let gid = *cmap.get(&cp).unwrap_or(&0) as usize;
        let (o0, o1) = if loc_fmt == 0 {
            (
                usize::from(read_u16(loca, gid * 2).unwrap_or(0)) * 2,
                usize::from(read_u16(loca, (gid + 1) * 2).unwrap_or(0)) * 2,
            )
        } else {
            (
                read_u32(loca, gid * 4).unwrap_or(0) as usize,
                read_u32(loca, (gid + 1) * 4).unwrap_or(0) as usize,
            )
        };
        let gs = &glyf[o0..o1];
        let num_contours = i16::from_be_bytes([gs[0], gs[1]]) as usize;
        let len_off = 10 + num_contours * 2;
        let len = read_u16(gs, len_off).unwrap_or(0) as usize;
        gs[len_off + 2..len_off + 2 + len].to_vec()
    };

    // All text and seam glyphs carry zero broken MIAP-only bytecode in Stage 1.
    for cp in [
        'A' as u32,
        'a' as u32,
        'क' as u32,
        'श' as u32,
        0xE0B0,
        0x2500,
    ] {
        assert!(
            instr_of(cp).is_empty(),
            "Stage 1 unhinted glyph U+{cp:04X} must not carry bytecode instructions"
        );
    }

    // Verify all 12 Devanagari conjuncts exist and keep strict MONO_ADVANCE in Strict Mono.
    let conjuncts_mono = build_devanagari_conjuncts(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    assert_eq!(conjuncts_mono.len(), 12);
    for c in &conjuncts_mono {
        assert_eq!(c.glyph.advance, MONO_ADVANCE);
        assert!(!c.glyph.outline.contours.is_empty());
    }
    assert_eq!(normal.audit.glyph_count, 1215);
    assert_eq!(strict.audit.glyph_count, 1234);
    assert_eq!(normal.audit.pua_total_present, 516);
}

#[test]
fn stage5_gpos_kern_mark_and_devanagari_half_forms_verify_cleanly() {
    use srx_font::build_devanagari_half_forms;

    let variants = build_all_variants().unwrap_or_else(|e| panic!("build failed: {e}"));
    let normal = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    let strict = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFontMono-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFontMono-Regular.ttf"));
    let symbols = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhSymbolsNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhSymbolsNerdFont-Regular.ttf"));

    // Normal carries GPOS PairPos (kern, type 2) + MarkBasePos (mark, type 4) + MarkMarkPos (mkmk, type 6).
    assert!(normal.audit.has_gpos);
    assert_eq!(normal.audit.gpos_lookup_count, 3);
    assert_eq!(normal.audit.gpos_features, vec!["kern", "mark", "mkmk"]);
    let nt = parse_sfnt_tables(&normal.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let ng = table_slice(&normal.bytes, &nt, b"GPOS").unwrap_or(&[]);
    let n_ll = read_u16(ng, 8).unwrap_or(0) as usize;
    let n_l0 = n_ll + read_u16(ng, n_ll + 2).unwrap_or(0) as usize;
    let n_l1 = n_ll + read_u16(ng, n_ll + 4).unwrap_or(0) as usize;
    let n_l2 = n_ll + read_u16(ng, n_ll + 6).unwrap_or(0) as usize;
    assert_eq!(read_u16(ng, n_l0).unwrap_or(0), 2); // PairPos
    assert_eq!(read_u16(ng, n_l1).unwrap_or(0), 4); // MarkBasePos
    assert_eq!(read_u16(ng, n_l2).unwrap_or(0), 6); // MarkMarkPos

    // Strict Mono carries GPOS MarkBasePos (mark, type 4) + MarkMarkPos (mkmk, type 6) only (no kern).
    assert!(strict.audit.has_gpos);
    assert_eq!(strict.audit.gpos_lookup_count, 2);
    assert_eq!(strict.audit.gpos_features, vec!["mark", "mkmk"]);
    let st = parse_sfnt_tables(&strict.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let sg = table_slice(&strict.bytes, &st, b"GPOS").unwrap_or(&[]);
    let s_ll = read_u16(sg, 8).unwrap_or(0) as usize;
    let s_l0 = s_ll + read_u16(sg, s_ll + 2).unwrap_or(0) as usize;
    let s_l1 = s_ll + read_u16(sg, s_ll + 4).unwrap_or(0) as usize;
    assert_eq!(read_u16(sg, s_l0).unwrap_or(0), 4); // MarkBasePos
    assert_eq!(read_u16(sg, s_l1).unwrap_or(0), 6); // MarkMarkPos

    // Symbols-only fallback has neither GSUB nor GPOS.
    assert!(!symbols.audit.has_gsub);
    assert!(!symbols.audit.has_gpos);

    // All 16 Devanagari half-forms build cleanly and stay single-cell in Strict Mono.
    let halves_mono = build_devanagari_half_forms(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    assert_eq!(halves_mono.len(), 16);
    for h in &halves_mono {
        assert_eq!(h.glyph.advance, MONO_ADVANCE);
        assert!(!h.glyph.outline.contours.is_empty());
    }
}

#[test]
fn stage6_gdef_and_devanagari_repha_rakar_tables_verify_cleanly() {
    use srx_font::{
        build_devanagari_rakar_forms, build_devanagari_rakar_mark, build_devanagari_repha_mark,
    };

    let variants = build_all_variants().unwrap_or_else(|e| panic!("build failed: {e}"));
    let normal = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    let mono = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFont-Regular.ttf"));
    let symbols = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhSymbolsNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhSymbolsNerdFont-Regular.ttf"));

    // All 14 variants carry a valid GDEF v1.0 ClassDefFormat2 table.
    assert!(normal.audit.has_gdef);
    assert_eq!(normal.audit.gdef_ligature_count, 31); // 12 conjuncts + 3 rakar + 16 half
    assert_eq!(normal.audit.gdef_mark_count, 13); // 11 combining marks + repha + rakar
    assert!(mono.audit.has_gdef);
    assert!(mono.audit.gdef_ligature_count > normal.audit.gdef_ligature_count);
    assert!(symbols.audit.has_gdef);
    assert_eq!(symbols.audit.gdef_ligature_count, 0);
    assert_eq!(symbols.audit.gdef_mark_count, 0);

    // Repha & Rakar combining marks are zero-advance with valid contours.
    let repha = build_devanagari_repha_mark(FontWeight::Regular, FontStyle::Upright);
    let rakar = build_devanagari_rakar_mark(FontWeight::Regular, FontStyle::Upright);
    assert_eq!(repha.advance, 0);
    assert_eq!(rakar.advance, 0);
    assert!(!repha.outline.contours.is_empty());
    assert!(!rakar.outline.contours.is_empty());

    // Extra 3 Rakar forms (ग्र, ब्र, भ्र) keep MONO_ADVANCE in Mono mode.
    let rakar_forms = build_devanagari_rakar_forms(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    assert_eq!(rakar_forms.len(), 3);
    for rf in &rakar_forms {
        assert_eq!(rf.glyph.advance, MONO_ADVANCE);
        assert!(!rf.glyph.outline.contours.is_empty());
    }

    // Normal carries 8 Devanagari GSUB lookups; Mono adds coding ligatures (9 total).
    assert_eq!(normal.audit.gsub_lookup_count, 8);
    assert_eq!(mono.audit.gsub_lookup_count, 9);
    assert_eq!(
        normal.audit.gsub_features,
        vec!["akhn", "blwf", "cjct", "half", "pres", "rphf", "vatu"]
    );
    assert_eq!(
        mono.audit.gsub_features,
        vec![
            "akhn", "blwf", "calt", "cjct", "half", "liga", "pres", "rphf", "vatu"
        ]
    );
}

#[test]
fn stage7_pres_matra_i_wide_and_gpos_mkmk_tables_verify_cleanly() {
    use srx_font::build_devanagari_matra_i_wide;

    let prop = build_devanagari_matra_i_wide(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
    );
    let mono_g = build_devanagari_matra_i_wide(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    assert_eq!(prop.advance, 620);
    assert_eq!(mono_g.advance, MONO_ADVANCE);
    assert!(!prop.outline.contours.is_empty());
    assert!(!mono_g.outline.contours.is_empty());

    let variants = build_all_variants().unwrap_or_else(|e| panic!("build failed: {e}"));
    let normal = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    let tables = parse_sfnt_tables(&normal.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let gsub = table_slice(&normal.bytes, &tables, b"GSUB").unwrap_or(&[]);
    let ll = read_u16(gsub, 8).unwrap_or(0) as usize;
    assert_eq!(read_u16(gsub, ll).unwrap_or(0), 8);
    let mut lk_types = Vec::new();
    for i in 0..8usize {
        let off = ll + read_u16(gsub, ll + 2 + i * 2).unwrap_or(0) as usize;
        lk_types.push(read_u16(gsub, off).unwrap_or(0));
    }
    assert_eq!(lk_types, vec![4, 4, 4, 4, 4, 4, 1, 6]);
}

#[test]
fn trinity_vectors_compile_and_render_offline_contact_sheet() {
    use srx_font::{
        FILE_ICON_SPECS, IconStyle, IconWidthMode, NERD_V3_COMPAT_VECTORS, OpticalSize,
        TRINITY_VECTORS, UI_ICON_SPECS, compile_ir_icon, render_android_vector_drawable,
        validate_bytecode,
    };

    assert_eq!(TRINITY_VECTORS.len(), 55);
    assert_eq!(SHARBH_PUA_SPECS.len(), 55);
    assert_eq!(UI_ICON_SPECS.len(), 158);
    assert_eq!(FILE_ICON_SPECS.len(), 100);
    assert_eq!(NERD_V3_COMPAT_VECTORS.len(), 421);

    for &(cp, name, bytecode) in TRINITY_VECTORS {
        assert!((SHARBH_PUA_START..=SHARBH_PUA_END).contains(&cp));
        let cmds =
            validate_bytecode(bytecode).unwrap_or_else(|e| panic!("invalid IR for {name}: {e}"));
        assert!(cmds >= 1, "empty IR for {name}");
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(bytecode, mode, 1.5);
            assert!(
                !outline.contours.is_empty(),
                "empty outline for {name} in {mode:?}"
            );
        }
    }

    for spec in UI_ICON_SPECS {
        let cmds = validate_bytecode(spec.vector)
            .unwrap_or_else(|e| panic!("invalid UI IR for {}: {e}", spec.id));
        assert!(cmds >= 1);
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(spec.vector, mode, 1.5);
            assert!(
                !outline.contours.is_empty(),
                "empty outline for UI icon {} in {mode:?}",
                spec.id
            );
        }
    }

    for spec in FILE_ICON_SPECS {
        let cmds = validate_bytecode(spec.vector)
            .unwrap_or_else(|e| panic!("invalid File IR for {}: {e}", spec.id));
        assert!(cmds >= 1);
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(spec.vector, mode, 1.5);
            assert!(
                !outline.contours.is_empty(),
                "empty outline for File icon {} in {mode:?}",
                spec.id
            );
        }
        let vd =
            render_android_vector_drawable(spec.vector, OpticalSize::Size24, IconStyle::Outline);
        assert!(vd.starts_with("<vector") && vd.ends_with("</vector>"));
    }

    for &(cp, name, bytecode) in NERD_V3_COMPAT_VECTORS {
        let cmds = validate_bytecode(bytecode)
            .unwrap_or_else(|e| panic!("invalid Nerd v3 IR for U+{cp:04X} ({name}): {e}"));
        assert!(cmds >= 1);
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(bytecode, mode, 1.5);
            assert!(
                !outline.contours.is_empty(),
                "empty outline for Nerd v3 U+{cp:04X} ({name}) in {mode:?}"
            );
        }
    }

    // `task-todo` renders as a real dashed ring with multiple dash contours.
    let task_todo = TRINITY_VECTORS
        .iter()
        .find(|&&(_, name, _)| name == "task-todo")
        .unwrap_or_else(|| panic!("missing task-todo"));
    let todo_outline = compile_ir_icon(task_todo.2, IconWidthMode::Normal, 1.5);
    assert!(
        todo_outline.contours.len() >= 4,
        "expected >= 4 dashed contours for task-todo, got {}",
        todo_outline.contours.len()
    );

    // Offline HTML contact sheet contains all 55 Trinity + 158 UI + 100 File IDs,
    // Apache-2.0 metadata, interactive controls, and zero external URLs.
    let html = render_icon_preview_html();
    assert!(
        html.contains("Apache-2.0"),
        "missing Apache-2.0 license text"
    );
    assert!(!html.contains("Phase 3"), "stale Phase 3 title remains");
    assert!(!html.contains("MIT"), "stale MIT text remains");
    assert!(html.contains("id=\"q\""), "missing search input");
    assert!(html.contains("id=\"sz\""), "missing optical size selector");
    assert!(html.contains("id=\"th\""), "missing theme toggle button");
    assert!(html.contains("data-set=\"trinity\""));
    assert!(html.contains("data-set=\"ui\""));
    assert!(html.contains("data-set=\"file\""));
    for &(_, name, _) in TRINITY_VECTORS {
        assert!(html.contains(name), "contact sheet missing Trinity {name}");
    }
    for spec in UI_ICON_SPECS {
        assert!(
            html.contains(spec.id),
            "contact sheet missing UI icon {}",
            spec.id
        );
    }
    for spec in FILE_ICON_SPECS {
        assert!(
            html.contains(spec.id),
            "contact sheet missing File icon {}",
            spec.id
        );
    }
    let scrubbed = html.replace("http://www.w3.org/2000/svg", "");
    assert!(
        !scrubbed.contains("http://") && !scrubbed.contains("https://"),
        "contact sheet must stay strictly offline"
    );
}

#[test]
fn wave2_neo_grotesque_mono_stems_cursive_italics_and_paired_ampersand() {
    use srx_font::latin::{FontStyle, FontWeight, GlyphMetricMode, build_latin_and_symbols};
    use srx_font::ligatures::build_coding_ligatures;
    use srx_font::outline::{CAP_HEIGHT, X_HEIGHT};

    let upright = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    let italic = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Italic,
        GlyphMetricMode::Mono,
    );

    fn find_glyph(list: &[srx_font::GeneratedGlyph], ch: char) -> &srx_font::GeneratedGlyph {
        let cp = ch as u32;
        list.iter()
            .find(|g| g.codepoints.contains(&cp))
            .unwrap_or_else(|| panic!("missing glyph '{ch}'"))
    }

    // 1. Cursive italic 'f' descends below baseline; upright 'f' stays on baseline.
    let f_up = find_glyph(&upright, 'f').outline.bbox();
    let f_it = find_glyph(&italic, 'f').outline.bbox();
    assert!(
        f_up.y_min >= -30,
        "expected upright 'f' baseline y_min >= -30, got {}",
        f_up.y_min
    );
    assert!(
        f_it.y_min < -100,
        "expected cursive italic 'f' descending y_min < -100, got {}",
        f_it.y_min
    );

    // 2. Cursive italic 'a' uses distinct single-storey contour structure from upright 'a'.
    let a_up = &find_glyph(&upright, 'a').outline;
    let a_it = &find_glyph(&italic, 'a').outline;
    let pts_up: usize = a_up.contours.iter().map(|c| c.0.len()).sum();
    let pts_it: usize = a_it.contours.iter().map(|c| c.0.len()).sum();
    assert_ne!(
        (a_up.contours.len(), pts_up),
        (a_it.contours.len(), pts_it),
        "expected cursive italic 'a' structure to differ from upright 'a'"
    );

    // 3. Native 1228-Mono wide letters fit cleanly inside advance without overhang.
    for ch in ['M', 'W', 'm', 'w'] {
        let b = find_glyph(&upright, ch).outline.bbox();
        assert!(
            b.x_min >= 0 && b.x_max <= i16::try_from(MONO_ADVANCE + 20).unwrap_or(1248),
            "Mono '{ch}' bbox [{}, {}] exceeds {MONO_ADVANCE} cell",
            b.x_min,
            b.x_max
        );
    }

    // 4. Optical overshoot on round bowls 'O' and 'o'.
    let o_cap = find_glyph(&upright, 'O').outline.bbox();
    assert!(
        o_cap.y_min < 0 && o_cap.y_max > CAP_HEIGHT,
        "expected 'O' overshoot beyond [0, {CAP_HEIGHT}], got [{}, {}]",
        o_cap.y_min,
        o_cap.y_max
    );
    let o_low = find_glyph(&upright, 'o').outline.bbox();
    assert!(
        o_low.y_min < 0 && o_low.y_max > X_HEIGHT,
        "expected 'o' overshoot beyond [0, {X_HEIGHT}], got [{}, {}]",
        o_low.y_min,
        o_low.y_max
    );

    // 5. Refined '&&' ligature uses paired ampersands (multiple contours, not a single chevron).
    let ligs = build_coding_ligatures(FontWeight::Regular, FontStyle::Upright);
    let logic_and = ligs
        .iter()
        .find(|l| l.sequence == "&&")
        .unwrap_or_else(|| panic!("missing && ligature"));
    assert!(
        logic_and.glyph.outline.contours.len() >= 6,
        "expected paired ampersand contours for '&&' (>= 6), got {}",
        logic_and.glyph.outline.contours.len()
    );
}

#[test]
fn web_subset_emits_19_verified_compact_slices_and_manifest() {
    use srx_font::{WEB_SUBSET_SPECS, build_all_web_subsets, render_web_manifest_toml};

    let run1 = build_all_web_subsets().unwrap_or_else(|e| panic!("web-subset 1 failed: {e}"));
    let run2 = build_all_web_subsets().unwrap_or_else(|e| panic!("web-subset 2 failed: {e}"));
    assert_eq!(run1.len(), 19);
    assert_eq!(WEB_SUBSET_SPECS.len(), 19);

    for (a, b) in run1.iter().zip(run2.iter()) {
        assert_eq!(a.spec.filename, b.spec.filename);
        assert_eq!(a.audit.sha256, b.audit.sha256);
        assert!(a.audit.checksum_valid);
        assert_eq!(a.bytes, b.bytes);
    }

    let mono_latin = run1
        .iter()
        .find(|s| s.spec.filename == "SharbhMonoNerdFont-Regular-latin.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFont-Regular-latin.ttf"));
    assert!(
        mono_latin.audit.byte_len < 90_000,
        "expected SharbhMonoNerdFont-Regular-latin.ttf < 90_000 B, got {}",
        mono_latin.audit.byte_len
    );
    assert!(mono_latin.audit.has_gsub);
    assert!(
        run1.iter()
            .any(|s| s.spec.filename == "SharbhMonoNerdFont-BoldItalic-scripts.ttf"),
        "missing SharbhMonoNerdFont-BoldItalic-scripts.ttf"
    );

    let manifest = render_web_manifest_toml(&run1);
    assert!(manifest.contains("subset_count = 19"));
    assert!(manifest.contains("spdx = \"Apache-2.0\""));
    for s in &run1 {
        assert!(manifest.contains(s.spec.filename));
        assert!(manifest.contains(&s.audit.sha256));
    }
}

#[test]
fn wave7_foundry_weight_squircle_box_miters_math_and_kern_audit() {
    use srx_font::latin::TypefaceMaster;
    use srx_font::scripts::build_extended_scripts;
    use srx_font::variants::LATIN_KERN_PAIRS;
    use std::collections::BTreeSet;

    // 1. Calibrated Regular & Bold typeface master stems (Wave 9 Phase 0).
    let reg = TypefaceMaster::new(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    let bold = TypefaceMaster::new(FontWeight::Bold, FontStyle::Upright, GlyphMetricMode::Mono);
    assert_eq!((reg.v_stem, reg.h_bar), (196.0, 168.0));
    assert_eq!((bold.v_stem, bold.h_bar), (290.0, 248.0));

    // 2. Stage 1 unhinted gasp baseline (0xFFFF, 0x000A) and clean head/hhea flags.
    let variants = build_all_variants().unwrap_or_else(|e| panic!("build failed: {e}"));
    let normal = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    let tables = parse_sfnt_tables(&normal.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let head = table_slice(&normal.bytes, &tables, b"head").unwrap_or(&[]);
    let head_flags = read_u16(head, 16).unwrap_or(0);
    assert_eq!(head_flags & 0x0010, 0, "head.flags bit 4 must be clear");
    assert_eq!(head_flags, 0x000B);

    // 3. Expanded kerning table (>= 220 pairs, zero duplicate keys).
    assert!(
        LATIN_KERN_PAIRS.len() >= 220,
        "expected >= 220 kern pairs, got {}",
        LATIN_KERN_PAIRS.len()
    );
    let mut seen = BTreeSet::new();
    for &(l, r, val) in LATIN_KERN_PAIRS {
        assert!(val != 0, "zero kern pair ({l:?}, {r:?})");
        assert!(
            seen.insert((l, r)),
            "duplicate kern pair ({l:?}, {r:?}) in LATIN_KERN_PAIRS"
        );
    }

    // 4. Blackboard-bold math (ℂ ℕ ℚ ℝ ℤ) and cap-height Greek θ.
    let ext = build_extended_scripts(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    for cp in [0x2102u32, 0x2115, 0x211A, 0x211D, 0x2124] {
        let g = ext
            .iter()
            .find(|g| g.codepoints.contains(&cp))
            .unwrap_or_else(|| panic!("missing blackboard math U+{cp:04X}"));
        assert!(!g.outline.contours.is_empty());
    }
    let theta = ext
        .iter()
        .find(|g| g.codepoints.contains(&0x03B8))
        .unwrap_or_else(|| panic!("missing Greek theta U+03B8"));
    let tb = theta.outline.bbox();
    assert!(
        tb.y_max - tb.y_min >= 1350,
        "expected cap-height theta span >= 1350, got [{}, {}]",
        tb.y_min,
        tb.y_max
    );

    // 5. Double-line corner ╔ (U+2554) emits exactly 4 non-overlapping bar contours with clean miter.
    let latin = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    let dbl_tl = latin
        .iter()
        .find(|g| g.codepoints.contains(&0x2554))
        .unwrap_or_else(|| panic!("missing U+2554"));
    assert_eq!(dbl_tl.outline.contours.len(), 4);
}

#[test]
fn wave4_devanagari_matra_i_grounding_mono_shirorekha_and_mkmk_clearance() {
    use srx_font::{build_devanagari_half_forms, build_devanagari_matra_i_wide};

    // 1. Matra-i, matra-ii, and wide matra-i ground into Shirorekha (y <= 1220) and reach targets cleanly.
    for weight in [FontWeight::Regular, FontWeight::Bold] {
        for mode in [GlyphMetricMode::Proportional, GlyphMetricMode::Mono] {
            let deva = build_devanagari(weight, FontStyle::Upright, mode);
            let matra_i = deva
                .iter()
                .find(|g| g.codepoints.contains(&0x093F))
                .unwrap_or_else(|| panic!("missing deva_matra_i"));
            let matra_ii = deva
                .iter()
                .find(|g| g.codepoints.contains(&0x0940))
                .unwrap_or_else(|| panic!("missing deva_matra_ii"));
            let wide_i = build_devanagari_matra_i_wide(weight, FontStyle::Upright, mode);

            let (min_i_reach, min_wide_reach) = match mode {
                GlyphMetricMode::Proportional => (1180, 1950),
                GlyphMetricMode::Mono => (1750, 2850),
            };

            for (label, g) in [
                ("deva_matra_i", matra_i),
                ("deva_matra_ii", matra_ii),
                ("deva_matra_i_wide", &wide_i),
            ] {
                let b = g.outline.bbox();
                assert!(
                    b.y_max <= 1700 && b.y_min >= 40,
                    "{label} ({weight:?}, {mode:?}) vertical bbox [{}, {}] out of [40, 1700]",
                    b.y_min,
                    b.y_max
                );
            }

            let bi = matra_i.outline.bbox();
            assert!(
                bi.x_max >= min_i_reach,
                "deva_matra_i ({weight:?}, {mode:?}) x_max {} < {min_i_reach}",
                bi.x_max
            );
            let bw = wide_i.outline.bbox();
            assert!(
                bw.x_max >= min_wide_reach,
                "deva_matra_i_wide ({weight:?}, {mode:?}) x_max {} < {min_wide_reach}",
                bw.x_max
            );

            // Confirm the top arch contour itself touches down into the Shirorekha (y <= 1220).
            for (label, g) in [("deva_matra_i", matra_i), ("deva_matra_i_wide", &wide_i)] {
                let has_grounded_arch = g.outline.contours.iter().any(|c| {
                    let max_y = c.0.iter().map(|p| p.y).max().unwrap_or(i16::MIN);
                    let min_y = c.0.iter().map(|p| p.y).min().unwrap_or(i16::MAX);
                    max_y > 1400 && min_y <= 1220
                });
                assert!(
                    has_grounded_arch,
                    "{label} ({weight:?}, {mode:?}) arch does not ground into Shirorekha (y <= 1220)"
                );
            }
        }
    }

    // 2. All 16 Mono half-forms span the full 1200-UPEM Shirorekha headline bar.
    let halves = build_devanagari_half_forms(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    assert_eq!(halves.len(), 16);
    for h in &halves {
        let b = h.glyph.outline.bbox();
        assert!(
            b.x_max >= 1195,
            "Mono half-form {} x_max {} < 1195",
            h.glyph.name,
            b.x_max
        );
    }

    // 3. Offline specimen HTML matches /fonts/ box rhythm and showcases double/rounded boxes + Mono Devanagari.
    let variants = build_all_variants().unwrap_or_else(|e| panic!("build_all_variants: {e}"));
    let html = render_specimen_html(&variants);
    for needle in [
        "line-height: 1.15",
        "&#x2554;",
        "&#x256D;",
        "अग्नि",
        "Mono Devanagari",
    ] {
        assert!(html.contains(needle), "specimen missing `{needle}`");
    }
}

#[test]
fn wave8_macro_typography_greek_flat_cut_and_shirorekha_bleed() {
    use srx_font::scripts::build_extended_scripts;

    // 1. Curved comma uses smooth cubic Bezier ribbon (>= 12 points on tail contour).
    let latin = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    let comma = latin
        .iter()
        .find(|g| g.codepoints.contains(&(',' as u32)))
        .unwrap_or_else(|| panic!("missing comma"));
    let max_comma_pts = comma
        .outline
        .contours
        .iter()
        .map(|c| c.0.len())
        .max()
        .unwrap_or(0);
    assert!(
        max_comma_pts >= 12,
        "expected curved comma contour >= 12 points, got {max_comma_pts}"
    );

    // 2. Wider cap-height Greek theta spans >= 720 UPEM width and >= 1350 UPEM height.
    let ext = build_extended_scripts(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    let theta = ext
        .iter()
        .find(|g| g.codepoints.contains(&0x03B8))
        .unwrap_or_else(|| panic!("missing Greek theta U+03B8"));
    let tb = theta.outline.bbox();
    assert!(
        tb.x_max - tb.x_min >= 720 && tb.y_max - tb.y_min >= 1350,
        "expected wider cap-height theta >= 720x1350, got {}x{}",
        tb.x_max - tb.x_min,
        tb.y_max - tb.y_min
    );

    // 3. Devanagari Mono 'क' Shirorekha bleeds past cell edges for seamless joins.
    let deva = build_devanagari(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    let ka = deva
        .iter()
        .find(|g| g.codepoints.contains(&0x0915))
        .unwrap_or_else(|| panic!("missing Devanagari ka U+0915"));
    let kb = ka.outline.bbox();
    assert!(
        kb.x_min < 0 && kb.x_max > 1200,
        "expected Devanagari Mono ka Shirorekha bleed (< 0 and > 1200), got [{}, {}]",
        kb.x_min,
        kb.x_max
    );
}

#[test]
fn wave8_all_glyphs_and_styles_unification() {
    use srx_font::nerd::build_nerd_font_glyphs;
    use srx_font::svg::IconWidthMode;

    // 1. Straight-through box-drawing glyphs emit single continuous bars (no midpoint split).
    let mono_lat = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Mono,
    );
    for (cp, expected_contours) in [
        (0x2500u32, 1usize),
        (0x2501, 1),
        (0x2502, 1),
        (0x2503, 1),
        (0x2550, 2),
        (0x2551, 2),
    ] {
        let g = mono_lat
            .iter()
            .find(|g| g.codepoints.contains(&cp))
            .unwrap_or_else(|| panic!("missing box char U+{cp:04X}"));
        assert_eq!(
            g.outline.contours.len(),
            expected_contours,
            "U+{cp:04X} contour count mismatch"
        );
    }

    // 2. Powerline U+E0B0 bleeds horizontally past cell edges in Mono mode.
    let nerd_mono = build_nerd_font_glyphs(FontWeight::Regular, IconWidthMode::Mono);
    let pl_sep = nerd_mono
        .iter()
        .find(|g| g.codepoints.contains(&0xE0B0))
        .unwrap_or_else(|| panic!("missing Powerline U+E0B0"));
    let pb = pl_sep.outline.bbox();
    assert!(
        pb.x_min <= -40 && pb.x_max >= 1240,
        "expected Powerline U+E0B0 bleed (<= -40, >= 1240), got [{}, {}]",
        pb.x_min,
        pb.x_max
    );

    // 3. Blackboard bold ℂ ℕ ℚ ℝ ℤ build cleanly across Regular/Bold and Prop/Mono.
    for weight in [FontWeight::Regular, FontWeight::Bold] {
        for mode in [GlyphMetricMode::Proportional, GlyphMetricMode::Mono] {
            let ext = build_extended_scripts(weight, FontStyle::Upright, mode);
            for cp in [0x2102u32, 0x2115, 0x211A, 0x211D, 0x2124] {
                let g = ext
                    .iter()
                    .find(|g| g.codepoints.contains(&cp))
                    .unwrap_or_else(|| panic!("missing blackboard U+{cp:04X}"));
                assert!(!g.outline.contours.is_empty());
            }
        }
    }

    // 4. Accented 'í' (U+00ED) proportional advance matches UI-Sans ASCII 'i' (480),
    //    and cursive italic 'i' differs from upright 'i'.
    let prop_up = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
    );
    let prop_it = build_latin_and_symbols(
        FontWeight::Regular,
        FontStyle::Italic,
        GlyphMetricMode::Proportional,
    );
    let ext_prop = build_extended_scripts(
        FontWeight::Regular,
        FontStyle::Upright,
        GlyphMetricMode::Proportional,
    );
    let i_up = prop_up
        .iter()
        .find(|g| g.codepoints.contains(&(b'i' as u32)))
        .unwrap_or_else(|| panic!("missing upright i"));
    let i_it = prop_it
        .iter()
        .find(|g| g.codepoints.contains(&(b'i' as u32)))
        .unwrap_or_else(|| panic!("missing italic i"));
    let i_acute = ext_prop
        .iter()
        .find(|g| g.codepoints.contains(&0x00ED))
        .unwrap_or_else(|| panic!("missing iacute U+00ED"));
    assert_eq!(i_up.advance, 480);
    assert_eq!(i_acute.advance, i_up.advance);
    let pts_up: usize = i_up.outline.contours.iter().map(|c| c.0.len()).sum();
    let pts_it: usize = i_it.outline.contours.iter().map(|c| c.0.len()).sum();
    assert_ne!(
        pts_up, pts_it,
        "expected cursive italic 'i' to differ from upright 'i'"
    );

    // 5. Greek and Devanagari build cleanly across all 4 styles.
    for weight in [FontWeight::Regular, FontWeight::Bold] {
        for style in [FontStyle::Upright, FontStyle::Italic] {
            let lat = build_latin_and_symbols(weight, style, GlyphMetricMode::Mono);
            let ext = build_extended_scripts(weight, style, GlyphMetricMode::Mono);
            let deva = build_devanagari(weight, style, GlyphMetricMode::Mono);
            for cp in [0x0394u32, 0x03A6, 0x03A8, 0x03BB, 0x03C8] {
                let g = lat
                    .iter()
                    .find(|g| g.codepoints.contains(&cp))
                    .unwrap_or_else(|| panic!("missing BMP Greek U+{cp:04X}"));
                assert!(!g.outline.contours.is_empty());
            }
            for cp in [0x0391u32, 0x0398, 0x03A9, 0x03B1, 0x03B8, 0x03C6] {
                let g = ext
                    .iter()
                    .find(|g| g.codepoints.contains(&cp))
                    .unwrap_or_else(|| panic!("missing Greek U+{cp:04X}"));
                assert!(!g.outline.contours.is_empty());
            }
            for cp in [0x0936u32, 0x0915] {
                let g = deva
                    .iter()
                    .find(|g| g.codepoints.contains(&cp))
                    .unwrap_or_else(|| panic!("missing Devanagari U+{cp:04X}"));
                assert!(!g.outline.contours.is_empty());
            }
        }
    }

    // 6. Balanced ↻ (U+27F3) width and crisp Mono Bold © ® Æ æ Œ œ inside cell bounds.
    let cw = mono_lat
        .iter()
        .find(|g| g.codepoints.contains(&0x27F3))
        .unwrap_or_else(|| panic!("missing U+27F3"));
    let cb = cw.outline.bbox();
    assert!(
        cb.x_max - cb.x_min >= 820,
        "expected U+27F3 width >= 820 UPEM, got {}",
        cb.x_max - cb.x_min
    );
    let ext_mono_bold =
        build_extended_scripts(FontWeight::Bold, FontStyle::Upright, GlyphMetricMode::Mono);
    for cp in [0x00A9u32, 0x00AE, 0x00C6, 0x00E6, 0x0152, 0x0153] {
        let g = ext_mono_bold
            .iter()
            .find(|g| g.codepoints.contains(&cp))
            .unwrap_or_else(|| panic!("missing Mono Bold U+{cp:04X}"));
        let b = g.outline.bbox();
        assert!(
            !g.outline.contours.is_empty() && b.x_min >= 0 && b.x_max <= 1250,
            "Mono Bold U+{cp:04X} bbox [{}, {}] out of [0, 1250]",
            b.x_min,
            b.x_max
        );
    }

    // 7. Full cap-height section sign § (U+00A7) spans >= 1400 UPEM vertically.
    let sect = mono_lat
        .iter()
        .find(|g| g.codepoints.contains(&0x00A7))
        .unwrap_or_else(|| panic!("missing U+00A7"));
    let sb = sect.outline.bbox();
    assert!(
        sb.y_max >= 1350 && sb.y_min <= -20 && sb.y_max - sb.y_min >= 1400,
        "expected U+00A7 full cap-height span (y_min <= -20, y_max >= 1350, height >= 1400), got [{}, {}]",
        sb.y_min,
        sb.y_max
    );
}

#[test]
fn wave9_phase0_contour_compiler_extrema_metrics_and_unhinted_gates() {
    use srx_font::outline::{CAP_HEIGHT, GlyphOutline, OVERSHOOT, X_HEIGHT};
    use srx_font::sfnt::read_u32;
    use srx_font::{ITALIC_SLANT_TAN, PathCmd};

    // 1. Unified Phase 0 metrics.
    assert_eq!(MONO_ADVANCE, 1228);
    assert_eq!(NORMAL_ICON_ADVANCE, 1842);
    assert_eq!(X_HEIGHT, 1126);
    assert_eq!(CAP_HEIGHT, 1496);
    assert_eq!(OVERSHOOT, 24);
    assert_eq!(FontWeight::Regular.stroke(), 196.0);
    assert_eq!(FontWeight::Bold.stroke(), 290.0);

    // 2. PathCmd cubic-to-quadratic compilation with exact cardinal extrema.
    let mut o = GlyphOutline::empty();
    o.compile_path(
        &[
            PathCmd::Move(100.0, 0.0),
            PathCmd::Cubic(100.0, 600.0, 900.0, 600.0, 900.0, 0.0),
            PathCmd::Line(700.0, 0.0),
            PathCmd::Cubic(700.0, 400.0, 300.0, 400.0, 300.0, 0.0),
            PathCmd::Close,
        ],
        true,
    );
    assert_eq!(o.contours.len(), 1);
    for c in &o.contours {
        let m = c.0.len();
        for i in 0..m {
            let p0 = c.0[i];
            let p1 = c.0[(i + 1) % m];
            if !p1.on_curve {
                let p2 = c.0[(i + 2) % m];
                assert!(
                    p2.on_curve,
                    "unexpected consecutive off-curve point after cardinal split"
                );
                assert!(
                    p1.x >= p0.x.min(p2.x) && p1.x <= p0.x.max(p2.x),
                    "X extremum not on-curve: ({}, {}, {})",
                    p0.x,
                    p1.x,
                    p2.x
                );
                assert!(
                    p1.y >= p0.y.min(p2.y) && p1.y <= p0.y.max(p2.y),
                    "Y extremum not on-curve: ({}, {}, {})",
                    p0.y,
                    p1.y,
                    p2.y
                );
            }
        }
    }

    // 3. Post-shear 100% X+Y cardinal extrema across upright & italic Mono ASCII.
    for style in [FontStyle::Upright, FontStyle::Italic] {
        let glyphs = build_latin_and_symbols(FontWeight::Regular, style, GlyphMetricMode::Mono);
        for cp in 0x21u32..=0x7Eu32 {
            let g = glyphs
                .iter()
                .find(|g| g.codepoints.contains(&cp))
                .unwrap_or_else(|| panic!("missing U+{cp:04X}"));
            for c in &g.outline.contours {
                let m = c.0.len();
                for i in 0..m {
                    let p0 = c.0[i];
                    let p1 = c.0[(i + 1) % m];
                    if p0.on_curve && !p1.on_curve {
                        let p2 = c.0[(i + 2) % m];
                        if p2.on_curve {
                            assert!(
                                p1.x >= p0.x.min(p2.x) && p1.x <= p0.x.max(p2.x),
                                "U+{cp:04X} ({style:?}) X-extremum off-curve: {}, {}, {}",
                                p0.x,
                                p1.x,
                                p2.x
                            );
                            assert!(
                                p1.y >= p0.y.min(p2.y) && p1.y <= p0.y.max(p2.y),
                                "U+{cp:04X} ({style:?}) Y-extremum off-curve: {}, {}, {}",
                                p0.y,
                                p1.y,
                                p2.y
                            );
                        }
                    }
                }
            }
        }
    }

    // 4. Italic hhea.caretSlopeRun matches ITALIC_SLANT_TAN (167), OVERLAP_SIMPLE set on 'O'.
    let variants = build_all_variants().unwrap_or_else(|e| panic!("build_all_variants: {e}"));
    let italic = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhMonoNerdFont-Italic.ttf")
        .unwrap_or_else(|| panic!("missing SharbhMonoNerdFont-Italic.ttf"));
    let it_tables = parse_sfnt_tables(&italic.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    let hhea = table_slice(&italic.bytes, &it_tables, b"hhea").unwrap_or(&[]);
    let slope_run = i16::from_be_bytes([hhea[20], hhea[21]]);
    assert_eq!(slope_run, (1000.0 * ITALIC_SLANT_TAN).round() as i16);
    assert_eq!(slope_run, 167);
    let head = table_slice(&italic.bytes, &it_tables, b"head").unwrap_or(&[]);
    let loca = table_slice(&italic.bytes, &it_tables, b"loca").unwrap_or(&[]);
    let glyf = table_slice(&italic.bytes, &it_tables, b"glyf").unwrap_or(&[]);
    let cmap = parse_cmap_map(table_slice(&italic.bytes, &it_tables, b"cmap").unwrap_or(&[]))
        .unwrap_or_else(|e| panic!("cmap: {e}"));
    let o_gid = *cmap.get(&(b'O' as u32)).unwrap_or(&0) as usize;
    let loc_fmt = read_u16(head, 50).unwrap_or(1);
    let o_off = if loc_fmt == 0 {
        usize::from(read_u16(loca, o_gid * 2).unwrap_or(0)) * 2
    } else {
        read_u32(loca, o_gid * 4).unwrap_or(0) as usize
    };
    let n_cont = i16::from_be_bytes([glyf[o_off], glyf[o_off + 1]]) as usize;
    assert!(n_cont >= 2);
    let first_flag = glyf[o_off + 10 + n_cont * 2 + 2];
    assert_ne!(
        first_flag & 0x40,
        0,
        "multi-contour 'O' must set OVERLAP_SIMPLE (0x40)"
    );

    // 5. Specimen HTML includes side-by-side Dark/Light 12/13/14/16 px stress cards.
    let html = render_specimen_html(&variants);
    for needle in [
        "Side-by-Side Readability Stress Test",
        "cmp-dark",
        "cmp-light",
        "font-size:12px;",
        "font-size:13px;",
        "font-size:14px;",
        "font-size:16px;",
        "0O 1lI rn m w",
    ] {
        assert!(html.contains(needle), "specimen missing `{needle}`");
    }
}

#[test]
fn wave9_phase1_declarative_mono_zero_overlap_point_compat_and_stems() {
    use srx_font::masters::{
        MonoMetrics, build_mono_ascii_master, compile_master, interpolate_master,
        ligatures::build_mono_ligature_master,
    };
    use srx_font::outline::{Contour, GlyphOutline};

    fn flatten_contour(c: &Contour) -> Vec<(f64, f64)> {
        let n = c.0.len();
        if n < 3 {
            return Vec::new();
        }
        let start = c.0.iter().position(|p| p.on_curve).unwrap_or(0);
        let mut exp: Vec<srx_font::outline::Point> = Vec::with_capacity(n + 4);
        for i in 0..n {
            let cur = c.0[(start + i) % n];
            if let Some(prev) = exp.last().copied()
                && !prev.on_curve
                && !cur.on_curve
            {
                exp.push(srx_font::outline::Point::on(
                    ((i32::from(prev.x) + i32::from(cur.x)) / 2) as i16,
                    ((i32::from(prev.y) + i32::from(cur.y)) / 2) as i16,
                ));
            }
            exp.push(cur);
        }
        let m = exp.len();
        let mut poly: Vec<(f64, f64)> = Vec::with_capacity(m * 4);
        let mut i = 0;
        while i < m {
            let p0 = exp[i];
            let p1 = exp[(i + 1) % m];
            if p1.on_curve {
                let a = (f64::from(p0.x), f64::from(p0.y));
                if poly
                    .last()
                    .is_none_or(|&(lx, ly)| (lx - a.0).abs() > 0.5 || (ly - a.1).abs() > 0.5)
                {
                    poly.push(a);
                }
                i += 1;
            } else {
                let p2 = exp[(i + 2) % m];
                for s in 0..16 {
                    let t = (s as f64) / 16.0;
                    let mt = 1.0 - t;
                    let x = mt * mt * f64::from(p0.x)
                        + 2.0 * mt * t * f64::from(p1.x)
                        + t * t * f64::from(p2.x);
                    let y = mt * mt * f64::from(p0.y)
                        + 2.0 * mt * t * f64::from(p1.y)
                        + t * t * f64::from(p2.y);
                    if poly
                        .last()
                        .is_none_or(|&(lx, ly)| (lx - x).abs() > 0.5 || (ly - y).abs() > 0.5)
                    {
                        poly.push((x, y));
                    }
                }
                i += 2;
            }
        }
        while poly.len() > 2 {
            let first = poly[0];
            let last = poly[poly.len() - 1];
            if (first.0 - last.0).abs() <= 0.5 && (first.1 - last.1).abs() <= 0.5 {
                poly.pop();
            } else {
                break;
            }
        }
        poly
    }

    fn orient(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
        (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
    }

    fn proper_cross(a: (f64, f64), b: (f64, f64), c: (f64, f64), d: (f64, f64)) -> bool {
        let eps = 1e-4;
        let ab_x_min = a.0.min(b.0) - eps;
        let ab_x_max = a.0.max(b.0) + eps;
        let cd_x_min = c.0.min(d.0) - eps;
        let cd_x_max = c.0.max(d.0) + eps;
        if ab_x_max < cd_x_min || cd_x_max < ab_x_min {
            return false;
        }
        let ab_y_min = a.1.min(b.1) - eps;
        let ab_y_max = a.1.max(b.1) + eps;
        let cd_y_min = c.1.min(d.1) - eps;
        let cd_y_max = c.1.max(d.1) + eps;
        if ab_y_max < cd_y_min || cd_y_max < ab_y_min {
            return false;
        }
        let o1 = orient(a, b, c);
        let o2 = orient(a, b, d);
        let o3 = orient(c, d, a);
        let o4 = orient(c, d, b);
        (o1 * o2 < -1e-2) && (o3 * o4 < -1e-2)
    }

    fn point_in_poly(pt: (f64, f64), poly: &[(f64, f64)]) -> bool {
        let mut inside = false;
        let n = poly.len();
        let mut j = n - 1;
        for i in 0..n {
            let (xi, yi) = poly[i];
            let (xj, yj) = poly[j];
            if ((yi > pt.1) != (yj > pt.1)) && (pt.0 < (xj - xi) * (pt.1 - yi) / (yj - yi) + xi) {
                inside = !inside;
            }
            j = i;
        }
        inside
    }

    fn check_outline(label: &str, outline: &GlyphOutline) {
        // 1. Cardinal extrema check.
        for (ci, c) in outline.contours.iter().enumerate() {
            let m = c.0.len();
            for i in 0..m {
                let p0 = c.0[i];
                let p1 = c.0[(i + 1) % m];
                if p0.on_curve && !p1.on_curve {
                    let p2 = c.0[(i + 2) % m];
                    if p2.on_curve {
                        assert!(
                            p1.x >= p0.x.min(p2.x) && p1.x <= p0.x.max(p2.x),
                            "{label} c{ci} X-extremum off-curve: {}, {}, {}",
                            p0.x,
                            p1.x,
                            p2.x
                        );
                        assert!(
                            p1.y >= p0.y.min(p2.y) && p1.y <= p0.y.max(p2.y),
                            "{label} c{ci} Y-extremum off-curve: {}, {}, {}",
                            p0.y,
                            p1.y,
                            p2.y
                        );
                    }
                }
            }
        }
        // 2. Flatten and check self-intersection, contour-contour overlap, and same-winding nesting.
        let polys: Vec<(bool, Vec<(f64, f64)>)> = outline
            .contours
            .iter()
            .map(|c| (c.signed_area_2x() < 0.0, flatten_contour(c)))
            .filter(|(_, p)| p.len() >= 3)
            .collect();
        for (ci, (_, poly)) in polys.iter().enumerate() {
            let n = poly.len();
            for i in 0..n {
                let a = poly[i];
                let b = poly[(i + 1) % n];
                for j in (i + 2)..n {
                    if i == 0 && j == n - 1 {
                        continue;
                    }
                    let c = poly[j];
                    let d = poly[(j + 1) % n];
                    assert!(
                        !proper_cross(a, b, c, d),
                        "{label} c{ci} self-intersects: ({a:?}-{b:?}) x ({c:?}-{d:?})"
                    );
                }
            }
        }
        for i in 0..polys.len() {
            for j in (i + 1)..polys.len() {
                let (cw_i, ref pi) = polys[i];
                let (cw_j, ref pj) = polys[j];
                for a_idx in 0..pi.len() {
                    let a = pi[a_idx];
                    let b = pi[(a_idx + 1) % pi.len()];
                    for b_idx in 0..pj.len() {
                        let c = pj[b_idx];
                        let d = pj[(b_idx + 1) % pj.len()];
                        assert!(
                            !proper_cross(a, b, c, d),
                            "{label} contour overlap c{i} x c{j}: ({a:?}-{b:?}) x ({c:?}-{d:?})"
                        );
                    }
                }
                if cw_i == cw_j {
                    // Valid TrueType islands (e.g. slashed '0') place a CW contour strictly inside
                    // an intervening CCW hole that is itself inside the outer CW contour.
                    let nested_i_in_j = point_in_poly(pi[0], pj);
                    let nested_j_in_i = point_in_poly(pj[0], pi);
                    if nested_i_in_j {
                        let has_hole = polys.iter().enumerate().any(|(k, &(cw_k, ref pk))| {
                            k != i
                                && k != j
                                && cw_k != cw_i
                                && point_in_poly(pi[0], pk)
                                && point_in_poly(pk[0], pj)
                        });
                        assert!(
                            has_hole,
                            "{label} same-winding nesting c{i} inside c{j} (cw={cw_i}) without intervening hole"
                        );
                    } else if nested_j_in_i {
                        let has_hole = polys.iter().enumerate().any(|(k, &(cw_k, ref pk))| {
                            k != i
                                && k != j
                                && cw_k != cw_i
                                && point_in_poly(pj[0], pk)
                                && point_in_poly(pk[0], pi)
                        });
                        assert!(
                            has_hole,
                            "{label} same-winding nesting c{j} inside c{i} (cw={cw_i}) without intervening hole"
                        );
                    }
                }
            }
        }
    }

    // 1. Stem-width and contrast gates.
    let m_reg = MonoMetrics::for_weight(FontWeight::Regular);
    let m_bold = MonoMetrics::for_weight(FontWeight::Bold);
    assert!((186.0..=206.0).contains(&m_reg.v));
    assert!((158.0..=178.0).contains(&m_reg.h));
    let reg_contrast = m_reg.h / m_reg.v;
    assert!(
        (0.82..=0.88).contains(&reg_contrast),
        "reg contrast {reg_contrast}"
    );
    assert!((276.0..=304.0).contains(&m_bold.v));
    let bold_ratio = m_bold.v / m_reg.v;
    assert!(
        (1.42..=1.56).contains(&bold_ratio),
        "bold/reg ratio {bold_ratio}"
    );

    // 2. All 94 printable Mono ASCII × 4 styles + interpolated Medium (500).
    let mut failures = Vec::new();
    let check_panic = |label: String, o: &GlyphOutline, failures: &mut Vec<String>| {
        let res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_outline(&label, o)));
        if let Err(payload) = res {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "unknown panic".to_owned());
            failures.push(msg);
        }
    };

    for cp in 0x21u32..=0x7Eu32 {
        let ch = char::from_u32(cp).unwrap_or('?');
        for cursive in [false, true] {
            let reg = build_mono_ascii_master(ch, FontWeight::Regular, cursive);
            let bold = build_mono_ascii_master(ch, FontWeight::Bold, cursive);
            let med = match interpolate_master(&reg, &bold, 0.333) {
                Ok(g) => g,
                Err(e) => {
                    failures.push(format!("ASCII '{ch}' (cursive={cursive}) interp: {e}"));
                    continue;
                }
            };
            let style = if cursive {
                FontStyle::Italic
            } else {
                FontStyle::Upright
            };
            check_panic(
                format!("ASCII '{ch}' reg {style:?}"),
                &compile_master(&reg, style),
                &mut failures,
            );
            check_panic(
                format!("ASCII '{ch}' bold {style:?}"),
                &compile_master(&bold, style),
                &mut failures,
            );
            check_panic(
                format!("ASCII '{ch}' med {style:?}"),
                &compile_master(&med, style),
                &mut failures,
            );
        }
    }

    // 3. All 19 coding ligatures × 4 styles + interpolated Medium (500).
    let lig_seqs = [
        "===", "<->", "..=", "->", "=>", "<-", "::", "|>", "<|", "!=", "==", "<=", ">=", "..",
        "&&", "||", "//", "/*", "*/",
    ];
    for seq in lig_seqs {
        let reg = build_mono_ligature_master(seq, m_reg);
        let bold = build_mono_ligature_master(seq, m_bold);
        let med = match interpolate_master(&reg, &bold, 0.333) {
            Ok(g) => g,
            Err(e) => {
                failures.push(format!("lig '{seq}' interp: {e}"));
                continue;
            }
        };
        for style in [FontStyle::Upright, FontStyle::Italic] {
            check_panic(
                format!("lig '{seq}' reg {style:?}"),
                &compile_master(&reg, style),
                &mut failures,
            );
            check_panic(
                format!("lig '{seq}' bold {style:?}"),
                &compile_master(&bold, style),
                &mut failures,
            );
            check_panic(
                format!("lig '{seq}' med {style:?}"),
                &compile_master(&med, style),
                &mut failures,
            );
        }
    }

    assert!(
        failures.is_empty(),
        "Phase 1 geometry/interpolation failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );

    // 4. Horizontal scanline stem checks on upright Regular H, I, l, n, o, t, 0 + 't' left crossbar.
    let measure_spans_at_y = |ch: char, y: f64| -> Vec<(f64, f64)> {
        let o = compile_master(
            &build_mono_ascii_master(ch, FontWeight::Regular, false),
            FontStyle::Upright,
        );
        let mut xs = Vec::new();
        for c in &o.contours {
            let poly = flatten_contour(c);
            let n = poly.len();
            for i in 0..n {
                let (x0, y0) = poly[i];
                let (x1, y1) = poly[(i + 1) % n];
                if (y0 <= y && y1 > y) || (y1 <= y && y0 > y) {
                    let t = (y - y0) / (y1 - y0);
                    xs.push(x0 + t * (x1 - x0));
                }
            }
        }
        xs.sort_by(f64::total_cmp);
        xs.as_chunks::<2>().0.iter().map(|&[a, b]| (a, b)).collect()
    };
    for (ch, y) in [
        ('H', 400.0),
        ('I', 700.0),
        ('l', 700.0),
        ('n', 400.0),
        ('o', 560.0),
        ('t', 450.0),
        ('0', 750.0),
    ] {
        let spans = measure_spans_at_y(ch, y);
        assert!(!spans.is_empty(), "no scanline spans for '{ch}' at y={y}");
        let stem_w = spans[0].1 - spans[0].0;
        assert!(
            stem_w >= 184.0,
            "Regular '{ch}' left stem width {stem_w:.1} < 184 at y={y} (spans={spans:?})"
        );
    }
    let t_stem = measure_spans_at_y('t', 450.0);
    let t_bar = measure_spans_at_y('t', 1050.0);
    let t_left_ext = t_stem[0].0 - t_bar[0].0;
    assert!(
        t_left_ext >= 140.0,
        "Regular 't' left crossbar extension {t_left_ext:.1} < 140 funits (stem={t_stem:?}, bar={t_bar:?})"
    );
}

#[test]
fn wave9_phase2_declarative_sans_zero_overlap_point_compat_and_metrics() {
    use srx_font::masters::sans::{
        SansMetrics, build_sans_ascii_master, compile_sans_ascii_upright,
        digits::SANS_DIGIT_ADVANCE,
    };
    use srx_font::masters::{compile_master, interpolate_master};
    use srx_font::outline::{Contour, GlyphOutline, Point};
    use srx_font::sfnt::read_u32;

    fn flatten_contour(c: &Contour) -> Vec<(f64, f64)> {
        let n = c.0.len();
        if n < 3 {
            return Vec::new();
        }
        let start = c.0.iter().position(|p| p.on_curve).unwrap_or(0);
        let mut exp: Vec<Point> = Vec::with_capacity(n + 4);
        for i in 0..n {
            let cur = c.0[(start + i) % n];
            if let Some(prev) = exp.last().copied()
                && !prev.on_curve
                && !cur.on_curve
            {
                exp.push(Point::on(
                    ((i32::from(prev.x) + i32::from(cur.x)) / 2) as i16,
                    ((i32::from(prev.y) + i32::from(cur.y)) / 2) as i16,
                ));
            }
            exp.push(cur);
        }
        let m = exp.len();
        let mut poly: Vec<(f64, f64)> = Vec::with_capacity(m * 4);
        let mut i = 0;
        while i < m {
            let p0 = exp[i];
            let p1 = exp[(i + 1) % m];
            if p1.on_curve {
                let a = (f64::from(p0.x), f64::from(p0.y));
                if poly
                    .last()
                    .is_none_or(|&(lx, ly)| (lx - a.0).abs() > 0.5 || (ly - a.1).abs() > 0.5)
                {
                    poly.push(a);
                }
                i += 1;
            } else {
                let p2 = exp[(i + 2) % m];
                for s in 0..16 {
                    let t = (s as f64) / 16.0;
                    let mt = 1.0 - t;
                    let x = mt * mt * f64::from(p0.x)
                        + 2.0 * mt * t * f64::from(p1.x)
                        + t * t * f64::from(p2.x);
                    let y = mt * mt * f64::from(p0.y)
                        + 2.0 * mt * t * f64::from(p1.y)
                        + t * t * f64::from(p2.y);
                    if poly
                        .last()
                        .is_none_or(|&(lx, ly)| (lx - x).abs() > 0.5 || (ly - y).abs() > 0.5)
                    {
                        poly.push((x, y));
                    }
                }
                i += 2;
            }
        }
        while poly.len() > 2 {
            let first = poly[0];
            let last = poly[poly.len() - 1];
            if (first.0 - last.0).abs() <= 0.5 && (first.1 - last.1).abs() <= 0.5 {
                poly.pop();
            } else {
                break;
            }
        }
        poly
    }

    fn orient(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
        (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
    }

    fn proper_cross(a: (f64, f64), b: (f64, f64), c: (f64, f64), d: (f64, f64)) -> bool {
        let eps = 1e-4;
        if a.0.max(b.0) + eps < c.0.min(d.0) - eps || c.0.max(d.0) + eps < a.0.min(b.0) - eps {
            return false;
        }
        if a.1.max(b.1) + eps < c.1.min(d.1) - eps || c.1.max(d.1) + eps < a.1.min(b.1) - eps {
            return false;
        }
        let o1 = orient(a, b, c);
        let o2 = orient(a, b, d);
        let o3 = orient(c, d, a);
        let o4 = orient(c, d, b);
        (o1 * o2 < -1e-2) && (o3 * o4 < -1e-2)
    }

    fn point_in_poly(pt: (f64, f64), poly: &[(f64, f64)]) -> bool {
        let mut inside = false;
        let n = poly.len();
        let mut j = n - 1;
        for i in 0..n {
            let (xi, yi) = poly[i];
            let (xj, yj) = poly[j];
            if ((yi > pt.1) != (yj > pt.1)) && (pt.0 < (xj - xi) * (pt.1 - yi) / (yj - yi) + xi) {
                inside = !inside;
            }
            j = i;
        }
        inside
    }

    fn check_outline(label: &str, outline: &GlyphOutline) {
        for (ci, c) in outline.contours.iter().enumerate() {
            let m = c.0.len();
            for i in 0..m {
                let p0 = c.0[i];
                let p1 = c.0[(i + 1) % m];
                if p0.on_curve && !p1.on_curve {
                    let p2 = c.0[(i + 2) % m];
                    if p2.on_curve {
                        assert!(
                            p1.x >= p0.x.min(p2.x) && p1.x <= p0.x.max(p2.x),
                            "{label} c{ci} X-extremum off-curve: {}, {}, {}",
                            p0.x,
                            p1.x,
                            p2.x
                        );
                        assert!(
                            p1.y >= p0.y.min(p2.y) && p1.y <= p0.y.max(p2.y),
                            "{label} c{ci} Y-extremum off-curve: {}, {}, {}",
                            p0.y,
                            p1.y,
                            p2.y
                        );
                    }
                }
            }
        }
        let polys: Vec<(bool, Vec<(f64, f64)>)> = outline
            .contours
            .iter()
            .map(|c| (c.signed_area_2x() < 0.0, flatten_contour(c)))
            .filter(|(_, p)| p.len() >= 3)
            .collect();
        for (ci, (_, poly)) in polys.iter().enumerate() {
            let n = poly.len();
            for i in 0..n {
                let a = poly[i];
                let b = poly[(i + 1) % n];
                for j in (i + 2)..n {
                    if i == 0 && j == n - 1 {
                        continue;
                    }
                    let c = poly[j];
                    let d = poly[(j + 1) % n];
                    assert!(
                        !proper_cross(a, b, c, d),
                        "{label} c{ci} self-intersects: ({a:?}-{b:?}) x ({c:?}-{d:?})"
                    );
                }
            }
        }
        for i in 0..polys.len() {
            for j in (i + 1)..polys.len() {
                let (cw_i, ref pi) = polys[i];
                let (cw_j, ref pj) = polys[j];
                for a_idx in 0..pi.len() {
                    let a = pi[a_idx];
                    let b = pi[(a_idx + 1) % pi.len()];
                    for b_idx in 0..pj.len() {
                        let c = pj[b_idx];
                        let d = pj[(b_idx + 1) % pj.len()];
                        assert!(
                            !proper_cross(a, b, c, d),
                            "{label} contour overlap c{i} x c{j}: ({a:?}-{b:?}) x ({c:?}-{d:?})"
                        );
                    }
                }
                if cw_i == cw_j {
                    let nested_i_in_j = point_in_poly(pi[0], pj);
                    let nested_j_in_i = point_in_poly(pj[0], pi);
                    if nested_i_in_j {
                        let has_hole = polys.iter().enumerate().any(|(k, &(cw_k, ref pk))| {
                            k != i
                                && k != j
                                && cw_k != cw_i
                                && point_in_poly(pi[0], pk)
                                && point_in_poly(pk[0], pj)
                        });
                        assert!(
                            has_hole,
                            "{label} same-winding nesting c{i} inside c{j} (cw={cw_i}) without intervening hole"
                        );
                    } else if nested_j_in_i {
                        let has_hole = polys.iter().enumerate().any(|(k, &(cw_k, ref pk))| {
                            k != i
                                && k != j
                                && cw_k != cw_i
                                && point_in_poly(pj[0], pk)
                                && point_in_poly(pk[0], pi)
                        });
                        assert!(
                            has_hole,
                            "{label} same-winding nesting c{j} inside c{i} (cw={cw_i}) without intervening hole"
                        );
                    }
                }
            }
        }
    }

    // 1. UI-Sans metrics gates.
    let s_reg = SansMetrics::for_weight(FontWeight::Regular);
    let s_bold = SansMetrics::for_weight(FontWeight::Bold);
    assert_eq!(s_reg.xh, 1096.0);
    assert_eq!(s_bold.xh, 1096.0);
    assert_eq!(s_reg.cap, 1496.0);
    assert_eq!(SANS_DIGIT_ADVANCE, 1140);
    assert!((184.0..=200.0).contains(&s_reg.v));
    assert!((258.0..=274.0).contains(&s_bold.v));

    // 2. All 94 printable UI-Sans ASCII × Reg/Bold/Med(0.333) × Upright/Italic (564 outlines).
    let mut failures = Vec::new();
    let check_panic = |label: String, o: &GlyphOutline, failures: &mut Vec<String>| {
        let res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_outline(&label, o)));
        if let Err(payload) = res {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "unknown panic".to_owned());
            failures.push(msg);
        }
    };
    let mut checked = 0usize;
    for cp in 0x21u32..=0x7Eu32 {
        let ch = char::from_u32(cp).unwrap_or('?');
        for cursive in [false, true] {
            let reg = build_sans_ascii_master(ch, FontWeight::Regular, cursive);
            let bold = build_sans_ascii_master(ch, FontWeight::Bold, cursive);
            assert_eq!(
                reg.advance, bold.advance,
                "UI-Sans '{ch}' (cursive={cursive}) Reg/Bold advance mismatch: {} vs {}",
                reg.advance, bold.advance
            );
            let med = match interpolate_master(&reg, &bold, 0.333) {
                Ok(g) => g,
                Err(e) => {
                    failures.push(format!("Sans '{ch}' (cursive={cursive}) interp: {e}"));
                    continue;
                }
            };
            let style = if cursive {
                FontStyle::Italic
            } else {
                FontStyle::Upright
            };
            check_panic(
                format!("Sans '{ch}' reg {style:?}"),
                &compile_master(&reg, style),
                &mut failures,
            );
            check_panic(
                format!("Sans '{ch}' bold {style:?}"),
                &compile_master(&bold, style),
                &mut failures,
            );
            check_panic(
                format!("Sans '{ch}' med {style:?}"),
                &compile_master(&med, style),
                &mut failures,
            );
            checked += 3;
        }
    }
    assert_eq!(checked, 564);
    assert!(
        failures.is_empty(),
        "Phase 2 UI-Sans geometry/interpolation failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );

    // 3. Proportional width ordering and tabular digit alignment.
    let adv = |ch: char| compile_sans_ascii_upright(ch, FontWeight::Regular, false).0;
    assert!(
        adv('i') < adv('t')
            && adv('t') < adv('n')
            && adv('n') < adv('O')
            && adv('O') < adv('M')
            && adv('M') < adv('W'),
        "unexpected UI-Sans advance order: i={} t={} n={} O={} M={} W={}",
        adv('i'),
        adv('t'),
        adv('n'),
        adv('O'),
        adv('M'),
        adv('W')
    );
    for d in '0'..='9' {
        assert_eq!(
            adv(d),
            SANS_DIGIT_ADVANCE,
            "UI-Sans digit '{d}' advance != 1140"
        );
    }

    // 4. Compiled SFNT preserves kern/GPOS/GSUB and unhinted gasp, and specimen showcases UI-Sans.
    let variants = build_all_variants().unwrap_or_else(|e| panic!("build_all_variants: {e}"));
    let sans = variants
        .iter()
        .find(|v| v.spec.filename == "SharbhNerdFont-Regular.ttf")
        .unwrap_or_else(|| panic!("missing SharbhNerdFont-Regular.ttf"));
    assert!(sans.audit.kern_pair_count >= 220);
    assert!(sans.audit.gpos_lookup_count > 0);
    assert!(sans.audit.gsub_lookup_count > 0);
    let tables = parse_sfnt_tables(&sans.bytes).unwrap_or_else(|e| panic!("tables: {e}"));
    assert!(table_slice(&sans.bytes, &tables, b"kern").is_ok());
    assert!(table_slice(&sans.bytes, &tables, b"GPOS").is_ok());
    assert!(table_slice(&sans.bytes, &tables, b"GSUB").is_ok());
    let head = table_slice(&sans.bytes, &tables, b"head").unwrap_or(&[]);
    assert_eq!(read_u32(head, 0).unwrap_or(0), 0x0001_0000);
    let html = render_specimen_html(&variants);
    for needle in [
        "font-synthesis: none;",
        "Sharbh UI-Sans",
        "Wave 9 Phase 2",
        "Tabular: 1111111111 / 8888888888",
    ] {
        assert!(html.contains(needle), "specimen missing `{needle}`");
    }
}
