use srx_docgen::sha256::{sha256_hex, sha256_lf_normalized_hex, sha256_manifest_files_hex};
use srx_docgen::tokens::{
    APCA_LC_CODE_MIN, APCA_LC_HC_MIN, APCA_LC_UI_MIN, C8_LUT_MAX_ENTRIES, CvdKind, FAMILY_COUNT,
    ResolvedColor, Rgb8, THEME_COUNT, apca_lc, apca_lc_abs, audit_sbc_quantized_tokens,
    blend_linear_srgb, blend_srgb, build_c8_theme_lut, clamp_chroma_to_srgb, contrast_ratio,
    cvd_delta_e_ok, pack_rgb565, parse_brand_tokens, parse_tokens_toml, quantize_ansi256,
    quantize_rgb565_with_ink_cap, rgb8_to_oklch, solve_scrim_alpha_min, unpack_rgb565,
};
use srx_docgen::{check_all, sync_repo};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_repo(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-docgen-brand-{name}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).ok();
    dir
}

fn load_live_brand_sources(root: &Path) -> (String, Vec<(String, String)>) {
    let manifest = fs::read_to_string(root.join("brand/tokens.toml"))
        .unwrap_or_else(|e| panic!("read tokens.toml failed: {e}"));
    let mut paths = Vec::new();
    let themes_dir = root.join("brand/themes");
    for entry in fs::read_dir(&themes_dir).unwrap_or_else(|e| panic!("read themes dir: {e}")) {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut entries = Vec::new();
    for path in paths {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        entries.push((rel, text));
    }
    (manifest, entries)
}

#[test]
fn sha256_matches_nist_vectors_and_multi_file_manifest() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_lf_normalized_hex("a\r\nb\r\n"),
        sha256_lf_normalized_hex("a\nb\n")
    );
    let h1 = sha256_manifest_files_hex(&[("b.toml", "x\r\n"), ("a.toml", "y\n")]);
    let h2 = sha256_manifest_files_hex(&[("a.toml", "y\r\n"), ("b.toml", "x\n")]);
    assert_eq!(h1, h2);
    let h3 = sha256_manifest_files_hex(&[("a.toml", "y\n"), ("b.toml", "z\n")]);
    assert_ne!(h1, h3);
}

#[test]
fn oklch_golden_vectors_round_trip_exactly() {
    let vectors = [
        ("obsidian-slate", [0.176, 0.014, 258.4], (13, 17, 23)),
        ("forged-rust", [0.646, 0.194, 41.1], (234, 88, 13)),
        ("emerald-seal", [0.627, 0.170, 149.2], (22, 163, 74)),
        ("storm-cobalt", [0.754, 0.139, 232.7], (56, 189, 248)),
        ("silver-crescent", [0.984, 0.003, 247.9], (248, 250, 252)),
        ("gamut-clamp", [0.650, 0.350, 41.1], (238, 87, 0)),
    ];
    for (name, lch, expected) in vectors {
        let got = clamp_chroma_to_srgb(lch[0], lch[1], lch[2]);
        assert_eq!(
            got.to_array_tuple(),
            expected,
            "vector mismatch for {name}: got {got:?}, expected {expected:?}"
        );
    }
}

#[test]
fn wcag_contrast_and_srgb_alpha_blend_match_reference() {
    let emerald_lt = Rgb8 {
        r: 0x15,
        g: 0x80,
        b: 0x3D,
    };
    let elev_lt = Rgb8 {
        r: 0xEE,
        g: 0xF2,
        b: 0xF6,
    };
    let void_lt = Rgb8 {
        r: 0xF6,
        g: 0xF8,
        b: 0xFA,
    };
    let forged = Rgb8 {
        r: 0xEA,
        g: 0x58,
        b: 0x0C,
    };
    let silver = Rgb8 {
        r: 0xF8,
        g: 0xFA,
        b: 0xFC,
    };
    let black = Rgb8 { r: 0, g: 0, b: 0 };
    let white = Rgb8 {
        r: 255,
        g: 255,
        b: 255,
    };

    assert!((contrast_ratio(emerald_lt, elev_lt) - 4.46).abs() < 0.02);
    assert!((contrast_ratio(emerald_lt, void_lt) - 4.71).abs() < 0.02);
    assert!((contrast_ratio(forged, silver) - 3.40).abs() < 0.02);
    assert!((contrast_ratio(black, white) - 21.0).abs() < 0.01);

    let blended = blend_srgb(white, 0.5, black);
    assert_eq!(
        blended,
        Rgb8 {
            r: 128,
            g: 128,
            b: 128
        }
    );
}

#[test]
fn linear_light_scrim_compositing_catches_gamma_srgb_overestimate() {
    let pane = Rgb8 {
        r: 0x0A,
        g: 0x0C,
        b: 0x10,
    };
    let white = Rgb8 {
        r: 255,
        g: 255,
        b: 255,
    };
    let black = Rgb8 { r: 0, g: 0, b: 0 };

    // Gamma-encoded sRGB falsely reports > 8.5:1 while linear-light reports ~3.47:1.
    assert!(contrast_ratio(white, blend_srgb(pane, 0.75, white)) > 8.5);
    assert!((contrast_ratio(white, blend_linear_srgb(pane, 0.75, white)) - 3.47).abs() < 0.05);

    let a45 = solve_scrim_alpha_min(white, pane, 4.5);
    assert!(contrast_ratio(white, blend_linear_srgb(pane, a45, black)) >= 4.5);
    assert!(contrast_ratio(white, blend_linear_srgb(pane, a45, white)) >= 4.5);
    if a45 >= 0.92 {
        assert_eq!(a45, 1.0);
    }

    let a70 = solve_scrim_alpha_min(white, pane, 7.0);
    assert!(contrast_ratio(white, blend_linear_srgb(pane, a70, black)) >= 7.0);
    assert!(contrast_ratio(white, blend_linear_srgb(pane, a70, white)) >= 7.0);
    assert_eq!(a70, 0.91);

    // Above ZONE1_SCRIM_OPAQUE_SNAP (0.92), values snap to opaque 1.0.
    assert_eq!(solve_scrim_alpha_min(white, pane, 8.0), 1.0);
    assert_eq!(
        blend_linear_srgb(white, 0.5, black),
        Rgb8 {
            r: 188,
            g: 188,
            b: 188
        }
    );
}

#[test]
fn machado_cvd_and_ansi256_quantizer_behave_deterministically() {
    let blue = Rgb8 {
        r: 0x38,
        g: 0xBD,
        b: 0xF8,
    };
    let orange = Rgb8 {
        r: 0xF5,
        g: 0x9E,
        b: 0x0B,
    };
    let red = Rgb8 {
        r: 0xCC,
        g: 0x22,
        b: 0x22,
    };
    let green = Rgb8 {
        r: 0x22,
        g: 0xAA,
        b: 0x22,
    };

    assert!(cvd_delta_e_ok(blue, orange, CvdKind::Protan) >= 0.12);
    assert!(cvd_delta_e_ok(blue, orange, CvdKind::Deutan) >= 0.12);
    assert!(cvd_delta_e_ok(red, green, CvdKind::Deutan) < 0.12);

    let q_blue = quantize_ansi256(blue);
    let q_black = quantize_ansi256(Rgb8 { r: 0, g: 0, b: 0 });
    assert!(q_blue >= 16);
    assert_eq!(q_black, 16);
}

#[test]
fn strict_toml_subset_rejects_forbidden_constructs() {
    let cases = [
        (
            "inline-table",
            "schema_version = 2\n[meta]\nfoo = { a = 1 }\n",
        ),
        ("duplicate-key", "schema_version = 2\nschema_version = 2\n"),
        ("duplicate-table", "schema_version = 2\n[meta]\n[meta]\n"),
        (
            "unknown-section",
            "schema_version = 2\n[bogus]\nkey = \"val\"\n",
        ),
        (
            "unquoted-hex",
            "schema_version = 2\n[anchors.hex]\na = #EA580C\n",
        ),
        (
            "nan-float",
            "schema_version = 2\n[ramps.rust]\n\"500\" = [NaN, 0.1, 40.0]\n",
        ),
        (
            "inf-float",
            "schema_version = 2\n[ramps.rust]\n\"500\" = [inf, 0.1, 40.0]\n",
        ),
        (
            "multiline-str",
            "schema_version = 2\n[meta]\nx = \"\"\"hi\"\"\"\n",
        ),
        ("dotted-key", "schema_version = 2\n[meta]\na.b = \"c\"\n"),
        ("date-value", "schema_version = 2\n[meta]\nd = 2026-12-20\n"),
    ];
    for (name, input) in cases {
        let res = parse_tokens_toml(input);
        assert!(res.is_err(), "expected `{name}` to fail strict TOML parse");
    }
}

#[test]
fn schema_v2_rejects_per_theme_safety_capsule_and_asymmetry() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir);
    let (manifest, mut themes) = load_live_brand_sources(root);

    // 1. Per-theme safety_capsule must trigger TOKEN_SAFETY_CAPSULE_DRIFT.
    let mut injected = themes.clone();
    if let Some((rel, text)) = injected
        .iter_mut()
        .find(|(r, _)| r.ends_with("sharbh.toml"))
    {
        let _ = rel;
        text.push_str("\n[themes.sharbh-dark.safety_capsule]\nsafety_locked = false\n");
    }
    let refs: Vec<(&str, &str)> = injected
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let errs = parse_brand_tokens(&manifest, &refs)
        .err()
        .unwrap_or_default();
    assert!(
        errs.iter().any(|e| e.code == "TOKEN_SAFETY_CAPSULE_DRIFT"),
        "expected TOKEN_SAFETY_CAPSULE_DRIFT, got {errs:?}"
    );

    // 2. Dropping a theme file must trigger TOKEN_FAMILY_ASYMMETRY.
    themes.retain(|(r, _)| !r.ends_with("prangri.toml"));
    let refs2: Vec<(&str, &str)> = themes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let errs2 = parse_brand_tokens(&manifest, &refs2)
        .err()
        .unwrap_or_default();
    assert!(
        errs2.iter().any(|e| e.code == "TOKEN_FAMILY_ASYMMETRY"),
        "expected TOKEN_FAMILY_ASYMMETRY, got {errs2:?}"
    );
}

#[test]
fn audits_catch_canvas_collision_camouflage_ansi_collision_and_ink_max_l() {
    use srx_docgen::check::Severity;
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir);
    let (manifest, themes) = load_live_brand_sources(root);

    // Canvas collision + camouflage + ansi256 collision + ink_max_l violation on patra-dark.
    let mut mutated = themes.clone();
    if let Some((_, text)) = mutated.iter_mut().find(|(r, _)| r.ends_with("patra.toml")) {
        *text = text
            .replace("bg_canvas = \"#181512\"", "bg_canvas = \"#0D1117\"")
            .replace("accent_primary = \"#", "accent_primary = \"#FDE68A\" #")
            .replace("fg_primary = \"#", "fg_primary = \"#FFFFFF\" #")
            .replace("ink_max_l = 0.99", "ink_max_l = 0.85")
            .replace("color_2 = \"#", "color_2 = \"#F87171\" #");
    }
    let refs: Vec<(&str, &str)> = mutated
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let tokens = parse_brand_tokens(&manifest, &refs)
        .unwrap_or_else(|e| panic!("expected parse to succeed with audit diags: {e:?}"));
    let err_codes: Vec<&str> = tokens
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.code)
        .collect();
    assert!(
        err_codes.contains(&"TOKEN_CANVAS_COLLISION")
            || err_codes.contains(&"TOKEN_CAMOUFLAGE")
            || err_codes.contains(&"TOKEN_CONTRAST"),
        "expected audit error codes, got {err_codes:?}"
    );
    assert!(
        err_codes.contains(&"TOKEN_CAMOUFLAGE"),
        "expected TOKEN_CAMOUFLAGE, got {err_codes:?}"
    );
    assert!(
        err_codes.contains(&"TOKEN_CONTRAST"),
        "expected TOKEN_CONTRAST for ink_max_l, got {err_codes:?}"
    );
}

#[test]
fn frontmatter_skipping_preserves_one_based_line_numbers() {
    let dir = temp_repo("frontmatter");
    fs::create_dir_all(dir.join("brand")).ok();
    fs::create_dir_all(dir.join("design")).ok();
    fs::write(dir.join("VERSION"), "0.1.0-alpha.1\n").ok();
    fs::write(
        dir.join("design/roadmap.md"),
        "# Roadmap\n\n* **Author:** Test\n* **Version:** `0.1.0-alpha.1`\n* **Status:** Active\n* **Standard:** ASD-STE100 Issue 9\n\n## 3. Partition\n\n| Release | Checkpoint | Count | Crates | Scope |\n| :--- | :--- | ---: | :--- | :--- |\n| **`v0.1.0`** | `0C` | 30 | `a` | All |\n| **`v0.2.0`** | `D` | 4 | `b` | All |\n| **`v0.3.0`** | `E` | 2 | `c` | All |\n| **`v0.4.0`** | `F` | 8 | `d` | All |\n",
    )
    .ok();
    fs::write(
        dir.join("brand/DESIGN.md"),
        "---\nschema_version: 2\ntitle: \"test\"\n---\n# Brand\n\n* **Author:** Test\n* **Version:** `0.1.0-alpha.1`\n* **Status:** Active\n* **Standard:** ASD-STE100 Issue 9\n\n[Missing](./nope.md)\n",
    )
    .ok();

    let (_facts, violations) = check_all(&dir).unwrap_or_else(|e| panic!("check failed: {e}"));
    let broken = violations.iter().find(|v| v.code == "BROKEN_LINK");
    assert!(broken.is_some(), "expected BROKEN_LINK: {violations:?}");
    let line = broken.map(|v| v.line).unwrap_or(0);
    assert_eq!(
        line, 12,
        "expected 1-based line 12 after 4-line front matter"
    );

    let _ = sync_repo(&dir);
    let after = fs::read_to_string(dir.join("brand/DESIGN.md"))
        .unwrap_or_else(|e| panic!("read failed: {e}"));
    assert!(after.starts_with("---\nschema_version: 2\ntitle: \"test\"\n---\n# Brand"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_brand_tokens_validate_and_generated_rs_compiles() {
    use srx_docgen::check::Severity;
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir);
    let (manifest, themes) = load_live_brand_sources(root);
    let refs: Vec<(&str, &str)> = themes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let tokens = parse_brand_tokens(&manifest, &refs)
        .unwrap_or_else(|errs| panic!("parse failed: {errs:?}"));
    assert_eq!(tokens.family_slugs.len(), FAMILY_COUNT);
    assert_eq!(tokens.themes.len(), THEME_COUNT);
    assert_eq!(tokens.safety_capsules.len(), 4);
    let errors: Vec<_> = tokens
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "brand token errors: {errors:?}");

    let gen_rs = root.join("brand/generated/tokens.rs");
    let rendered = tokens.render_tokens_rs();
    fs::create_dir_all(root.join("brand/generated")).ok();
    let check_path = temp_repo("rustc-lib").join("tokens.rs");
    fs::write(&check_path, &rendered).unwrap_or_else(|e| panic!("write temp tokens.rs: {e}"));
    let out_dir = temp_repo("rustc-out");
    let status = std::process::Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2024", "-D", "warnings"])
        .arg("--out-dir")
        .arg(&out_dir)
        .arg(&check_path)
        .status()
        .unwrap_or_else(|e| panic!("rustc failed to spawn: {e}"));
    let _ = fs::remove_dir_all(&out_dir);
    let _ = fs::remove_dir_all(check_path.parent().unwrap_or(root));
    assert!(
        status.success(),
        "generated tokens.rs failed rustc check (live file: {})",
        gen_rs.display()
    );
}

#[test]
fn g13_rgb565_and_c8_lut_quantization_passes_all_22_themes() {
    use srx_docgen::check::Severity;
    assert_eq!(pack_rgb565(Rgb8 { r: 0, g: 0, b: 0 }), 0x0000);
    assert_eq!(
        pack_rgb565(Rgb8 {
            r: 255,
            g: 255,
            b: 255
        }),
        0xffff
    );
    assert_eq!(pack_rgb565(Rgb8 { r: 255, g: 0, b: 0 }), 0xf800);
    assert_eq!(pack_rgb565(Rgb8 { r: 0, g: 255, b: 0 }), 0x07e0);
    assert_eq!(pack_rgb565(Rgb8 { r: 0, g: 0, b: 255 }), 0x001f);
    assert_eq!(unpack_rgb565(0x0000), Rgb8 { r: 0, g: 0, b: 0 });
    assert_eq!(
        unpack_rgb565(0xffff),
        Rgb8 {
            r: 255,
            g: 255,
            b: 255
        }
    );
    assert_eq!(unpack_rgb565(0xf800), Rgb8 { r: 255, g: 0, b: 0 });
    assert_eq!(unpack_rgb565(0x07e0), Rgb8 { r: 0, g: 255, b: 0 });
    assert_eq!(unpack_rgb565(0x001f), Rgb8 { r: 0, g: 0, b: 255 });
    let capped = quantize_rgb565_with_ink_cap(
        Rgb8 {
            r: 248,
            g: 250,
            b: 252,
        },
        0.99,
    );
    assert_eq!(
        capped,
        Rgb8 {
            r: 247,
            g: 251,
            b: 247
        }
    );
    assert!(rgb8_to_oklch(capped)[0] <= 0.990);

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir);
    let (manifest, themes) = load_live_brand_sources(root);
    let refs: Vec<(&str, &str)> = themes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let tokens = parse_brand_tokens(&manifest, &refs)
        .unwrap_or_else(|errs| panic!("parse failed: {errs:?}"));

    let report = audit_sbc_quantized_tokens(&tokens)
        .unwrap_or_else(|err| panic!("sbc quantization audit failed: {err}"));
    assert_eq!(report.theme_count, THEME_COUNT);
    assert!(
        report.max_c8_lut_entries <= C8_LUT_MAX_ENTRIES,
        "max_c8_lut_entries={} exceeded {C8_LUT_MAX_ENTRIES}",
        report.max_c8_lut_entries
    );
    let rgb565_errors: Vec<_> = report
        .rgb565_diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    let c8_errors: Vec<_> = report
        .c8_diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(
        rgb565_errors.is_empty(),
        "G13 RGB565 errors: {rgb565_errors:?}"
    );
    assert!(c8_errors.is_empty(), "G13 C8 LUT errors: {c8_errors:?}");

    // Negative test: > 256 unique colors must fail closed.
    let mut overflow_theme = tokens
        .themes
        .get("sharbh-dark")
        .cloned()
        .unwrap_or_else(|| panic!("missing sharbh-dark"));
    for idx in 0..260u16 {
        let r = (idx & 0xff) as u8;
        let g = ((idx >> 8) & 0xff) as u8;
        overflow_theme.syntax.insert(
            format!("overflow_{idx}"),
            ResolvedColor {
                rgb: Rgb8 { r, g, b: 0x33 },
                oklch: [0.5, 0.1, 120.0],
                file: "synthetic".to_owned(),
                line: 1,
            },
        );
    }
    assert!(build_c8_theme_lut(&overflow_theme).is_err());
}

#[test]
fn apca_w3_vectors_and_regression_gate_catch_low_perceptual_contrast() {
    use srx_docgen::check::Severity;

    let black = Rgb8 { r: 0, g: 0, b: 0 };
    let white = Rgb8 {
        r: 255,
        g: 255,
        b: 255,
    };
    let gray_128 = Rgb8 {
        r: 128,
        g: 128,
        b: 128,
    };
    let obsidian = Rgb8 {
        r: 0x0D,
        g: 0x11,
        b: 0x17,
    };
    let silver = Rgb8 {
        r: 0xF8,
        g: 0xFA,
        b: 0xFC,
    };

    let bow = apca_lc(black, white);
    let wob = apca_lc(white, black);
    assert!(
        bow > 105.0 && bow < 107.0,
        "unexpected black-on-white Lc={bow:.2}"
    );
    assert!(
        wob > -109.0 && wob < -107.0,
        "unexpected white-on-black Lc={wob:.2}"
    );
    assert_eq!(apca_lc(gray_128, gray_128), 0.0);

    let obs_on_sil = apca_lc_abs(obsidian, silver);
    let sil_on_obs = apca_lc_abs(silver, obsidian);
    assert!(
        (obs_on_sil - sil_on_obs).abs() > 0.1,
        "expected APCA polarity asymmetry: {obs_on_sil:.2} vs {sil_on_obs:.2}"
    );
    assert!(obs_on_sil >= APCA_LC_HC_MIN);
    assert!(sil_on_obs >= APCA_LC_HC_MIN);
    const {
        assert!(APCA_LC_UI_MIN < APCA_LC_CODE_MIN && APCA_LC_CODE_MIN < APCA_LC_HC_MIN);
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&manifest_dir);
    let (manifest, themes) = load_live_brand_sources(root);

    // Negative test 1: low-contrast chrome fg_primary on patra-dark triggers TOKEN_APCA.
    let mut mutated_themes = themes.clone();
    if let Some((_, text)) = mutated_themes
        .iter_mut()
        .find(|(r, _)| r.ends_with("patra.toml"))
    {
        *text = text.replacen("fg_primary = \"#F7F1E9\"", "fg_primary = \"#6B7280\"", 1);
    }
    let refs1: Vec<(&str, &str)> = mutated_themes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let tokens1 = parse_brand_tokens(&manifest, &refs1)
        .unwrap_or_else(|e| panic!("expected parse to succeed with APCA chrome diag: {e:?}"));
    assert!(
        tokens1.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.code == "TOKEN_APCA"
                && d.message.contains("patra-dark")
                && d.message.contains("fg_primary")
        }),
        "expected TOKEN_APCA error for patra-dark fg_primary, got {:?}",
        tokens1
            .diagnostics
            .iter()
            .filter(|d| d.code == "TOKEN_APCA")
            .collect::<Vec<_>>()
    );

    // Negative test 2: safety capsule cedar_allow passing WCAG 2.1 (>4.5:1) but failing APCA |Lc| < 75.
    let mutated_manifest =
        manifest.replacen("cedar_allow = \"#67E8F9\"", "cedar_allow = \"#16A34A\"", 1);
    let refs2: Vec<(&str, &str)> = themes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let tokens2 = parse_brand_tokens(&mutated_manifest, &refs2)
        .unwrap_or_else(|e| panic!("expected parse to succeed with APCA capsule diag: {e:?}"));
    assert!(
        tokens2.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.code == "TOKEN_APCA"
                && d.message.contains("cedar_allow")
        }),
        "expected TOKEN_APCA error for cedar_allow, got {:?}",
        tokens2
            .diagnostics
            .iter()
            .filter(|d| d.code == "TOKEN_APCA")
            .collect::<Vec<_>>()
    );
}

#[test]
fn cli_check_summarizes_advisory_warnings_unless_flag_passed()
-> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bin = env!("CARGO_BIN_EXE_srx-docgen");

    let default_out = std::process::Command::new(bin)
        .args(["check", "--repo"])
        .arg(&root)
        .output()?;
    assert!(
        default_out.status.success(),
        "default check failed: {}",
        String::from_utf8_lossy(&default_out.stderr)
    );
    let default_stdout = String::from_utf8_lossy(&default_out.stdout);
    let default_stderr = String::from_utf8_lossy(&default_out.stderr);
    assert!(
        default_stdout.contains("OK:"),
        "expected OK: on stdout, got: {default_stdout}"
    );
    assert!(
        default_stderr.contains("advisory warning(s) suppressed (pass --warnings to list)."),
        "expected suppressed summary line on stderr, got: {default_stderr}"
    );
    assert!(
        !default_stderr.contains("WARN "),
        "expected no verbose WARN lines by default, got: {default_stderr}"
    );

    let verbose_out = std::process::Command::new(bin)
        .args(["check", "--repo"])
        .arg(&root)
        .arg("--warnings")
        .output()?;
    assert!(
        verbose_out.status.success(),
        "verbose check failed: {}",
        String::from_utf8_lossy(&verbose_out.stderr)
    );
    let verbose_stdout = String::from_utf8_lossy(&verbose_out.stdout);
    let verbose_stderr = String::from_utf8_lossy(&verbose_out.stderr);
    assert!(
        verbose_stdout.contains("OK:"),
        "expected OK: on stdout, got: {verbose_stdout}"
    );
    assert!(
        verbose_stderr.contains("WARN ") && verbose_stderr.contains("[TOKEN_CVD]"),
        "expected verbose WARN [TOKEN_CVD] lines with --warnings, got: {verbose_stderr}"
    );
    Ok(())
}

#[test]
fn manikya_commit_1a_validators_and_frontmatter_work() -> Result<(), Box<dyn std::error::Error>> {
    use srx_docgen::tokens::{Rgb8, audit_accent_warn_collision, audit_diff_washout};

    const fn hex(v: u32) -> Rgb8 {
        Rgb8 {
            r: ((v >> 16) & 0xff) as u8,
            g: ((v >> 8) & 0xff) as u8,
            b: (v & 0xff) as u8,
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (manifest, entries) = load_live_brand_sources(&root);
    let refs: Vec<(&str, &str)> = entries
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let base = parse_brand_tokens(&manifest, &refs).map_err(|errs| format!("{errs:?}"))?;
    let fm = base.render_design_frontmatter("0.0.1");
    assert!(
        fm.contains("brand_register_mode: \"dual-register\""),
        "expected brand_register_mode in frontmatter, got:\n{fm}"
    );

    let mut manikya = base.clone();
    let set_chrome = |t: &mut srx_docgen::tokens::ThemeResolved, k: &str, v: u32| {
        if let Some(e) = t.chrome.get_mut(k) {
            e.rgb = hex(v);
        }
    };
    let set_diff = |t: &mut srx_docgen::tokens::ThemeResolved, k: &str, v: u32| {
        if let Some(e) = t.diff.get_mut(k) {
            e.rgb = hex(v);
        }
    };
    if let Some(dark) = manikya.themes.get_mut("sharbh-dark") {
        set_chrome(dark, "bg_recessed", 0x100408);
        set_chrome(dark, "bg_canvas", 0x180C10);
        set_chrome(dark, "bg_elevated", 0x211018);
        set_chrome(dark, "bg_overlay", 0x311421);
        set_chrome(dark, "accent_primary", 0xDC820A);
        set_chrome(dark, "status_warn", 0xEAB308);
        set_diff(dark, "add_bg", 0x16A34A);
        set_diff(dark, "add_word_bg", 0x22C55E);
        set_diff(dark, "del_bg", 0xE11D48);
        set_diff(dark, "del_word_bg", 0xF43F5E);
        set_diff(dark, "change_bg", 0xD97706);
        set_diff(dark, "change_word_bg", 0xF59E0B);
        dark.diff_alpha.insert("add_bg_alpha".to_owned(), 0.26);
        dark.diff_alpha.insert("add_word_bg_alpha".to_owned(), 0.44);
        dark.diff_alpha.insert("del_bg_alpha".to_owned(), 0.26);
        dark.diff_alpha.insert("del_word_bg_alpha".to_owned(), 0.42);
        dark.diff_alpha.insert("change_bg_alpha".to_owned(), 0.24);
        dark.diff_alpha
            .insert("change_word_bg_alpha".to_owned(), 0.42);
        if let Some(e) = dark.cvd_overrides.get_mut("diff_add_bg") {
            e.rgb = hex(0x0369A1);
        }
    }
    if let Some(light) = manikya.themes.get_mut("sharbh-light") {
        set_chrome(light, "bg_recessed", 0xF7E7ED);
        set_chrome(light, "bg_canvas", 0xFFF3F7);
        set_chrome(light, "bg_elevated", 0xEFE0E6);
        set_chrome(light, "bg_overlay", 0xE5D2DA);
        set_chrome(light, "accent_primary", 0x8C4B00);
        set_chrome(light, "status_warn", 0x3B2F00);
        set_diff(light, "add_bg", 0x16A34A);
        set_diff(light, "add_word_bg", 0x15803D);
        set_diff(light, "del_bg", 0xE11D48);
        set_diff(light, "del_word_bg", 0xBE123C);
        set_diff(light, "change_bg", 0xD97706);
        set_diff(light, "change_word_bg", 0xB45309);
        light.diff_alpha.insert("add_bg_alpha".to_owned(), 0.18);
        light
            .diff_alpha
            .insert("add_word_bg_alpha".to_owned(), 0.36);
        light.diff_alpha.insert("del_bg_alpha".to_owned(), 0.18);
        light
            .diff_alpha
            .insert("del_word_bg_alpha".to_owned(), 0.34);
        light.diff_alpha.insert("change_bg_alpha".to_owned(), 0.18);
        light
            .diff_alpha
            .insert("change_word_bg_alpha".to_owned(), 0.34);
        if let Some(e) = light.cvd_overrides.get_mut("diff_add_bg") {
            e.rgb = hex(0x0284C7);
        }
    }

    assert!(
        audit_diff_washout(&manikya, &["sharbh-dark", "sharbh-light"]).is_empty(),
        "expected Manikya diff washout audit to pass: {:?}",
        audit_diff_washout(&manikya, &["sharbh-dark", "sharbh-light"])
    );
    assert!(
        audit_accent_warn_collision(&manikya, &["sharbh-dark", "sharbh-light"]).is_empty(),
        "expected Manikya accent/warn audit to pass: {:?}",
        audit_accent_warn_collision(&manikya, &["sharbh-dark", "sharbh-light"])
    );

    let legacy_washout = audit_diff_washout(&base, &["sharbh-light"]);
    assert!(
        legacy_washout.iter().any(|d| d.code == "TOKEN_DIFF_WASHOUT"),
        "expected TOKEN_DIFF_WASHOUT on legacy sharbh-light"
    );

    let mut collapsed_word = manikya.clone();
    if let Some(dark) = collapsed_word.themes.get_mut("sharbh-dark") {
        dark.diff_alpha.insert("del_word_bg_alpha".to_owned(), 0.28);
        set_diff(dark, "del_word_bg", 0xE11D48);
    }
    assert!(
        audit_diff_washout(&collapsed_word, &["sharbh-dark"])
            .iter()
            .any(|d| d.code == "TOKEN_DIFF_WASHOUT" && d.message.contains("word_bg"))
    );

    let mut cedar_collide = manikya.clone();
    if let Some(dark) = cedar_collide.themes.get_mut("sharbh-dark") {
        set_chrome(dark, "status_warn", 0xFDE68A);
    }
    assert!(
        audit_accent_warn_collision(&cedar_collide, &["sharbh-dark"])
            .iter()
            .any(|d| d.code == "TOKEN_ACCENT_WARN_COLLISION" && d.message.contains("cedar_border"))
    );

    let mut accent_collide = manikya;
    if let Some(dark) = accent_collide.themes.get_mut("sharbh-dark") {
        set_chrome(dark, "status_warn", 0xF59E0B);
    }
    assert!(
        audit_accent_warn_collision(&accent_collide, &["sharbh-dark"])
            .iter()
            .any(|d| d.code == "TOKEN_ACCENT_WARN_COLLISION" && d.message.contains("accent_primary"))
    );
    Ok(())
}
