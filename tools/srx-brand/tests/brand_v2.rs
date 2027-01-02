//! Integration and negative tests covering srx-brand schema v2, optical QA, security, and transitional v1.

use image::{Rgb, RgbImage, Rgba, RgbaImage};
use srx_brand::compositor::{
    FAVICON_HARD_CAP, SOCIAL_PREVIEW_MAX_BYTES, check_gif_no_comments, check_jpeg_markers,
    check_png_chunks, encode_clean_rgba8_png, encode_favicon_png_capped, encode_jpeg_bytes,
    encode_social_preview_capped, qa_check_derived_perimeter, qa_check_master_plate,
    render_vignette_canvas, verify_social_recipes_math_only, wrap_png_as_ico,
};
use srx_brand::manifest::{
    MANIFEST_REL_PATH, check_closed_class_coverage, parse_manifest_v2_yaml,
    render_manifest_v2_yaml,
};
use srx_brand::spec::{PillarKind, SPEC_REL_PATH, parse_spec_yaml};
use srx_brand::svg::{render_svg_plate, validate_svg_hex_palette, validate_svg_security};
use srx_brand::{CheckOptions, SyncOptions, check_brand, sha256_hex, sync_brand};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-brand-v2-{tag}-{nanos}"));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
    Ok(dir)
}

fn clean_plate(w: u32, h: u32, fill_frac: f32) -> RgbaImage {
    let mut img = RgbaImage::from_pixel(w, h, Rgba([0, 0, 0, 0]));
    let fw = (w as f32 * fill_frac).round() as u32;
    let fh = (h as f32 * fill_frac).round() as u32;
    let x0 = (w - fw) / 2;
    let y0 = (h - fh) / 2;
    for y in y0..y0 + fh {
        for x in x0..x0 + fw {
            img.put_pixel(x, y, Rgba([220, 130, 10, 255]));
        }
    }
    img
}

fn sample_spec_yaml(zone: &str, denylist: &str, pillar: &str, mirror_line: &str) -> String {
    format!(
        r##"schema_version: 2
pillar: {pillar}
zone: {zone}
zone1_denylist: {denylist}
theme_file: brand/themes/test.toml
theme_section: "[themes.test-dark.chrome]"
rim_rgb: [56, 189, 248]
artwork_stops: ["#86EFAC", "#38BDF8"]
cut_contour: "#EC008C"
master:
  path: brand/masters/foundry-subject.png
  min_width: 2560
  focal_rect: [0.15, 0.15, 0.70, 0.70]
  target_fill_ratio: [0.58, 0.84]
  icon_fill_ratio: [0.62, 0.84]
  max_centroid_offset: 0.04
plates:
  emblem_full: brand/plates/emblem-full.svg
  emblem_mono: brand/plates/emblem-mono.svg
  lockup_dark: brand/plates/lockup-dark.svg
  lockup_light: brand/plates/lockup-light.svg
  trinity_lockup_dark: null
  trinity_lockup_light: null
  lockup_overlay_png: brand/plates/lockup-overlay.png
  trinity_overlay_png: null
svg_outputs:
  - {{ plate: emblem_full, out: brand/assets/mark.svg, variant: dark }}
  - {{ plate: emblem_mono, out: brand/print/sticker-diecut.svg, variant: print_sticker }}
curated:
  - {{ path: brand/assets/demo.gif, source_master: null }}
delegated:
  - {{ path: brand/themes/test.toml, owner: srx-docgen }}
  - {{ glob: "brand/**/*.md", owner: docs }}
mirrors:
{mirror_line}
"##
    )
}

fn setup_v2_repo(root: &Path, zone: &str, pillar: &str, with_mirror: bool) -> Result<(), String> {
    for d in [
        "brand/masters",
        "brand/plates",
        "brand/assets",
        "brand/print",
        "brand/social",
        "brand/wallpapers",
        "brand/themes",
        "site",
    ] {
        fs::create_dir_all(root.join(d)).map_err(|e| format!("mkdir {d}: {e}"))?;
    }
    let denylist = if zone == "zone1" {
        fs::write(
            root.join("brand/zone1-denylist.yaml"),
            "schema_version: 1\nexempt_prefixes: [\"srx\", \"srx-brand\"]\nzone2_banned: [\"trika\"]\nrust_brand_banned: [\"sharbhdev\"]\nlegacy_urls: [\"github.com/sharbhdev\"]\n",
        )
        .map_err(|e| format!("write denylist: {e}"))?;
        "brand/zone1-denylist.yaml"
    } else {
        "null"
    };
    let mirror_yaml = if with_mirror {
        sample_spec_yaml(
            zone,
            denylist,
            pillar,
            "  - { source: brand/assets/favicon.ico, target: site/favicon.ico }",
        )
    } else {
        sample_spec_yaml(zone, denylist, pillar, "").replace("mirrors:\n\n", "mirrors: []\n")
    };
    fs::write(root.join(SPEC_REL_PATH), mirror_yaml).map_err(|e| format!("write spec: {e}"))?;
    fs::write(
        root.join("brand/themes/test.toml"),
        "[themes.test-dark.chrome]\nbg_recessed = \"#100408\"\nbg_canvas = \"#180C10\"\nfg_primary = \"#F8FAFC\"\nfg_muted = \"#94A3B8\"\naccent_primary = \"#DC820A\"\n",
    )
    .map_err(|e| format!("write theme: {e}"))?;

    let plate = clean_plate(2560, 2560, 0.70);
    fs::write(
        root.join("brand/masters/foundry-subject.png"),
        encode_clean_rgba8_png(&plate)?,
    )
    .map_err(|e| format!("write master: {e}"))?;
    let overlay = RgbaImage::from_pixel(640, 160, Rgba([248, 250, 252, 200]));
    fs::write(
        root.join("brand/plates/lockup-overlay.png"),
        encode_clean_rgba8_png(&overlay)?,
    )
    .map_err(|e| format!("write overlay: {e}"))?;

    let digital_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\"><rect width=\"64\" height=\"64\" fill=\"#000000\" data-slot=\"bg_recessed\"/><circle cx=\"32\" cy=\"32\" r=\"16\" fill=\"#111111\" data-slot=\"accent_primary\"/></svg>";
    let sticker_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 280 280\"><g id=\"artwork\"><rect x=\"20\" y=\"20\" width=\"240\" height=\"240\" fill=\"#111111\" data-slot=\"accent_primary\"/></g><g id=\"cut-contour\"><rect x=\"12\" y=\"12\" width=\"256\" height=\"256\" fill=\"none\" stroke=\"#000000\" data-slot=\"cut_contour\"/></g></svg>";
    for name in ["emblem-full.svg", "lockup-dark.svg", "lockup-light.svg"] {
        fs::write(root.join("brand/plates").join(name), digital_svg)
            .map_err(|e| format!("write {name}: {e}"))?;
    }
    fs::write(root.join("brand/plates/emblem-mono.svg"), sticker_svg)
        .map_err(|e| format!("write emblem-mono: {e}"))?;

    let clean_gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x3B";
    fs::write(root.join("brand/assets/demo.gif"), clean_gif)
        .map_err(|e| format!("write gif: {e}"))?;
    fs::write(
        root.join("brand/ICONOGRAPHY.md"),
        "# Iconography\n<!-- srx:brand:start:inventory_assets -->\n<!-- srx:brand:end:inventory_assets -->\n",
    )
    .map_err(|e| format!("write iconography: {e}"))?;
    Ok(())
}

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sharbh_canvas_matches_brand_tokens_recessed() -> Result<(), String> {
    let sharbh_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../brand/themes/sharbh.toml");
    let text = fs::read_to_string(&sharbh_toml)
        .map_err(|e| format!("read sharbh.toml: {e}"))?;
    let mut in_dark_chrome = false;
    let mut found = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_dark_chrome = t == "[themes.sharbh-dark.chrome]";
            continue;
        }
        if in_dark_chrome && let Some(rest) = t.strip_prefix("bg_recessed = ") {
            found = Some(rest.trim().trim_matches('"').to_ascii_uppercase());
            break;
        }
    }
    let hex = found.ok_or_else(|| "missing bg_recessed".to_owned())?;
    let c = PillarKind::Sharbh.spec().canvas;
    assert_eq!(format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2), hex);
    Ok(())
}

#[test]
fn mandrh_and_tantrh_pillar_specs_match_single_palette_authority() -> Result<(), String> {
    let mandrh = PillarKind::parse("mandrh")?.spec();
    assert_eq!(mandrh.canvas, (11, 13, 20));
    assert_eq!(mandrh.rim, (244, 114, 182));
    assert!(!mandrh.has_trinity_header);

    let tantrh = PillarKind::parse("tantrh")?.spec();
    assert_eq!(tantrh.canvas, (11, 12, 16));
    assert_eq!(tantrh.rim, (212, 175, 55));
    assert!(!tantrh.has_trinity_header);
    Ok(())
}

#[test]
fn chunk_allowlists_reject_metadata_chunks() -> Result<(), String> {
    let img = clean_plate(32, 32, 0.5);
    let png = encode_clean_rgba8_png(&img)?;
    check_png_chunks(&png, "clean.png")?;

    let iend_pos = png.len() - 12;
    let mut dirty = png[..iend_pos].to_vec();
    dirty.extend_from_slice(&0_u32.to_be_bytes());
    dirty.extend_from_slice(b"tEXt");
    dirty.extend_from_slice(&0_u32.to_be_bytes());
    dirty.extend_from_slice(&png[iend_pos..]);
    let err = check_png_chunks(&dirty, "dirty.png").err().ok_or("expected png error")?;
    assert!(err.contains("[BRAND_MASTER_QA]"), "{err}");

    let rgb = RgbImage::from_pixel(32, 32, Rgb([10, 20, 30]));
    let jpg = encode_jpeg_bytes(&rgb, 86)?;
    check_jpeg_markers(&jpg, "clean.jpg")?;
    let mut dirty_jpg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x04, 0x45, 0x78];
    dirty_jpg.extend_from_slice(&jpg[2..]);
    let jerr = check_jpeg_markers(&dirty_jpg, "dirty.jpg").err().ok_or("expected jpg error")?;
    assert!(jerr.contains("[BRAND_MASTER_QA]"), "{jerr}");

    let dirty_gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x21\xFE\x02hi\x00\x3B";
    let gerr = check_gif_no_comments(dirty_gif, "dirty.gif").err().ok_or("expected gif error")?;
    assert!(gerr.contains("[BRAND_MASTER_QA]"), "{gerr}");
    Ok(())
}

#[test]
fn optical_qa_catches_bezel_scale_centroid_and_white_border() -> Result<(), String> {
    let spec = parse_spec_yaml(&sample_spec_yaml("zone2", "null", "sharbh", "").replace("mirrors:\n\n", "mirrors: []\n"))?;

    let small = clean_plate(1024, 1024, 0.70);
    let e1 = qa_check_master_plate(&small, &encode_clean_rgba8_png(&small)?, &spec).err().ok_or("expected small error")?;
    assert!(e1.contains("[BRAND_MASTER_QA]"), "{e1}");

    let mut border = clean_plate(2560, 2560, 0.70);
    border.put_pixel(0, 0, Rgba([255, 255, 255, 255]));
    let e2 = qa_check_master_plate(&border, &encode_clean_rgba8_png(&border)?, &spec).err().ok_or("expected border error")?;
    assert!(e2.contains("[BRAND_MASTER_QA]"), "{e2}");

    let mut bezel = clean_plate(2560, 2560, 0.70);
    for x in 120..2440 {
        bezel.put_pixel(x, 160, Rgba([255, 255, 255, 255]));
    }
    let e3 = qa_check_master_plate(&bezel, &encode_clean_rgba8_png(&bezel)?, &spec).err().ok_or("expected bezel error")?;
    assert!(e3.contains("[BRAND_MASTER_QA]"), "{e3}");

    let tiny_fg = clean_plate(2560, 2560, 0.30);
    let e4 = qa_check_master_plate(&tiny_fg, &encode_clean_rgba8_png(&tiny_fg)?, &spec).err().ok_or("expected fill error")?;
    assert!(e4.contains("[BRAND_MASTER_QA]"), "{e4}");

    let white = RgbImage::from_pixel(128, 128, Rgb([255, 255, 255]));
    let e5 = qa_check_derived_perimeter(&white, (16, 4, 8), (56, 189, 248), "hero.jpg").err().ok_or("expected perim error")?;
    assert!(e5.contains("[BRAND_MASTER_QA]"), "{e5}");

    let good_canvas = render_vignette_canvas(128, 128, (16, 4, 8), (56, 189, 248));
    qa_check_derived_perimeter(&good_canvas, (16, 4, 8), (56, 189, 248), "hero.jpg")?;
    Ok(())
}

#[test]
fn social_preview_fallback_and_favicon_caps() -> Result<(), String> {
    let mut noisy = RgbImage::new(200, 200);
    for y in 0..200_u32 {
        for x in 0..200_u32 {
            noisy.put_pixel(
                x,
                y,
                Rgb([
                    ((x.wrapping_mul(37) ^ y.wrapping_mul(17)) & 0xFF) as u8,
                    ((x.wrapping_mul(13) + y.wrapping_mul(29)) & 0xFF) as u8,
                    ((x.wrapping_mul(7) ^ y.wrapping_mul(53)) & 0xFF) as u8,
                ]),
            );
        }
    }
    let capped = encode_social_preview_capped(&noisy, 60_000)?;
    assert!((capped.len() as u64) < 60_000);
    let fail = encode_social_preview_capped(&noisy, 100).err().ok_or("expected cap error")?;
    assert!(fail.contains("[BRAND_CAP_EXCEEDED]"), "{fail}");

    let fav = encode_favicon_png_capped(&noisy, FAVICON_HARD_CAP)?;
    assert!((fav.len() as u64) <= FAVICON_HARD_CAP);
    let ico = wrap_png_as_ico(&encode_favicon_png_capped(&RgbImage::from_pixel(32, 32, Rgb([1, 2, 3])), FAVICON_HARD_CAP)?)?;
    assert!((ico.len() as u64) <= FAVICON_HARD_CAP);
    assert_eq!(SOCIAL_PREVIEW_MAX_BYTES, 900_000);
    Ok(())
}

#[test]
fn svg_security_print_flatness_and_hex_drift() -> Result<(), String> {
    let spec = parse_spec_yaml(&sample_spec_yaml("zone2", "null", "sharbh", "").replace("mirrors:\n\n", "mirrors: []\n"))?;
    let palette = srx_brand::spec::ThemePalette {
        bg_recessed: (16, 4, 8),
        bg_canvas: (24, 12, 16),
        fg_primary: (248, 250, 252),
        fg_muted: (148, 163, 184),
        accent_primary: (220, 130, 10),
    };
    let ok_plate = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"#000000\" data-slot=\"accent_primary\"/></svg>";
    let rendered = render_svg_plate(ok_plate, &spec, &palette, srx_brand::spec::SvgVariant::Dark)?;
    validate_svg_security("brand/assets/mark.svg", &rendered, false, "#EC008C")?;
    validate_svg_hex_palette("brand/assets/mark.svg", &rendered, &spec, &palette)?;

    for bad in [
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>hi</text></svg>",
        "<!ENTITY x \"y\"><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><use href=\"#a\"/></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"a.png\"/></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><style>@import url(x);</style></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"rgb(1,2,3)\"/></svg>",
    ] {
        let e = validate_svg_security("brand/assets/x.svg", bad, false, "#EC008C").err().ok_or("expected svg sec")?;
        assert!(e.contains("[BRAND_SVG_SECURITY]"), "{e} for {bad}");
    }
    let print_bad = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect opacity=\"0.5\" fill=\"#DC820A\"/></svg>";
    assert!(validate_svg_security("brand/print/mark.svg", print_bad, true, "#EC008C").err().unwrap_or_default().contains("[BRAND_SVG_SECURITY]"));

    let hex_bad = "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"#123456\"/></svg>";
    assert!(validate_svg_hex_palette("brand/assets/x.svg", hex_bad, &spec, &palette).err().unwrap_or_default().contains("[BRAND_HEX_DRIFT]"));

    let mono_plate = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\"><g fill=\"currentColor\"><path d=\"M64 64 H192 V192 H64 Z\"/></g></svg>";
    for (variant, out_rel) in [
        (srx_brand::spec::SvgVariant::Mono, "brand/assets/mono.svg"),
        (srx_brand::spec::SvgVariant::Small, "brand/assets/mark-sm.svg"),
        (srx_brand::spec::SvgVariant::PrintDark, "brand/print/mark-dark.svg"),
        (srx_brand::spec::SvgVariant::PrintLight, "brand/print/mark-light.svg"),
        (srx_brand::spec::SvgVariant::PrintSticker, "brand/print/sticker-diecut.svg"),
    ] {
        let out = render_svg_plate(mono_plate, &spec, &palette, variant)?;
        validate_svg_security(out_rel, &out, variant.is_print(), &spec.cut_contour)?;
        validate_svg_hex_palette(out_rel, &out, &spec, &palette)?;
    }
    Ok(())
}

#[test]
fn spec_rejects_catch_all_prefix_and_overlap() {
    let bad = sample_spec_yaml("zone2", "null", "sharbh", "")
        .replace("mirrors:\n\n", "mirrors: []\n")
        .replace("{ path: brand/themes/test.toml, owner: srx-docgen }", "{ prefix: brand/, owner: all }");
    let err = parse_spec_yaml(&bad).err().unwrap_or_default();
    assert!(err.contains("[BRAND_SPEC_INVALID]"), "{err}");

    let overlap = sample_spec_yaml("zone2", "null", "sharbh", "")
        .replace("mirrors:\n\n", "mirrors: []\n")
        .replace("{ path: brand/themes/test.toml, owner: srx-docgen }", "{ path: brand/assets/demo.gif, owner: other }");
    let oerr = parse_spec_yaml(&overlap).err().unwrap_or_default();
    assert!(oerr.contains("[BRAND_SPEC_INVALID]"), "{oerr}");
}

#[test]
fn sync_check_untracked_mirror_symlink_zone1_and_social_kit() -> Result<(), String> {
    let root = temp_dir("full")?;
    setup_v2_repo(&root, "zone1", "tantrh", true)?;
    let kit_dir = root.join("dist/brand/social");

    let manifest = sync_brand(SyncOptions {
        repo_root: &root,
        master_override: None,
        tool_commit_override: Some("workspace"),
        social_kit_dir: Some(&kit_dir),
        pillar_deprecated: None,
    })?;
    assert!(kit_dir.join("instagram-post-1080x1080.jpg").is_file());
    let roundtrip = parse_manifest_v2_yaml(&render_manifest_v2_yaml(&manifest))?;
    assert_eq!(roundtrip, manifest);

    let t0 = Instant::now();
    let spec = parse_spec_yaml(&fs::read_to_string(root.join(SPEC_REL_PATH)).map_err(|e| format!("{e}"))?)?;
    let _ = verify_social_recipes_math_only(&spec)?;
    assert!(t0.elapsed().as_millis() < 50);

    let summary = check_brand(CheckOptions { repo_root: &root, strict: true, pillar_deprecated: None })?;
    assert_eq!(summary.schema_version, 2);

    fs::write(root.join("brand/stray.txt"), "hi").map_err(|e| format!("{e}"))?;
    let uerr = check_brand(CheckOptions { repo_root: &root, strict: true, pillar_deprecated: None }).err().ok_or("expected untracked")?;
    assert!(uerr.contains("[BRAND_UNTRACKED]"), "{uerr}");
    check_brand(CheckOptions { repo_root: &root, strict: false, pillar_deprecated: None })?;
    check_closed_class_coverage(&["brand/stray.txt".to_owned()], &spec, &manifest, false)?;
    fs::remove_file(root.join("brand/stray.txt")).map_err(|e| format!("{e}"))?;

    let orig_ico = fs::read(root.join("site/favicon.ico")).map_err(|e| format!("{e}"))?;
    fs::write(root.join("site/favicon.ico"), b"drift").map_err(|e| format!("{e}"))?;
    let merr = check_brand(CheckOptions { repo_root: &root, strict: true, pillar_deprecated: None }).err().ok_or("expected mirror drift")?;
    assert!(merr.contains("[BRAND_MIRROR_DRIFT]"), "{merr}");
    fs::write(root.join("site/favicon.ico"), &orig_ico).map_err(|e| format!("{e}"))?;

    let orig_doc = fs::read_to_string(root.join("brand/ICONOGRAPHY.md")).map_err(|e| format!("{e}"))?;
    let leaked_doc = orig_doc.replace("# Iconography", "# Iconography\nTrika leak");
    fs::write(root.join("brand/ICONOGRAPHY.md"), &leaked_doc).map_err(|e| format!("{e}"))?;
    let zerr = check_brand(CheckOptions { repo_root: &root, strict: true, pillar_deprecated: None }).err().ok_or("expected zone1 error")?;
    assert!(zerr.contains("[BRAND_ZONE1]"), "{zerr}");
    fs::write(root.join("brand/ICONOGRAPHY.md"), &orig_doc).map_err(|e| format!("{e}"))?;

    #[cfg(unix)]
    {
        let sym = root.join("master-link.png");
        std::os::unix::fs::symlink(root.join("brand/masters/foundry-subject.png"), &sym)
            .map_err(|e| format!("{e}"))?;
        let serr = sync_brand(SyncOptions {
            repo_root: &root,
            master_override: Some(&sym),
            tool_commit_override: Some("workspace"),
            social_kit_dir: None,
            pillar_deprecated: None,
        })
        .err()
        .ok_or("expected symlink error")?;
        assert!(serr.contains("[BRAND_SYMLINK]"), "{serr}");
    }

    fs::write(root.join("brand/ICONOGRAPHY.md"), "# No markers\n").map_err(|e| format!("{e}"))?;
    let mk_err = check_brand(CheckOptions {
        repo_root: &root,
        strict: true,
        pillar_deprecated: None,
    })
    .err()
    .ok_or("expected missing marker error")?;
    assert!(mk_err.contains("[BRAND_SPEC_INVALID]"), "{mk_err}");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn transitional_v1_manifest_check_and_drift() -> Result<(), String> {
    let root = temp_dir("v1")?;
    fs::create_dir_all(root.join("brand/assets")).map_err(|e| format!("{e}"))?;
    let img = RgbImage::from_pixel(1344, 756, Rgb([16, 4, 8]));
    let bytes = encode_jpeg_bytes(&img, 86)?;
    let sha = sha256_hex(&bytes);
    fs::write(root.join("brand/assets/foundry-hero.jpg"), &bytes).map_err(|e| format!("{e}"))?;
    let v1 = format!(
        "schema_version: 1\npillar: sharbh\nmaster_file: brand/assets/foundry-hero.jpg\nmaster_sha256: {sha}\nassets:\n  - path: brand/assets/foundry-hero.jpg\n    width: 1344\n    height: 756\n    bytes: {}\n    sha256: {sha}\n",
        bytes.len()
    );
    fs::write(root.join(MANIFEST_REL_PATH), v1).map_err(|e| format!("{e}"))?;

    let ok = check_brand(CheckOptions {
        repo_root: &root,
        strict: true,
        pillar_deprecated: Some(PillarKind::Sharbh),
    })?;
    assert_eq!(ok.schema_version, 1);

    let mismatch = check_brand(CheckOptions {
        repo_root: &root,
        strict: true,
        pillar_deprecated: Some(PillarKind::Prangri),
    })
    .err()
    .ok_or("expected pillar mismatch")?;
    assert!(mismatch.contains("[BRAND_SPEC_INVALID]"), "{mismatch}");

    // Phase 1 additive coexistence: spec.yaml alongside transitional v1 manifest.yaml
    fs::create_dir_all(root.join("brand/themes")).map_err(|e| format!("{e}"))?;
    fs::write(
        root.join("brand/themes/test.toml"),
        "[themes.test-dark.chrome]\nbg_recessed = \"#100408\"\nbg_canvas = \"#180C10\"\nfg_primary = \"#F8FAFC\"\nfg_muted = \"#94A3B8\"\naccent_primary = \"#DC820A\"\n",
    )
    .map_err(|e| format!("{e}"))?;
    let spec_yaml = sample_spec_yaml("zone2", "null", "sharbh", "")
        .replace("mirrors:\n\n", "mirrors: []\n");
    fs::write(root.join(SPEC_REL_PATH), spec_yaml).map_err(|e| format!("{e}"))?;

    let coex_ok = check_brand(CheckOptions {
        repo_root: &root,
        strict: false,
        pillar_deprecated: None,
    })?;
    assert_eq!(coex_ok.schema_version, 1);

    let coex_err = check_brand(CheckOptions {
        repo_root: &root,
        strict: true,
        pillar_deprecated: None,
    })
    .err()
    .ok_or("expected BRAND_DRIFT under strict mode")?;
    assert!(coex_err.contains("[BRAND_DRIFT]"), "{coex_err}");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn all_fourteen_app_pillars_parse_with_canonical_palettes() -> Result<(), String> {
    type Rgb = (u8, u8, u8);
    let expected: &[(&str, Rgb, Rgb)] = &[
        ("shankh", (0x04, 0x16, 0x1A), (0x22, 0xD3, 0xEE)),
        ("granth", (0x17, 0x11, 0x05), (0xFB, 0xBF, 0x24)),
        ("sutrh", (0x13, 0x09, 0x1D), (0xC0, 0x84, 0xFC)),
        ("netrh", (0x06, 0x12, 0x24), (0x60, 0xA5, 0xFA)),
        ("bhedh", (0x12, 0x0B, 0x14), (0xF4, 0x3F, 0x5E)),
        ("kramh", (0x05, 0x17, 0x16), (0x2D, 0xD4, 0xBF)),
        ("shakh", (0x05, 0x18, 0x0D), (0x4A, 0xDE, 0x80)),
        ("shodh", (0x1A, 0x0D, 0x05), (0xFB, 0x92, 0x3C)),
        ("suchi", (0x0B, 0x0D, 0x22), (0x81, 0x8C, 0xF8)),
        ("chitr", (0x1A, 0x07, 0x1D), (0xE8, 0x79, 0xF9)),
        ("vyuhh", (0x17, 0x13, 0x05), (0xFA, 0xCC, 0x15)),
        ("sarni", (0x04, 0x13, 0x20), (0x38, 0xBD, 0xF8)),
        ("swarh", (0x1C, 0x08, 0x13), (0xF4, 0x72, 0xB6)),
        ("sabha", (0x04, 0x17, 0x12), (0x34, 0xD3, 0x99)),
    ];
    for &(slug, canvas, rim) in expected {
        let p = PillarKind::parse(slug)?.spec();
        assert_eq!(p.slug, slug);
        assert_eq!(p.canvas, canvas, "canvas mismatch for {slug}");
        assert_eq!(p.rim, rim, "rim mismatch for {slug}");
        assert!(!p.has_trinity_header, "{slug} must not set has_trinity_header");
    }
    assert!(PillarKind::parse("nonexistent").is_err());
    Ok(())
}
