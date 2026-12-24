use srx_font::sfnt::sanitize_terminal_display;
use srx_font::{
    FILE_ICON_SPECS, GO_SIDECAR_FILES, IconStyle, IconWidthMode, NERD_V3_COMPAT_VECTORS,
    OpticalSize, SHARBH_PUA_START, TRINITY_VECTORS, UI_ICON_SPECS, build_all_variants,
    build_all_web_subsets, compile_ir_icon, parse_manifest_hashes, patch_go_suite, patch_ttf_pair,
    render_android_vector_drawable, render_icon_preview_html, render_manifest_toml,
    render_specimen_html, render_svg, render_web_manifest_toml, total_file_vector_bytes,
    total_trinity_vector_bytes, total_ui_vector_bytes, unique_nerd_vector_bytes, validate_bytecode,
    verify_ttf,
};
use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_INPUT_TTF_BYTES: u64 = 32 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
static TEMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn validate_single_filename(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err(format!("Refusing unsafe output filename `{name}`."));
    }
    Ok(())
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let pre =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "Refusing to read symlink or non-regular file {}.",
            path.display()
        ));
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;

    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot stat opened {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "Opened target {} is not a regular file.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre.dev(), pre.ino()) {
            return Err(format!(
                "File {} changed between stat and open.",
                path.display()
            ));
        }
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} grew beyond {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

fn write_regular_nofollow(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Ok(pre) = fs::symlink_metadata(path)
        && (pre.file_type().is_symlink() || !pre.file_type().is_file())
    {
        return Err(format!(
            "Refusing to write to symlink or non-regular file {}.",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("Cannot stat parent {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "Refusing symlink or non-directory parent {}.",
            parent.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| format!("Invalid output file path {}.", path.display()))?;
    let seq = TEMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
            .open(&tmp_path)
            .map_err(|e| format!("Cannot create temp file {}: {e}", tmp_path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create temp file {}: {e}", tmp_path.display()))?;

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Cannot stat opened {}: {e}", tmp_path.display()));
        }
    };
    if !meta.file_type().is_file() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Opened target {} is not a regular file.",
            tmp_path.display()
        ));
    }
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    if let Ok(pre) = fs::symlink_metadata(path)
        && (pre.file_type().is_symlink() || !pre.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Refusing to write to symlink or non-regular file {}.",
            path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Cannot rename {} to {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

fn print_usage() {
    println!("Usage: srx-font <command> [options]");
    println!("Commands:");
    println!(
        "  build [--out-dir <dir>]                       Build and verify all 14 Apache-2.0 Nerd Font TTFs"
    );
    println!("  sync-manifest [--out-dir <dir>] [--manifest <path>]");
    println!(
        "                                                Build fonts and update MANIFEST.toml"
    );
    println!("  check [--manifest <path>]                     Verify SHA-256 and SFNT invariants");
    println!("  patch --input <path.ttf> --out-dir <dir> [--strict-license]");
    println!(
        "                                                Patch a TTF into Normal and Mono NF pairs"
    );
    println!("  patch-go --input-dir <dir> --out-dir <dir> [--emit-pairs]");
    println!(
        "                                                Patch 4-font BSD-3-Clause Go/Go Mono suite"
    );
    println!("  inspect <path.ttf>                            Print SFNT audit report");
    println!(
        "  install [--dir <path>]                        Build and install all 14 TTFs locally"
    );
    println!(
        "  specimen [--out <path.html> | --out-dir <dir>]\n                                                Generate offline HTML specimen page"
    );
    println!(
        "  web-subset [--out-dir <dir>]                  Build 19 compact SFNT webfont slices + web-manifest.toml"
    );
    println!(
        "  icons check                                   Validate all 734 Trinity, UI, File, and Nerd v3 IR icons"
    );
    println!(
        "  icons preview [--out <path.html>]             Generate offline HTML icon contact sheet"
    );
    println!(
        "  icons export [--out-dir <dir>] [--target svg|mobile] [--set trinity|ui|file|all] [--size 16|20|24|48] [--style outline|filled]"
    );
    println!(
        "                                                Export semantic SVGs or mobile VectorDrawables"
    );
}

fn find_arg_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("Missing value after `{flag}`."))?;
            return Ok(Some(val.clone()));
        }
        i += 1;
    }
    Ok(None)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing command.".to_owned());
    };
    let rest = &args[1..];
    match cmd {
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "build" => {
            let out_dir = PathBuf::from(
                find_arg_value(rest, "--out-dir")?.unwrap_or_else(|| "dist/fonts".to_owned()),
            );
            cmd_build(&out_dir)
        }
        "sync-manifest" => {
            let out_dir = PathBuf::from(
                find_arg_value(rest, "--out-dir")?.unwrap_or_else(|| "dist/fonts".to_owned()),
            );
            let manifest = PathBuf::from(
                find_arg_value(rest, "--manifest")?
                    .unwrap_or_else(|| "brand/fonts/sharbh/MANIFEST.toml".to_owned()),
            );
            cmd_sync_manifest(&out_dir, &manifest)
        }
        "check" => {
            let manifest = PathBuf::from(
                find_arg_value(rest, "--manifest")?
                    .unwrap_or_else(|| "brand/fonts/sharbh/MANIFEST.toml".to_owned()),
            );
            cmd_check(&manifest)
        }
        "patch" => {
            let input = find_arg_value(rest, "--input")?
                .ok_or_else(|| "Missing required `--input <path.ttf>`.".to_owned())?;
            let out_dir = find_arg_value(rest, "--out-dir")?
                .ok_or_else(|| "Missing required `--out-dir <dir>`.".to_owned())?;
            let strict = rest.iter().any(|a| a == "--strict-license");
            cmd_patch(Path::new(&input), Path::new(&out_dir), strict)
        }
        "patch-go" => {
            let input_dir = find_arg_value(rest, "--input-dir")?
                .ok_or_else(|| "Missing required `--input-dir <dir>`.".to_owned())?;
            let out_dir = find_arg_value(rest, "--out-dir")?
                .ok_or_else(|| "Missing required `--out-dir <dir>`.".to_owned())?;
            let emit_pairs = rest.iter().any(|a| a == "--emit-pairs");
            cmd_patch_go(Path::new(&input_dir), Path::new(&out_dir), emit_pairs)
        }
        "inspect" => {
            let path = rest
                .first()
                .ok_or_else(|| "Missing `<path.ttf>` argument.".to_owned())?;
            cmd_inspect(Path::new(path))
        }
        "install" => {
            let dir = match find_arg_value(rest, "--dir")? {
                Some(custom) => PathBuf::from(custom),
                None => default_user_font_dir()?,
            };
            cmd_install(&dir)
        }
        "specimen" => {
            let out_path = if let Some(explicit) = find_arg_value(rest, "--out")? {
                PathBuf::from(explicit)
            } else if let Some(dir) = find_arg_value(rest, "--out-dir")? {
                PathBuf::from(dir).join("specimen.html")
            } else {
                PathBuf::from("dist/fonts/specimen.html")
            };
            cmd_specimen(&out_path)
        }
        "web-subset" => {
            let out_dir = PathBuf::from(
                find_arg_value(rest, "--out-dir")?.unwrap_or_else(|| "dist/web-fonts".to_owned()),
            );
            cmd_web_subset(&out_dir)
        }
        "icons" => cmd_icons(rest),
        other => {
            print_usage();
            Err(format!("Unknown command `{other}`."))
        }
    }
}

fn cmd_web_subset(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let subsets = build_all_web_subsets()?;
    println!(
        "Built and verified {} Apache-2.0 webfont SFNT slices into {}:",
        subsets.len(),
        out_dir.display()
    );
    for s in &subsets {
        validate_single_filename(s.spec.filename)?;
        let path = out_dir.join(s.spec.filename);
        write_regular_nofollow(&path, &s.bytes)?;
        println!(
            "  {:<44} {:>7} B  {:>3} glyphs  sha256={}",
            s.spec.filename,
            s.audit.byte_len,
            s.audit.glyph_count,
            &s.audit.sha256[..16]
        );
    }
    let manifest_toml = render_web_manifest_toml(&subsets);
    write_regular_nofollow(&out_dir.join("web-manifest.toml"), manifest_toml.as_bytes())?;
    Ok(())
}

fn cmd_build(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let variants = build_all_variants()?;
    println!(
        "Built and verified {} Apache-2.0 Nerd Font binaries into {}:",
        variants.len(),
        out_dir.display()
    );
    for v in &variants {
        let path = out_dir.join(v.spec.filename);
        write_regular_nofollow(&path, &v.bytes)?;
        println!(
            "  {:<38} {:>7} B  {:>3} glyphs  fixed={}  gsub={}  sha256={}",
            v.spec.filename,
            v.audit.byte_len,
            v.audit.glyph_count,
            v.audit.is_fixed_pitch,
            v.audit.has_gsub,
            &v.audit.sha256[..16]
        );
    }
    Ok(())
}

fn cmd_sync_manifest(out_dir: &Path, manifest_path: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let variants = build_all_variants()?;
    for v in &variants {
        let path = out_dir.join(v.spec.filename);
        write_regular_nofollow(&path, &v.bytes)?;
    }
    let manifest_toml = render_manifest_toml(&variants);
    write_regular_nofollow(manifest_path, manifest_toml.as_bytes())?;
    println!(
        "OK: built {} fonts into {} and updated {}.",
        variants.len(),
        out_dir.display(),
        manifest_path.display()
    );
    Ok(())
}

fn cmd_check(manifest_path: &Path) -> Result<(), String> {
    let manifest_bytes = read_regular_bounded(manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| format!("Manifest {} is not valid UTF-8.", manifest_path.display()))?;
    let expected = parse_manifest_hashes(&manifest_text)?;
    let variants = build_all_variants()?;
    if expected.len() != variants.len() {
        return Err(format!(
            "Manifest variant count mismatch (manifest={}, built={}).",
            expected.len(),
            variants.len()
        ));
    }
    for v in &variants {
        let Some(exp_sha) = expected.get(v.spec.filename) else {
            return Err(format!("Manifest missing entry for `{}`.", v.spec.filename));
        };
        if exp_sha != &v.audit.sha256 {
            return Err(format!(
                "SHA-256 drift for `{}` (manifest={}, built={}). Run `cargo xtask font sync-manifest`.",
                v.spec.filename, exp_sha, v.audit.sha256
            ));
        }
    }
    println!(
        "OK: all {} Sharbh Apache-2.0 Nerd Font variants passed SFNT, Apache-2.0 license, metric, PUA, GSUB, and SHA-256 parity checks.",
        variants.len()
    );
    Ok(())
}

fn cmd_patch(input: &Path, out_dir: &Path, strict_license: bool) -> Result<(), String> {
    let bytes = read_regular_bounded(input, MAX_INPUT_TTF_BYTES)?;
    let pair = patch_ttf_pair(&bytes, strict_license)?;
    let normal_audit = verify_ttf(&pair.normal_bytes, strict_license)?;
    let mono_audit = verify_ttf(&pair.mono_bytes, strict_license)?;

    validate_single_filename(&pair.normal_filename)?;
    validate_single_filename(&pair.mono_filename)?;
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let normal_path = out_dir.join(&pair.normal_filename);
    let mono_path = out_dir.join(&pair.mono_filename);
    write_regular_nofollow(&normal_path, &pair.normal_bytes)?;
    write_regular_nofollow(&mono_path, &pair.mono_bytes)?;

    println!(
        "OK: patched {} -> {} ({} B, {} glyphs) and {} ({} B, {} glyphs).",
        input.display(),
        normal_path.display(),
        normal_audit.byte_len,
        normal_audit.glyph_count,
        mono_path.display(),
        mono_audit.byte_len,
        mono_audit.glyph_count
    );
    Ok(())
}

fn cmd_patch_go(input_dir: &Path, out_dir: &Path, emit_pairs: bool) -> Result<(), String> {
    let mut raw = Vec::with_capacity(GO_SIDECAR_FILES.len());
    for file in GO_SIDECAR_FILES {
        let src = input_dir.join(file);
        raw.push(read_regular_bounded(&src, MAX_INPUT_TTF_BYTES)?);
    }
    let suite = patch_go_suite(&raw[0], &raw[1], &raw[2], &raw[3], true)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    for item in &suite.sidecar_files {
        validate_single_filename(&item.filename)?;
        write_regular_nofollow(&out_dir.join(&item.filename), &item.bytes)?;
    }
    write_regular_nofollow(
        &out_dir.join("MANIFEST.toml"),
        suite.sidecar_manifest_toml.as_bytes(),
    )?;

    if emit_pairs {
        let pairs_dir = out_dir.join("pairs");
        fs::create_dir_all(&pairs_dir)
            .map_err(|e| format!("Cannot create {}: {e}", pairs_dir.display()))?;
        for item in &suite.paired_files {
            validate_single_filename(&item.filename)?;
            write_regular_nofollow(&pairs_dir.join(&item.filename), &item.bytes)?;
        }
    }

    println!(
        "OK: patched {} Go/Go Mono sidecars and MANIFEST.toml into {}:",
        suite.sidecar_files.len(),
        out_dir.display()
    );
    for item in &suite.sidecar_files {
        println!(
            "  {:<24} {:>7} B  {:>4} glyphs  fixed={}  sha256={}",
            item.filename,
            item.audit.byte_len,
            item.audit.glyph_count,
            item.audit.is_fixed_pitch,
            &item.audit.sha256[..16]
        );
    }
    if emit_pairs {
        println!(
            "  (+ {} paired Normal/Mono Nerd Font outputs in {}/pairs)",
            suite.paired_files.len(),
            out_dir.display()
        );
    }
    Ok(())
}

fn cmd_inspect(path: &Path) -> Result<(), String> {
    let bytes = read_regular_bounded(path, MAX_INPUT_TTF_BYTES)?;
    let report = verify_ttf(&bytes, false)?;
    println!(
        "file:        {}",
        sanitize_terminal_display(&path.display().to_string())
    );
    println!("sha256:      {}", report.sha256);
    println!("bytes:       {}", report.byte_len);
    println!(
        "family:      {}",
        sanitize_terminal_display(report.family.as_deref().unwrap_or("?"))
    );
    println!(
        "subfamily:   {}",
        sanitize_terminal_display(report.subfamily.as_deref().unwrap_or("?"))
    );
    println!(
        "full_name:   {}",
        sanitize_terminal_display(report.full_name.as_deref().unwrap_or("?"))
    );
    println!(
        "postscript:  {}",
        sanitize_terminal_display(report.postscript_name.as_deref().unwrap_or("?"))
    );
    println!("upem:        {}", report.upem);
    println!("weight:      {}", report.weight_class);
    println!("fixed_pitch: {}", report.is_fixed_pitch);
    println!(
        "advance:     {}..={}",
        report.min_advance, report.max_advance
    );
    println!("glyphs:      {}", report.glyph_count);
    println!("codepoints:  {}", report.codepoint_count);
    println!("sharbh_pua:  {}/55", report.sharbh_pua_present);
    println!("astral_pua:  {}", report.astral_pua_present);
    println!("powerline:   {}", report.powerline_present);
    println!("box_drawing: {}", report.box_drawing_present);
    println!("hinted:      {}", report.hinted_glyph_count);
    let safe_scripts: Vec<String> = report
        .gsub_scripts
        .iter()
        .map(|s| sanitize_terminal_display(s))
        .collect();
    println!(
        "gsub:        {} (lookups={}, scripts={})",
        report.has_gsub,
        report.gsub_lookup_count,
        safe_scripts.join(",")
    );
    let safe_features: Vec<String> = report
        .gpos_features
        .iter()
        .map(|f| sanitize_terminal_display(f))
        .collect();
    println!(
        "gpos:        {} (lookups={}, features={})",
        report.has_gpos,
        report.gpos_lookup_count,
        safe_features.join(",")
    );
    let safe_tags: Vec<String> = report
        .table_tags
        .iter()
        .map(|t| sanitize_terminal_display(t))
        .collect();
    println!("tables:      {}", safe_tags.join(", "));
    for (plat, id, text) in &report.license_records {
        println!("name[{plat}:{id}]:  {}", sanitize_terminal_display(text));
    }
    Ok(())
}

fn cmd_install(target_dir: &Path) -> Result<(), String> {
    cmd_build(Path::new("dist/fonts"))?;
    fs::create_dir_all(target_dir)
        .map_err(|e| format!("Cannot create {}: {e}", target_dir.display()))?;
    let variants = build_all_variants()?;
    for v in &variants {
        let dst = target_dir.join(v.spec.filename);
        write_regular_nofollow(&dst, &v.bytes)?;
    }
    println!(
        "Installed {} fonts to {}.",
        variants.len(),
        target_dir.display()
    );
    Ok(())
}

fn cmd_specimen(out_path: &Path) -> Result<(), String> {
    let parent = out_path.parent().unwrap_or_else(|| Path::new("dist/fonts"));
    fs::create_dir_all(parent).map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    let variants = build_all_variants()?;
    for v in &variants {
        let p = parent.join(v.spec.filename);
        if !p.is_file() {
            write_regular_nofollow(&p, &v.bytes)?;
        }
    }
    let html = render_specimen_html(&variants);
    write_regular_nofollow(out_path, html.as_bytes())?;
    println!("OK: wrote specimen to {}.", out_path.display());
    Ok(())
}

fn cmd_icons(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("check");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        "check" => cmd_icons_check(),
        "preview" => {
            let out_path = PathBuf::from(
                find_arg_value(rest, "--out")?
                    .unwrap_or_else(|| "dist/icons/preview.html".to_owned()),
            );
            cmd_icons_preview(&out_path)
        }
        "export" => {
            let out_dir = PathBuf::from(
                find_arg_value(rest, "--out-dir")?.unwrap_or_else(|| "dist/icons/svg".to_owned()),
            );
            let size = match find_arg_value(rest, "--size")?.as_deref() {
                None | Some("24") => OpticalSize::Size24,
                Some("16") => OpticalSize::Size16,
                Some("20") => OpticalSize::Size20,
                Some("48") => OpticalSize::Size48Tv,
                Some(other) => {
                    return Err(format!("Invalid --size `{other}`. Use 16, 20, 24, or 48."));
                }
            };
            let style = match find_arg_value(rest, "--style")?.as_deref() {
                None | Some("outline") => IconStyle::Outline,
                Some("filled") => IconStyle::Filled,
                Some(other) => {
                    return Err(format!("Invalid --style `{other}`. Use outline or filled."));
                }
            };
            let set_name = match find_arg_value(rest, "--set")?.as_deref() {
                None | Some("all") => "all",
                Some("trinity") => "trinity",
                Some("ui") => "ui",
                Some("file") => "file",
                Some(other) => {
                    return Err(format!(
                        "Invalid --set `{other}`. Use trinity, ui, file, or all."
                    ));
                }
            };
            let target = match find_arg_value(rest, "--target")?.as_deref() {
                None | Some("svg") => "svg",
                Some("mobile") => "mobile",
                Some(other) => {
                    return Err(format!("Invalid --target `{other}`. Use svg or mobile."));
                }
            };
            cmd_icons_export(&out_dir, target, set_name, size, style)
        }
        other => Err(format!(
            "Unknown icons subcommand `{other}`. Use check, preview, or export."
        )),
    }
}

fn cmd_icons_check() -> Result<(), String> {
    let mut trinity_ids = HashSet::new();
    let mut total_cmds = 0usize;
    for (idx, &(cp, id, bytecode)) in TRINITY_VECTORS.iter().enumerate() {
        let expected_cp = SHARBH_PUA_START + idx as u32;
        if cp != expected_cp {
            return Err(format!(
                "Trinity icon `{id}` codepoint U+{cp:04X} != expected U+{expected_cp:04X}."
            ));
        }
        if !trinity_ids.insert(id) {
            return Err(format!("Duplicate Trinity icon id `{id}`."));
        }
        let cmds = validate_bytecode(bytecode)
            .map_err(|e| format!("IR validation failed for `{id}`: {e}"))?;
        total_cmds += cmds;
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(bytecode, mode, 1.5);
            if outline.contours.is_empty() {
                return Err(format!(
                    "Empty compiled glyph outline for `{id}` in mode {mode:?}."
                ));
            }
        }
        for size in OpticalSize::ALL {
            for style in [IconStyle::Outline, IconStyle::Filled] {
                let svg = render_svg(bytecode, size, style);
                if !svg.starts_with("<svg") || !svg.ends_with("</svg>") {
                    return Err(format!(
                        "Invalid rendered SVG wrapper for `{id}` ({size:?}, {style:?})."
                    ));
                }
            }
        }
        let vd = render_android_vector_drawable(bytecode, OpticalSize::Size24, IconStyle::Outline);
        if !vd.starts_with("<vector") || !vd.ends_with("</vector>") {
            return Err(format!("Invalid VectorDrawable for `{id}`."));
        }
    }

    let mut ui_ids = HashSet::new();
    for spec in UI_ICON_SPECS {
        if !ui_ids.insert(spec.id) {
            return Err(format!("Duplicate UI icon id `{}`.", spec.id));
        }
        if trinity_ids.contains(spec.id) {
            return Err(format!(
                "UI icon id `{}` collides with Trinity icon.",
                spec.id
            ));
        }
        let cmds = validate_bytecode(spec.vector)
            .map_err(|e| format!("IR validation failed for UI icon `{}`: {e}", spec.id))?;
        total_cmds += cmds;
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(spec.vector, mode, 1.5);
            if outline.contours.is_empty() {
                return Err(format!(
                    "Empty compiled outline for UI icon `{}` in mode {mode:?}.",
                    spec.id
                ));
            }
        }
        let vd =
            render_android_vector_drawable(spec.vector, OpticalSize::Size24, IconStyle::Outline);
        if !vd.starts_with("<vector") || !vd.ends_with("</vector>") {
            return Err(format!("Invalid VectorDrawable for UI icon `{}`.", spec.id));
        }
    }

    let mut file_ids = HashSet::new();
    for spec in FILE_ICON_SPECS {
        if !file_ids.insert(spec.id) {
            return Err(format!("Duplicate File icon id `{}`.", spec.id));
        }
        if trinity_ids.contains(spec.id) || ui_ids.contains(spec.id) {
            return Err(format!(
                "File icon id `{}` collides with Trinity or UI icon.",
                spec.id
            ));
        }
        let cmds = validate_bytecode(spec.vector)
            .map_err(|e| format!("IR validation failed for File icon `{}`: {e}", spec.id))?;
        total_cmds += cmds;
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(spec.vector, mode, 1.5);
            if outline.contours.is_empty() {
                return Err(format!(
                    "Empty compiled outline for File icon `{}` in mode {mode:?}.",
                    spec.id
                ));
            }
        }
        let vd =
            render_android_vector_drawable(spec.vector, OpticalSize::Size24, IconStyle::Outline);
        if !vd.starts_with("<vector") || !vd.ends_with("</vector>") {
            return Err(format!(
                "Invalid VectorDrawable for File icon `{}`.",
                spec.id
            ));
        }
    }

    for &(cp, name, bytecode) in NERD_V3_COMPAT_VECTORS {
        let cmds = validate_bytecode(bytecode)
            .map_err(|e| format!("IR validation failed for Nerd v3 U+{cp:04X} `{name}`: {e}"))?;
        total_cmds += cmds;
        for mode in [IconWidthMode::Normal, IconWidthMode::Mono] {
            let outline = compile_ir_icon(bytecode, mode, 1.5);
            if outline.contours.is_empty() {
                return Err(format!(
                    "Empty compiled outline for Nerd v3 U+{cp:04X} `{name}` in mode {mode:?}."
                ));
            }
        }
    }

    println!(
        "OK: verified {} Trinity ({} B) + {} UI ({} B) + {} File ({} B) + {} Nerd v3 ({} unique B) = {} total icons ({} IR cmds).",
        TRINITY_VECTORS.len(),
        total_trinity_vector_bytes(),
        UI_ICON_SPECS.len(),
        total_ui_vector_bytes(),
        FILE_ICON_SPECS.len(),
        total_file_vector_bytes(),
        NERD_V3_COMPAT_VECTORS.len(),
        unique_nerd_vector_bytes(),
        TRINITY_VECTORS.len()
            + UI_ICON_SPECS.len()
            + FILE_ICON_SPECS.len()
            + NERD_V3_COMPAT_VECTORS.len(),
        total_cmds,
    );
    Ok(())
}

fn cmd_icons_preview(out_path: &Path) -> Result<(), String> {
    let parent = out_path.parent().unwrap_or_else(|| Path::new("dist/icons"));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let html = render_icon_preview_html();
    write_regular_nofollow(out_path, html.as_bytes())?;
    println!("OK: wrote icon preview to {}.", out_path.display());
    Ok(())
}

fn cmd_icons_export(
    out_dir: &Path,
    target: &str,
    set_name: &str,
    size: OpticalSize,
    style: IconStyle,
) -> Result<(), String> {
    let mut items: Vec<(&str, &[u8])> = Vec::new();
    if matches!(set_name, "trinity" | "all") {
        for &(_, id, bytecode) in TRINITY_VECTORS {
            items.push((id, bytecode));
        }
    }
    if matches!(set_name, "ui" | "all") {
        for spec in UI_ICON_SPECS {
            items.push((spec.id, spec.vector));
        }
    }
    if matches!(set_name, "file" | "all") {
        for spec in FILE_ICON_SPECS {
            items.push((spec.id, spec.vector));
        }
    }

    if target == "mobile" {
        let android_dir = out_dir.join("android");
        let apple_dir = out_dir.join("apple");
        fs::create_dir_all(&android_dir)
            .map_err(|e| format!("Cannot create {}: {e}", android_dir.display()))?;
        fs::create_dir_all(&apple_dir)
            .map_err(|e| format!("Cannot create {}: {e}", apple_dir.display()))?;
        for &(id, bytecode) in &items {
            let snake = id.replace('-', "_");
            let android_name = format!("ic_srx_{snake}.xml");
            let apple_name = format!("{id}.svg");
            validate_single_filename(&android_name)?;
            validate_single_filename(&apple_name)?;
            let vd = render_android_vector_drawable(bytecode, size, style);
            let svg = render_svg(bytecode, size, style);
            write_regular_nofollow(&android_dir.join(android_name), vd.as_bytes())?;
            write_regular_nofollow(&apple_dir.join(apple_name), svg.as_bytes())?;
        }
        println!(
            "OK: exported {} mobile icon pairs (android XML + apple SVG, set={set_name}, {}, {style:?}) to {}.",
            items.len(),
            size.label(),
            out_dir.display()
        );
    } else {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
        for &(id, bytecode) in &items {
            let filename = format!("{id}.svg");
            validate_single_filename(&filename)?;
            let svg = render_svg(bytecode, size, style);
            write_regular_nofollow(&out_dir.join(filename), svg.as_bytes())?;
        }
        println!(
            "OK: exported {} SVGs (set={set_name}, {}, {style:?}) to {}.",
            items.len(),
            size.label(),
            out_dir.display()
        );
    }
    Ok(())
}

fn default_user_font_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME").ok_or_else(|| "HOME is not set.".to_owned())?;
        Ok(PathBuf::from(home).join("Library/Fonts/Sharbh"))
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME") {
            return Ok(PathBuf::from(xdg).join("fonts/sharbh"));
        }
        let home = env::var_os("HOME").ok_or_else(|| "HOME is not set.".to_owned())?;
        Ok(PathBuf::from(home).join(".local/share/fonts/sharbh"))
    }
    #[cfg(target_os = "windows")]
    {
        let local =
            env::var_os("LOCALAPPDATA").ok_or_else(|| "LOCALAPPDATA is not set.".to_owned())?;
        Ok(PathBuf::from(local).join("Microsoft\\Windows\\Fonts"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Err("Unsupported platform for automatic font install; pass --dir <path>.".to_owned())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_regular_nofollow_replaces_atomically_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-font-atomic-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("out.toml");
        if let Err(e) = write_regular_nofollow(&target, b"v = 1\n") {
            panic!("write failed: {e}");
        }
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"v = 1\n"[..]));

        #[cfg(unix)]
        {
            let link_file = dir.join("link.toml");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link_file) {
                panic!("symlink file failed: {e}");
            }
            assert!(write_regular_nofollow(&link_file, b"x").is_err());

            let link_dir = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(write_regular_nofollow(&link_dir.join("a.toml"), b"x").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
