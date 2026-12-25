use super::{PackageOpts, copy_file, create_tar_gz, create_zip, reset_dir};
use crate::dispatch::{command_exists, run_tool};
use std::fs;
use std::path::Path;

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    package_icons(repo_root, version, &opts.out_dir, opts.dry_run)
}

pub fn stage_mobile_icons(repo_root: &Path, dst_dir: &Path) -> Result<(), String> {
    if !repo_root.join("crates/srx-font/Cargo.toml").is_file() {
        return Err(
            "Font crate crates/srx-font/Cargo.toml not found; cannot export mobile icons."
                .to_owned(),
        );
    }
    reset_dir(dst_dir)?;
    run_tool(
        repo_root,
        "srx-font",
        "crates/srx-font",
        &[
            "icons".to_owned(),
            "export".to_owned(),
            "--target".to_owned(),
            "mobile".to_owned(),
            "--set".to_owned(),
            "all".to_owned(),
            "--out-dir".to_owned(),
            dst_dir.to_string_lossy().into_owned(),
        ],
    )
}

fn validate_release_version(version: &str) -> Result<(), String> {
    let bytes = version.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_alphanumeric()
        || version.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(format!(
            "Invalid release version '{version}': must be 1..=64 ASCII semver bytes without path traversal."
        ));
    }
    Ok(())
}

pub fn package_icons(
    repo_root: &Path,
    version: &str,
    out_dir: &Path,
    dry_run: bool,
) -> Result<(), String> {
    validate_release_version(version)?;
    if dry_run {
        println!("[icons v{version}] Dry-run plan:");
        println!("  - Validate all 734 clean-room Apache-2.0 vector IR icons");
        println!(
            "  - Export 313 SVGs, 313 mobile pairs (Android XML + Apple SVG), and preview.html"
        );
        println!(
            "  - Bundle {}/sharbh-icons-v{version}.tar.gz (and .zip when zip is available)",
            out_dir.display()
        );
        return Ok(());
    }

    if !repo_root.join("crates/srx-font/Cargo.toml").is_file() {
        return Err(
            "Font crate crates/srx-font/Cargo.toml not found; cannot package sharbh-icons."
                .to_owned(),
        );
    }

    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let stage = out_dir.join("stage-icons");
    reset_dir(&stage)?;

    run_tool(
        repo_root,
        "srx-font",
        "crates/srx-font",
        &["icons".to_owned(), "check".to_owned()],
    )?;

    let svg_dir = stage.join("svg");
    run_tool(
        repo_root,
        "srx-font",
        "crates/srx-font",
        &[
            "icons".to_owned(),
            "export".to_owned(),
            "--target".to_owned(),
            "svg".to_owned(),
            "--set".to_owned(),
            "all".to_owned(),
            "--out-dir".to_owned(),
            svg_dir.to_string_lossy().into_owned(),
        ],
    )?;

    stage_mobile_icons(repo_root, &stage.join("mobile"))?;

    let preview_path = stage.join("preview.html");
    run_tool(
        repo_root,
        "srx-font",
        "crates/srx-font",
        &[
            "icons".to_owned(),
            "preview".to_owned(),
            "--out".to_owned(),
            preview_path.to_string_lossy().into_owned(),
        ],
    )?;

    for doc in ["LICENSE", "NOTICE"] {
        let src = repo_root.join(doc);
        if src.is_file() {
            copy_file(&src, &stage.join(doc))?;
        }
    }
    let icons_readme = repo_root.join("design/icons.md");
    if icons_readme.is_file() {
        copy_file(&icons_readme, &stage.join("README.md"))?;
    }

    let tar_path = out_dir.join(format!("sharbh-icons-v{version}.tar.gz"));
    create_tar_gz(&stage, &tar_path)?;

    if command_exists("zip") || cfg!(windows) {
        let zip_path = out_dir.join(format!("sharbh-icons-v{version}.zip"));
        create_zip(&stage, &zip_path)?;
    }

    let _ = fs::remove_dir_all(&stage);
    println!(
        "==> Packaged clean-room Apache-2.0 Sharbh icon suite into {}",
        tar_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_icons_rejects_traversal_and_unsafe_version_strings() {
        let root = Path::new(".");
        let out = Path::new("dist");
        for bad in [
            "",
            "../escape",
            "1.0/../../pwn",
            "1.0\\evil",
            "-1.0",
            "1.0\0",
        ] {
            assert!(
                package_icons(root, bad, out, true).is_err(),
                "expected version {bad:?} to be rejected"
            );
        }
        assert!(package_icons(root, "0.2.1-rc.1+build.4", out, true).is_ok());
    }
}
