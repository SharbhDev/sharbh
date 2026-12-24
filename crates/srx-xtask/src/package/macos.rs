use super::{
    CargoBuilder, PackageOpts, V01_CLI_BINS, V01_DESKTOP_BINS, available_bundle_bins, copy_file,
    create_tar_gz, create_tar_zst, deb, ensure_runtime_crate, has_desktop_crates, host_triple,
    installed_rustup_targets, reset_dir, run_cmd, run_cmd_bounded, run_three_pass_cli_build,
    select_cargo_builder, set_executable_if_unix, target_bin_dir,
};
use crate::dispatch::command_exists;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn validate_apple_env_arg(name: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{name} must not be blank."));
    }
    if value.starts_with('-') {
        return Err(format!("{name} must not start with '-'."));
    }
    if value.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(format!(
            "{name} contains forbidden control or Bidi characters."
        ));
    }
    Ok(())
}

pub fn validate_tar_listing(listing: &str) -> Result<(), String> {
    for raw in listing.lines() {
        let entry = raw.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        if entry.starts_with('/') || entry.starts_with('\\') {
            return Err(format!("Tar archive entry uses absolute path: '{entry}'."));
        }
        let bytes = entry.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(format!(
                "Tar archive entry uses drive-prefixed path: '{entry}'."
            ));
        }
        if entry.chars().any(|c| c == '\0' || c.is_ascii_control()) {
            return Err("Tar archive entry contains control characters.".to_owned());
        }
        if entry.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(format!(
                "Tar archive entry attempts parent traversal: '{entry}'."
            ));
        }
    }
    Ok(())
}

pub fn package_single_triple(
    repo_root: &Path,
    version: &str,
    opts: &PackageOpts,
    triple: &str,
    builder: CargoBuilder,
    already_built: bool,
) -> Result<(), String> {
    deb::validate_package_version(version)?;
    if env::consts::OS != "macos" {
        return Err("macOS packaging requires a macOS host.".to_owned());
    }
    for tool in ["cargo", "hdiutil", "pkgbuild"] {
        if !command_exists(tool) {
            return Err(format!("Missing tool: {tool}"));
        }
    }
    if !already_built {
        run_three_pass_cli_build(repo_root, builder, &opts.profile, triple, false)?;
    }

    let bins = available_bundle_bins(repo_root);
    let bin_dir = target_bin_dir(repo_root, triple, &opts.profile);
    let stage = opts.out_dir.join(format!("stage-macos-{triple}"));
    let payload_bin = stage.join("bin");
    let payload_doc = stage.join("share/doc/sharbh");
    reset_dir(&payload_bin)?;
    fs::create_dir_all(&payload_doc)
        .map_err(|e| format!("Cannot create {}: {e}", payload_doc.display()))?;

    for bin in bins {
        let dst = payload_bin.join(bin);
        copy_file(&bin_dir.join(bin), &dst)?;
        set_executable_if_unix(&dst)?;
    }
    for doc in ["LICENSE", "NOTICE", "README.md"] {
        copy_file(&repo_root.join(doc), &payload_doc.join(doc))?;
    }

    sign_binaries_if_configured(&payload_bin)?;

    let dmg_path = opts.out_dir.join(format!("sharbh-v{version}-{triple}.dmg"));
    let pkg_path = opts.out_dir.join(format!("sharbh-v{version}-{triple}.pkg"));
    let pkg_version = deb::semver_to_msi_version(version);

    build_dmg(&stage, &dmg_path)?;
    build_cli_pkg(&stage, &pkg_path, &pkg_version)?;
    notarize_if_configured(&dmg_path)?;

    let _ = fs::remove_dir_all(&stage);
    Ok(())
}

pub fn merge_universal(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    deb::validate_package_version(version)?;
    let has_desktop = has_desktop_crates(repo_root);
    if opts.dry_run {
        println!("[macos-universal v{version}] Dry-run plan:");
        println!(
            "  - Combine aarch64-apple-darwin and x86_64-apple-darwin binaries with lipo -> universal"
        );
        println!(
            "  - Emit {}/sharbh-cli-v{version}-universal-apple-darwin.tar.gz (+ .tar.zst, {} CLI binaries)",
            opts.out_dir.display(),
            V01_CLI_BINS.len()
        );
        if has_desktop {
            println!(
                "  - Assemble {}/Sharbh.app ({} universal binaries, Sharbh.icns, Info.plist)",
                opts.out_dir.display(),
                V01_DESKTOP_BINS.len()
            );
            println!(
                "  - Emit {}/sharbh-v{version}-macos-universal.dmg and .pkg (/Applications/Sharbh.app)",
                opts.out_dir.display()
            );
        } else {
            println!(
                "  - Emit {}/sharbh-v{version}-macos-universal.pkg and .dmg (/usr/local)",
                opts.out_dir.display()
            );
        }
        return Ok(());
    }
    if env::consts::OS != "macos" {
        return Err("macOS universal merge requires a macOS host.".to_owned());
    }
    for tool in ["lipo", "hdiutil", "pkgbuild", "tar"] {
        if !command_exists(tool) {
            return Err(format!("Missing tool: {tool}"));
        }
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;

    let arm_tar = opts
        .out_dir
        .join(format!("sharbh-cli-v{version}-aarch64-apple-darwin.tar.gz"));
    let x64_tar = opts
        .out_dir
        .join(format!("sharbh-cli-v{version}-x86_64-apple-darwin.tar.gz"));
    let work = opts.out_dir.join(".tmp-macos-universal");
    let arm_dir = work.join("arm64");
    let x64_dir = work.join("x86_64");
    reset_dir(&arm_dir)?;
    reset_dir(&x64_dir)?;

    let bins = available_bundle_bins(repo_root);
    let arm_target_dir = target_bin_dir(repo_root, "aarch64-apple-darwin", &opts.profile);
    let x64_target_dir = target_bin_dir(repo_root, "x86_64-apple-darwin", &opts.profile);
    let has_target_bins = bins
        .iter()
        .all(|b| arm_target_dir.join(b).is_file() && x64_target_dir.join(b).is_file());

    let (arm_bins, x64_bins) = if has_target_bins {
        (arm_target_dir, x64_target_dir)
    } else if arm_tar.is_file() && x64_tar.is_file() {
        extract_tar_gz(&arm_tar, &arm_dir)?;
        extract_tar_gz(&x64_tar, &x64_dir)?;
        (arm_dir.clone(), x64_dir.clone())
    } else {
        (arm_target_dir, x64_target_dir)
    };
    let stage = work.join("stage");
    let uni_cli_stage = work.join("cli-stage");
    let payload_bin = stage.join("bin");
    let payload_doc = stage.join("share/doc/sharbh");
    reset_dir(&payload_bin)?;
    reset_dir(&uni_cli_stage)?;
    fs::create_dir_all(&payload_doc)
        .map_err(|e| format!("Cannot create {}: {e}", payload_doc.display()))?;

    let find_arch_bin = |root: &Path, bin: &str| -> std::path::PathBuf {
        let direct = root.join(bin);
        if direct.is_file() {
            return direct;
        }
        let in_bin = root.join("bin").join(bin);
        if in_bin.is_file() {
            return in_bin;
        }
        root.join("libexec/sharbh").join(bin)
    };
    for bin in bins {
        let out_bin = payload_bin.join(bin);
        let mut cmd = Command::new("lipo");
        cmd.arg("-create")
            .arg(find_arch_bin(&arm_bins, bin))
            .arg(find_arch_bin(&x64_bins, bin))
            .arg("-output")
            .arg(&out_bin);
        run_cmd(cmd, "lipo")?;
        set_executable_if_unix(&out_bin)?;
    }

    sign_binaries_if_configured(&payload_bin)?;
    let cli_bins = if has_desktop { V01_CLI_BINS } else { bins };
    for bin in cli_bins {
        let src = payload_bin.join(bin);
        if src.is_file() {
            let dst = if *bin == "srx" {
                uni_cli_stage.join("bin").join(bin)
            } else {
                uni_cli_stage.join("libexec/sharbh").join(bin)
            };
            copy_file(&src, &dst)?;
            set_executable_if_unix(&dst)?;
        }
    }
    for doc in ["LICENSE", "NOTICE", "README.md"] {
        copy_file(&repo_root.join(doc), &payload_doc.join(doc))?;
        copy_file(&repo_root.join(doc), &uni_cli_stage.join(doc))?;
    }

    create_tar_gz(
        &uni_cli_stage,
        &opts.out_dir.join(format!(
            "sharbh-cli-v{version}-universal-apple-darwin.tar.gz"
        )),
    )?;
    if command_exists("zstd") {
        create_tar_zst(
            &uni_cli_stage,
            &opts.out_dir.join(format!(
                "sharbh-cli-v{version}-universal-apple-darwin.tar.zst"
            )),
        )?;
    }

    let dmg_path = opts
        .out_dir
        .join(format!("sharbh-v{version}-macos-universal.dmg"));
    let pkg_path = opts
        .out_dir
        .join(format!("sharbh-v{version}-macos-universal.pkg"));
    let pkg_version = deb::semver_to_msi_version(version);

    let can_build_desktop_app = has_desktop
        && command_exists("sips")
        && command_exists("iconutil")
        && repo_root.join("brand/assets/icon.jpg").is_file()
        && V01_DESKTOP_BINS
            .iter()
            .all(|b| payload_bin.join(b).is_file());

    if can_build_desktop_app {
        let app_dir = opts.out_dir.join("Sharbh.app");
        assemble_desktop_app_bundle(
            repo_root,
            version,
            &app_dir,
            &payload_bin,
            &dmg_path,
            &pkg_path,
        )?;
    } else {
        build_dmg(&stage, &dmg_path)?;
        build_cli_pkg(&stage, &pkg_path, &pkg_version)?;
        notarize_if_configured(&dmg_path)?;
    }

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    deb::validate_package_version(version)?;
    let app_dir = opts.out_dir.join("Sharbh.app");
    let dmg_path = opts
        .out_dir
        .join(format!("sharbh-v{version}-macos-universal.dmg"));
    let pkg_path = opts
        .out_dir
        .join(format!("sharbh-v{version}-macos-universal.pkg"));
    let desktop = has_desktop_crates(repo_root);
    let bins_list = if desktop {
        V01_DESKTOP_BINS.join(" ")
    } else {
        available_bundle_bins(repo_root).join(" ")
    };

    if opts.dry_run {
        println!(
            "[macos v{version}] Dry-run plan (3 isolated builds, {} binaries):",
            if desktop {
                V01_DESKTOP_BINS.len()
            } else {
                V01_CLI_BINS.len()
            }
        );
        println!(
            "  - Pass 1 (arm64 + x86_64): cargo build --profile {} -p srxd --no-default-features",
            opts.profile
        );
        println!(
            "  - Pass 2 (arm64 + x86_64): cargo build --profile {} -p srx-sandbox --bins --features proxy,jail",
            opts.profile
        );
        println!(
            "  - Pass 3 (arm64 + x86_64): remaining CLI/TUI{} crates",
            if desktop { " + desktop" } else { "" }
        );
        println!("  - Combine with lipo -> universal binaries ({bins_list})");
        if desktop {
            println!(
                "  - Generate Sharbh.icns from brand/assets/icon.jpg via sips -s format png + iconutil"
            );
            println!(
                "  - Stage 14 Apache-2.0 Sharbh Nerd Font sidecar TTFs + MANIFEST.toml into Contents/Resources/Fonts/"
            );
            println!(
                "  - Assemble {} with Info.plist CFBundleShortVersionString={version} and ATSApplicationFontsPath=Fonts",
                app_dir.display()
            );
        }
        println!(
            "  - Optional inside-out codesign --options runtime --timestamp (no --deep; APPLE_SIGN_IDENTITY) and notarytool (APPLE_NOTARY_PROFILE)"
        );
        println!("  - Build {} via hdiutil", dmg_path.display());
        println!("  - Build {} via pkgbuild", pkg_path.display());
        return Ok(());
    }

    if env::consts::OS != "macos" {
        return Err("macOS packaging requires a macOS host.".to_owned());
    }
    ensure_runtime_crate(repo_root, "srxd")?;
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;

    if !desktop {
        let host = host_triple();
        let installed = installed_rustup_targets();
        if !opts.triples.is_empty() {
            let mut built = Vec::new();
            for explicit in &opts.triples {
                if !explicit.contains("-apple-darwin") {
                    continue;
                }
                let builder = select_cargo_builder(explicit, &host, &installed)?;
                run_three_pass_cli_build(repo_root, builder, &opts.profile, explicit, false)?;
                built.push((explicit.clone(), builder));
            }
            if built.len() >= 2 {
                return merge_universal(repo_root, version, opts);
            }
            if let Some((single, builder)) = built.first() {
                return package_single_triple(repo_root, version, opts, single, *builder, true);
            }
            return Err("No macOS targets specified in --triple.".to_owned());
        }
        if opts.host_only {
            let builder = select_cargo_builder(&host, &host, &installed)?;
            return package_single_triple(repo_root, version, opts, &host, builder, false);
        }
        let mut built = Vec::new();
        for t in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
            if let Ok(builder) = select_cargo_builder(t, &host, &installed) {
                run_three_pass_cli_build(repo_root, builder, &opts.profile, t, false)?;
                built.push(t);
            }
        }
        if built.len() == 2 {
            return merge_universal(repo_root, version, opts);
        }
        if let Some(single) = built.first() {
            return package_single_triple(
                repo_root,
                version,
                opts,
                single,
                CargoBuilder::Native,
                true,
            );
        }
        return Err("No macOS targets available to build.".to_owned());
    }

    for tool in ["cargo", "lipo", "sips", "iconutil", "hdiutil", "pkgbuild"] {
        if !command_exists(tool) {
            return Err(format!("Missing tool: {tool}"));
        }
    }

    let uni_bins = opts.out_dir.join(".tmp-macos-desktop-bins");
    reset_dir(&uni_bins)?;

    for t in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
        run_three_pass_cli_build(repo_root, CargoBuilder::Native, &opts.profile, t, true)?;
    }

    let arm_dir = target_bin_dir(repo_root, "aarch64-apple-darwin", &opts.profile);
    let x64_dir = target_bin_dir(repo_root, "x86_64-apple-darwin", &opts.profile);
    for bin in V01_DESKTOP_BINS {
        let mut cmd = Command::new("lipo");
        cmd.arg("-create")
            .arg(arm_dir.join(bin))
            .arg(x64_dir.join(bin))
            .arg("-output")
            .arg(uni_bins.join(bin));
        run_cmd(cmd, "lipo")?;
    }

    let res = assemble_desktop_app_bundle(
        repo_root, version, &app_dir, &uni_bins, &dmg_path, &pkg_path,
    );
    let _ = fs::remove_dir_all(&uni_bins);
    res
}

fn assemble_desktop_app_bundle(
    repo_root: &Path,
    version: &str,
    app_dir: &Path,
    universal_bin_dir: &Path,
    dmg_path: &Path,
    pkg_path: &Path,
) -> Result<(), String> {
    deb::validate_package_version(version)?;
    let macos_dir = app_dir.join("Contents/MacOS");
    let res_dir = app_dir.join("Contents/Resources");
    reset_dir(app_dir)?;
    fs::create_dir_all(&macos_dir)
        .map_err(|e| format!("Cannot create {}: {e}", macos_dir.display()))?;
    fs::create_dir_all(&res_dir)
        .map_err(|e| format!("Cannot create {}: {e}", res_dir.display()))?;

    for bin in V01_DESKTOP_BINS {
        let dst = macos_dir.join(bin);
        copy_file(&universal_bin_dir.join(bin), &dst)?;
        set_executable_if_unix(&dst)?;
    }

    let parent_dir = app_dir.parent().unwrap_or_else(|| Path::new("."));
    let iconset = parent_dir.join("Sharbh.iconset");
    reset_dir(&iconset)?;
    let icon_src = repo_root.join("brand/assets/icon.jpg");
    for sz in [16u32, 32, 128, 256, 512] {
        let sz_s = sz.to_string();
        let mut c1 = Command::new("sips");
        c1.args(["-s", "format", "png", "-z", &sz_s, &sz_s])
            .arg(&icon_src)
            .arg("--out")
            .arg(iconset.join(format!("icon_{sz}x{sz}.png")));
        run_cmd(c1, "sips")?;

        let dbl_s = (sz * 2).to_string();
        let mut c2 = Command::new("sips");
        c2.args(["-s", "format", "png", "-z", &dbl_s, &dbl_s])
            .arg(&icon_src)
            .arg("--out")
            .arg(iconset.join(format!("icon_{sz}x{sz}@2x.png")));
        run_cmd(c2, "sips")?;
    }
    let mut iconutil = Command::new("iconutil");
    iconutil
        .args(["-c", "icns"])
        .arg(&iconset)
        .arg("-o")
        .arg(res_dir.join("Sharbh.icns"));
    run_cmd(iconutil, "iconutil")?;
    let _ = fs::remove_dir_all(&iconset);

    let _ = super::stage_desktop_sidecar_fonts(repo_root, &res_dir.join("Fonts"))?;

    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>CFBundleName</key><string>Sharbh</string>\n  <key>CFBundleIdentifier</key><string>dev.sharbh.srx</string>\n  <key>CFBundleExecutable</key><string>srx-ui</string>\n  <key>CFBundleIconFile</key><string>Sharbh</string>\n  <key>CFBundleShortVersionString</key><string>{version}</string>\n  <key>CFBundleVersion</key><string>{version}</string>\n  <key>CFBundlePackageType</key><string>APPL</string>\n  <key>ATSApplicationFontsPath</key><string>Fonts</string>\n  <key>NSHighResolutionCapable</key><true/>\n</dict>\n</plist>\n"
    );
    super::windows::write_atomic_nofollow_artifact(
        &app_dir.join("Contents/Info.plist"),
        plist.as_bytes(),
    )
    .map_err(|e| format!("Cannot write Info.plist: {e}"))?;

    sign_binaries_if_configured(&macos_dir)?;
    if let Ok(identity) = env::var("APPLE_SIGN_IDENTITY")
        && !identity.is_empty()
    {
        validate_apple_env_arg("APPLE_SIGN_IDENTITY", &identity)?;
        let mut cs_app = Command::new("codesign");
        cs_app
            .args([
                "--force",
                "--options",
                "runtime",
                "--timestamp",
                "--sign",
                &identity,
            ])
            .arg(app_dir);
        run_cmd(cs_app, "codesign")?;
    }

    build_dmg(app_dir, dmg_path)?;
    if pkg_path.exists() {
        let _ = fs::remove_file(pkg_path);
    }
    let mut pkg = Command::new("pkgbuild");
    pkg.arg("--root")
        .arg(app_dir)
        .args([
            "--install-location",
            "/Applications/Sharbh.app",
            "--identifier",
            "dev.sharbh.srx",
            "--version",
            &deb::semver_to_msi_version(version),
        ])
        .arg(pkg_path);
    run_cmd(pkg, "pkgbuild")?;
    notarize_if_configured(dmg_path)?;
    Ok(())
}

fn sign_binaries_if_configured(bin_dir: &Path) -> Result<(), String> {
    if let Ok(identity) = env::var("APPLE_SIGN_IDENTITY")
        && !identity.is_empty()
    {
        validate_apple_env_arg("APPLE_SIGN_IDENTITY", &identity)?;
        for entry in fs::read_dir(bin_dir)
            .map_err(|e| format!("Cannot read {}: {e}", bin_dir.display()))?
            .flatten()
        {
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            {
                let mut cs = Command::new("codesign");
                cs.args([
                    "--force",
                    "--options",
                    "runtime",
                    "--timestamp",
                    "--sign",
                    &identity,
                ])
                .arg(&path);
                run_cmd(cs, "codesign")?;
            }
        }
    }
    Ok(())
}

fn build_dmg(src_folder: &Path, dmg_path: &Path) -> Result<(), String> {
    if dmg_path.exists() {
        let _ = fs::remove_file(dmg_path);
    }
    let mut dmg = Command::new("hdiutil");
    dmg.args(["create", "-volname", "Sharbh", "-srcfolder"])
        .arg(src_folder)
        .args(["-ov", "-format", "UDZO"])
        .arg(dmg_path);
    run_cmd(dmg, "hdiutil")
}

fn build_cli_pkg(payload_root: &Path, pkg_path: &Path, pkg_version: &str) -> Result<(), String> {
    if pkg_path.exists() {
        let _ = fs::remove_file(pkg_path);
    }
    let mut pkg = Command::new("pkgbuild");
    pkg.arg("--root")
        .arg(payload_root)
        .args([
            "--install-location",
            "/usr/local",
            "--identifier",
            "dev.sharbh.srx.cli",
            "--version",
            pkg_version,
        ])
        .arg(pkg_path);
    run_cmd(pkg, "pkgbuild")
}

fn notarize_if_configured(dmg_path: &Path) -> Result<(), String> {
    if let Ok(profile) = env::var("APPLE_NOTARY_PROFILE")
        && !profile.is_empty()
    {
        validate_apple_env_arg("APPLE_NOTARY_PROFILE", &profile)?;
        let mut notary = Command::new("xcrun");
        notary.args(["notarytool", "submit"]).arg(dmg_path).args([
            "--keychain-profile",
            &profile,
            "--wait",
        ]);
        run_cmd(notary, "xcrun notarytool")?;

        let mut stapler = Command::new("xcrun");
        stapler.args(["stapler", "staple"]).arg(dmg_path);
        run_cmd(stapler, "xcrun stapler")?;
    }
    Ok(())
}

fn extract_tar_gz(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    let mut list_cmd = Command::new("tar");
    list_cmd.arg("-tzf").arg(archive);
    let list_out = run_cmd_bounded(
        &mut list_cmd,
        Duration::from_secs(60),
        4 * 1024 * 1024,
        256 * 1024,
    )
    .map_err(|e| format!("Failed to list tar archive {}: {e}", archive.display()))?;
    if !list_out.status.success() {
        return Err(format!(
            "tar -tzf failed for {}: {}",
            archive.display(),
            String::from_utf8_lossy(&list_out.stderr).trim()
        ));
    }
    if list_out.stdout_truncated {
        return Err(format!(
            "tar -tzf listing for {} exceeded 4 MiB",
            archive.display()
        ));
    }
    validate_tar_listing(&String::from_utf8_lossy(&list_out.stdout))?;
    let mut cmd = Command::new("tar");
    cmd.arg("-xzf").arg(archive).arg("-C").arg(dst_dir);
    run_cmd(cmd, "tar")
}
