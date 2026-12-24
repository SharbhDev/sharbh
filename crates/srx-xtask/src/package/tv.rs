use super::{
    PackageOpts, copy_file, create_tar_gz, ensure_runtime_crate, reset_dir, run_cargo_build,
    run_cmd, run_cmd_bounded, web,
};
use crate::dispatch::command_exists;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const RUSTC_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const RUSTC_PROBE_MAX_BYTES: usize = 64 * 1024;

pub fn parse_rustc_minor(rustc_version_out: &str) -> Option<u32> {
    let ver = rustc_version_out.split_whitespace().nth(1)?;
    let minor = ver.split('.').nth(1)?;
    minor.split('-').next()?.parse::<u32>().ok()
}

pub fn rustc_meets_min_version(rustc_version_out: &str, min_major: u32, min_minor: u32) -> bool {
    let Some(ver) = rustc_version_out.split_whitespace().nth(1) else {
        return false;
    };
    let mut parts = ver.split('.');
    let Some(major_s) = parts.next() else {
        return false;
    };
    let Some(minor_s) = parts.next() else {
        return false;
    };
    let Ok(major) = major_s.parse::<u32>() else {
        return false;
    };
    let Ok(minor) = minor_s.split('-').next().unwrap_or("").parse::<u32>() else {
        return false;
    };
    major > min_major || (major == min_major && minor >= min_minor)
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    super::deb::validate_package_version(version)?;
    let headers_dir = repo_root.join("crates/srx-mobile/include");
    if opts.dry_run {
        println!("[tv v{version}] Dry-run plan:");
        println!(
            "  - tvOS (gated rustc >= 1.95.0): cargo build --release --target aarch64-apple-tvos and -sim -p srx-mobile -> sharbh-tvos-xcframework-v{version}.zip"
        );
        println!(
            "  - Android TV: cargo ndk -P 26 (-t arm64-v8a -t x86_64) build --release -p srx-mobile (16 KB ELF) -> sharbh-android-tv-jniLibs-v{version}.tar.gz"
        );
        println!(
            "  - Kiosk TV: cargo build --release -p srx-ui + in-process web::package_web(stage/web) -> sharbh-tv-kiosk-v{version}.tar.gz"
        );
        return Ok(());
    }

    ensure_runtime_crate(repo_root, "srx-mobile")?;
    for tool in ["cargo", "rustc"] {
        if !command_exists(tool) {
            return Err(format!("{tool} not found."));
        }
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;

    let mut ver_cmd = Command::new("rustc");
    ver_cmd.arg("--version");
    let ver_out = run_cmd_bounded(
        &mut ver_cmd,
        RUSTC_PROBE_TIMEOUT,
        RUSTC_PROBE_MAX_BYTES,
        RUSTC_PROBE_MAX_BYTES,
    )
    .map_err(|e| format!("Failed to run rustc --version: {e}"))?;
    if !ver_out.status.success() {
        return Err(format!(
            "rustc --version failed: {}",
            String::from_utf8_lossy(&ver_out.stderr).trim()
        ));
    }
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);

    if env::consts::OS == "macos" && command_exists("xcodebuild") {
        if rustc_meets_min_version(&ver_str, 1, 95) {
            run_cargo_build(
                repo_root,
                "cargo",
                &["build"],
                Some("aarch64-apple-tvos"),
                &["-p", "srx-mobile"],
            )?;
            run_cargo_build(
                repo_root,
                "cargo",
                &["build"],
                Some("aarch64-apple-tvos-sim"),
                &["-p", "srx-mobile"],
            )?;
            let xcf = opts.out_dir.join("SrxTv.xcframework");
            if xcf.exists() {
                let _ = fs::remove_dir_all(&xcf);
            }
            let mut xb = Command::new("xcodebuild");
            xb.arg("-create-xcframework")
                .arg("-library")
                .arg(repo_root.join("target/aarch64-apple-tvos/release/libsrx_mobile.a"))
                .arg("-headers")
                .arg(&headers_dir)
                .arg("-library")
                .arg(repo_root.join("target/aarch64-apple-tvos-sim/release/libsrx_mobile.a"))
                .arg("-headers")
                .arg(&headers_dir)
                .arg("-output")
                .arg(&xcf);
            run_cmd(xb, "xcodebuild")?;
            let mut zip = Command::new("zip");
            zip.arg("-qry")
                .arg(format!("sharbh-tvos-xcframework-v{version}.zip"))
                .arg("SrxTv.xcframework")
                .current_dir(&opts.out_dir);
            run_cmd(zip, "zip")?;
            let _ = fs::remove_dir_all(&xcf);
        } else if opts.require_tvos {
            return Err(format!(
                "Apple tvOS Tier 2 requires rustc >= 1.95.0 (found {}).",
                ver_str.trim()
            ));
        } else {
            println!(
                "NOTE: Skipping Apple tvOS (Tier 2 requires rustc >= 1.95.0; found {}).",
                ver_str.trim()
            );
        }
    }

    if command_exists("cargo-ndk") {
        let jni_dir = opts.out_dir.join("android-tv-jniLibs");
        reset_dir(&jni_dir)?;
        let existing_flags = env::var("RUSTFLAGS").unwrap_or_default();
        let flags = format!(
            "{existing_flags} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
        );
        let mut ndk = Command::new("cargo");
        ndk.env("RUSTFLAGS", flags)
            .args(["ndk", "-P", "26", "-t", "arm64-v8a", "-t", "x86_64", "-o"])
            .arg(&jni_dir)
            .args(["build", "--release", "-p", "srx-mobile"])
            .current_dir(repo_root);
        run_cmd(ndk, "cargo ndk")?;
        create_tar_gz(
            &jni_dir,
            &opts
                .out_dir
                .join(format!("sharbh-android-tv-jniLibs-v{version}.tar.gz")),
        )?;
        let _ = fs::remove_dir_all(&jni_dir);
    }

    run_cargo_build(repo_root, "cargo", &["build"], None, &["-p", "srx-ui"])?;
    let stage = opts.out_dir.join("stage-tv-kiosk");
    let web_stage = stage.join("web");
    reset_dir(&web_stage)?;
    let ui_bin = if cfg!(windows) {
        "srx-ui.exe"
    } else {
        "srx-ui"
    };
    copy_file(
        &repo_root.join("target/release").join(ui_bin),
        &stage.join(ui_bin),
    )?;
    web::package_web(repo_root, version, &opts.out_dir, Some(&web_stage))?;
    for doc in ["LICENSE", "NOTICE", "README.md"] {
        copy_file(&repo_root.join(doc), &stage.join(doc))?;
    }
    create_tar_gz(
        &stage,
        &opts
            .out_dir
            .join(format!("sharbh-tv-kiosk-v{version}.tar.gz")),
    )?;
    let _ = fs::remove_dir_all(&stage);
    Ok(())
}
