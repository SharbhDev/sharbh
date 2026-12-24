use super::{
    PackageOpts, create_tar_gz, ensure_runtime_crate, reset_dir, run_cargo_build, run_cmd,
    run_cmd_bounded,
};
use crate::dispatch::command_exists;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const MAX_JNI_SCAN_ENTRIES: usize = 1_024;

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn bump_jni_scan_entries(scanned: &mut usize, dir: &Path) -> Result<(), String> {
    if *scanned >= MAX_JNI_SCAN_ENTRIES {
        return Err(format!(
            "JNI directory scan exceeded {MAX_JNI_SCAN_ENTRIES} entries under {}",
            dir.display()
        ));
    }
    *scanned += 1;
    Ok(())
}

fn load_segment_is_16k(line: &str) -> bool {
    if let Some(idx) = line.find("align 2**") {
        let digits: String = line[idx + 9..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(exp) = digits.parse::<u32>() {
            return exp >= 14;
        }
        return false;
    }
    if let Some(last) = line.split_whitespace().last()
        && let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
        && let Ok(val) = u64::from_str_radix(hex, 16)
    {
        return val >= 0x4000 && val.is_power_of_two();
    }
    false
}

pub fn has_16k_elf_alignment(readelf_output: &str) -> bool {
    let load_lines: Vec<&str> = readelf_output
        .lines()
        .filter(|line| line.split_whitespace().next() == Some("LOAD"))
        .collect();
    !load_lines.is_empty() && load_lines.iter().all(|l| load_segment_is_16k(l))
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    let headers_dir = repo_root.join("crates/srx-mobile/include");
    if opts.dry_run {
        println!("[mobile v{version}] Dry-run plan (Universal Phone + Tablet):");
        println!(
            "  - Apple (iOS/iPadOS): cargo build --release --target aarch64-apple-ios and aarch64-apple-ios-sim -p srx-mobile"
        );
        println!(
            "  - XCFramework with -headers {} (srx_mobile.h + module.modulemap) -> sharbh-apple-mobile-xcframework-v{version}.zip",
            headers_dir.display()
        );
        println!(
            "  - Android (Phone/Tablet): cargo ndk -P 26 (-t arm64-v8a -t x86_64) build --release -p srx-mobile (16 KB ELF align)"
        );
        println!(
            "  - Verify ELF LOAD p_align >= 16384 (drops legacy armeabi-v7a) -> sharbh-android-jniLibs-v{version}.tar.gz"
        );
        println!(
            "  - Export 313 clean-room Apache-2.0 mobile icon pairs (Android VectorDrawable XML + Apple SVG) -> sharbh-mobile-icons-v{version}.tar.gz"
        );
        return Ok(());
    }

    ensure_runtime_crate(repo_root, "srx-mobile")?;
    if !command_exists("cargo") {
        return Err("cargo not found.".to_owned());
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;
    let mut built_any = false;

    if env::consts::OS == "macos" {
        if !command_exists("xcodebuild") {
            return Err("xcodebuild not found on macOS.".to_owned());
        }
        if !command_exists("zip") {
            return Err("zip not found.".to_owned());
        }
        run_cargo_build(
            repo_root,
            "cargo",
            &["build"],
            Some("aarch64-apple-ios"),
            &["-p", "srx-mobile"],
        )?;
        run_cargo_build(
            repo_root,
            "cargo",
            &["build"],
            Some("aarch64-apple-ios-sim"),
            &["-p", "srx-mobile"],
        )?;
        let xcf = opts.out_dir.join("SrxMobile.xcframework");
        match fs::symlink_metadata(&xcf) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("Refusing to remove symlink {}", xcf.display()));
            }
            Ok(meta) if meta.file_type().is_dir() => {
                let _ = fs::remove_dir_all(&xcf);
            }
            Ok(_) => {
                let _ = fs::remove_file(&xcf);
            }
            Err(_) => {}
        }
        let mut xb = Command::new("xcodebuild");
        xb.arg("-create-xcframework")
            .arg("-library")
            .arg(repo_root.join("target/aarch64-apple-ios/release/libsrx_mobile.a"))
            .arg("-headers")
            .arg(&headers_dir)
            .arg("-library")
            .arg(repo_root.join("target/aarch64-apple-ios-sim/release/libsrx_mobile.a"))
            .arg("-headers")
            .arg(&headers_dir)
            .arg("-output")
            .arg(&xcf);
        run_cmd(xb, "xcodebuild")?;
        let mut zip = Command::new("zip");
        zip.arg("-qry")
            .arg(format!("sharbh-apple-mobile-xcframework-v{version}.zip"))
            .arg("SrxMobile.xcframework")
            .current_dir(&opts.out_dir);
        run_cmd(zip, "zip")?;
        let _ = fs::remove_dir_all(&xcf);
        built_any = true;
    }

    if command_exists("cargo-ndk") {
        let jni_dir = opts.out_dir.join("android-jniLibs");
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

        if command_exists("llvm-readelf") {
            let mut scanned = 0usize;
            for abi_entry in fs::read_dir(&jni_dir)
                .map_err(|e| format!("Cannot read {}: {e}", jni_dir.display()))?
            {
                bump_jni_scan_entries(&mut scanned, &jni_dir)?;
                let abi_entry = abi_entry
                    .map_err(|e| format!("Cannot read {} entry: {e}", jni_dir.display()))?;
                let abi_path = abi_entry.path();
                if !is_real_dir(&abi_path) {
                    continue;
                }
                for entry in fs::read_dir(&abi_path)
                    .map_err(|e| format!("Cannot read {}: {e}", abi_path.display()))?
                {
                    bump_jni_scan_entries(&mut scanned, &abi_path)?;
                    let entry = entry
                        .map_err(|e| format!("Cannot read {} entry: {e}", abi_path.display()))?;
                    let so = entry.path();
                    if is_real_file(&so) && so.extension().and_then(|e| e.to_str()) == Some("so") {
                        let mut readelf = Command::new("llvm-readelf");
                        readelf.arg("-l").arg(&so);
                        let out = run_cmd_bounded(
                            &mut readelf,
                            Duration::from_secs(30),
                            1024 * 1024,
                            64 * 1024,
                        )
                        .map_err(|e| format!("Failed to run llvm-readelf: {e}"))?;
                        if !out.status.success() {
                            return Err(format!(
                                "llvm-readelf failed for {}: {}",
                                so.display(),
                                String::from_utf8_lossy(&out.stderr).trim()
                            ));
                        }
                        if out.stdout_truncated {
                            return Err(format!(
                                "llvm-readelf output for {} exceeded 1 MiB",
                                so.display()
                            ));
                        }
                        if !has_16k_elf_alignment(&String::from_utf8_lossy(&out.stdout)) {
                            return Err(format!(
                                "{} lacks 16 KB ELF LOAD alignment.",
                                so.display()
                            ));
                        }
                    }
                }
            }
        }
        create_tar_gz(
            &jni_dir,
            &opts
                .out_dir
                .join(format!("sharbh-android-jniLibs-v{version}.tar.gz")),
        )?;
        let _ = fs::remove_dir_all(&jni_dir);
        built_any = true;
    }

    if !built_any {
        return Err(
            "Neither xcodebuild (macOS) nor cargo-ndk found. Cannot build mobile targets."
                .to_owned(),
        );
    }

    if is_real_file(&repo_root.join("crates/srx-font/Cargo.toml")) {
        let icons_stage = opts.out_dir.join("stage-mobile-icons");
        super::icons::stage_mobile_icons(repo_root, &icons_stage)?;
        create_tar_gz(
            &icons_stage,
            &opts
                .out_dir
                .join(format!("sharbh-mobile-icons-v{version}.tar.gz")),
        )?;
        let _ = fs::remove_dir_all(&icons_stage);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bump_jni_scan_entries_enforces_limit() {
        let mut scanned = MAX_JNI_SCAN_ENTRIES - 1;
        assert!(bump_jni_scan_entries(&mut scanned, Path::new(".")).is_ok());
        assert_eq!(scanned, MAX_JNI_SCAN_ENTRIES);
        assert!(bump_jni_scan_entries(&mut scanned, Path::new(".")).is_err());
    }
}
