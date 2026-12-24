use super::{
    CargoBuilder, PackageOpts, V01_CLI_BINS, V01_DESKTOP_BINS, available_bundle_bins, copy_file,
    create_tar_zst, deb, ensure_runtime_crate, has_desktop_crates, host_triple,
    installed_rustup_targets, reset_dir, rpm, run_cmd, run_cmd_bounded, run_three_pass_cli_build,
    select_cargo_builder, set_executable_if_unix, target_bin_dir,
};
use crate::dispatch::command_exists;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const TARGETS: &[&str] = &["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"];
const BINARY_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const LDD_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const OBJDUMP_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const PROBE_MAX_STDERR_BYTES: usize = 256 * 1024;

pub fn parse_glibc_violations(objdump_output: &str) -> Vec<String> {
    let mut bad = BTreeSet::new();
    for token in objdump_output.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
    {
        let Some(ver) = token.strip_prefix("GLIBC_") else {
            continue;
        };
        let mut parts = ver.split('.');
        let Some(major_s) = parts.next() else {
            continue;
        };
        let Some(minor_s) = parts.next() else {
            continue;
        };
        let patch = match parts.next() {
            Some(p) => match p.parse::<u32>() {
                Ok(n) => n,
                Err(_) => continue,
            },
            None => 0,
        };
        if let (Ok(major), Ok(minor)) = (major_s.parse::<u32>(), minor_s.parse::<u32>())
            && (major > 2 || (major == 2 && (minor > 35 || (minor == 35 && patch > 0))))
        {
            bad.insert(token.to_owned());
        }
    }
    bad.into_iter().collect()
}

pub fn has_forbidden_ldd_libs(ldd_output: &str) -> bool {
    let lower = ldd_output.to_ascii_lowercase();
    lower.contains("libwebkit")
        || lower.contains("libgtk")
        || lower.contains("libssl")
        || lower.contains("libcrypto")
}

pub fn package_triple(
    repo_root: &Path,
    version: &str,
    opts: &PackageOpts,
    triple: &str,
    builder: CargoBuilder,
    already_built: bool,
) -> Result<(), String> {
    if !already_built {
        run_three_pass_cli_build(repo_root, builder, &opts.profile, triple, false)?;
    }

    let desktop = has_desktop_crates(repo_root);
    let bins = available_bundle_bins(repo_root);
    let bin_src_dir = target_bin_dir(repo_root, triple, &opts.profile);
    let deb_arch = deb::deb_arch_for_triple(triple);
    let rpm_arch = deb::rpm_arch_for_triple(triple);

    let appdir = opts.out_dir.join(format!("Sharbh-{triple}.AppDir"));
    let usr_bin = appdir.join("usr/bin");
    let usr_libexec = appdir.join("usr/libexec/sharbh");
    let usr_doc = appdir.join("usr/share/doc/sharbh");
    reset_dir(&usr_bin)?;
    fs::create_dir_all(&usr_libexec)
        .map_err(|e| format!("Cannot create {}: {e}", usr_libexec.display()))?;
    fs::create_dir_all(&usr_doc)
        .map_err(|e| format!("Cannot create {}: {e}", usr_doc.display()))?;

    for bin in bins {
        let is_public_bin = *bin == "srx" || (desktop && *bin == "srx-ui");
        let dst = if is_public_bin {
            usr_bin.join(bin)
        } else {
            usr_libexec.join(bin)
        };
        copy_file(&bin_src_dir.join(bin), &dst)?;
        set_executable_if_unix(&dst)?;
    }
    for doc in ["LICENSE", "NOTICE", "README.md"] {
        copy_file(&repo_root.join(doc), &usr_doc.join(doc))?;
    }

    let target_arch = triple.split('-').next().unwrap_or("");
    if env::consts::OS == "linux" && target_arch == env::consts::ARCH {
        let check_bin = if desktop {
            usr_bin.join("srx-ui")
        } else {
            usr_bin.join("srx")
        };
        if command_exists("ldd") {
            let mut ldd_cmd = Command::new("ldd");
            ldd_cmd.arg(&check_bin);
            let out = run_cmd_bounded(
                &mut ldd_cmd,
                BINARY_PROBE_TIMEOUT,
                LDD_MAX_STDOUT_BYTES,
                PROBE_MAX_STDERR_BYTES,
            )
            .map_err(|e| format!("Failed to run ldd: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "ldd failed for {}: {}",
                    check_bin.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            if out.stdout_truncated {
                return Err(format!(
                    "ldd output for {} exceeded {LDD_MAX_STDOUT_BYTES} bytes.",
                    check_bin.display()
                ));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            if has_forbidden_ldd_libs(&text) {
                return Err(format!(
                    "{} links forbidden library (libwebkit*, libgtk*, libssl*, or libcrypto*).",
                    check_bin.display()
                ));
            }
        }
        if command_exists("objdump") {
            let mut obj_cmd = Command::new("objdump");
            obj_cmd.arg("-T").arg(&check_bin);
            let out = run_cmd_bounded(
                &mut obj_cmd,
                BINARY_PROBE_TIMEOUT,
                OBJDUMP_MAX_STDOUT_BYTES,
                PROBE_MAX_STDERR_BYTES,
            )
            .map_err(|e| format!("Failed to run objdump: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "objdump -T failed for {}: {}",
                    check_bin.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            if out.stdout_truncated {
                return Err(format!(
                    "objdump -T output for {} exceeded {OBJDUMP_MAX_STDOUT_BYTES} bytes.",
                    check_bin.display()
                ));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let bad = parse_glibc_violations(&text);
            if !bad.is_empty() {
                return Err(format!(
                    "{} exceeds GLIBC 2.35 floor: {}",
                    check_bin.display(),
                    bad.join(", ")
                ));
            }
        }
    }

    if desktop {
        let icon_dir = appdir.join("usr/share/icons/hicolor/scalable/apps");
        let apps_dir = appdir.join("usr/share/applications");
        fs::create_dir_all(&icon_dir)
            .map_err(|e| format!("Cannot create {}: {e}", icon_dir.display()))?;
        fs::create_dir_all(&apps_dir)
            .map_err(|e| format!("Cannot create {}: {e}", apps_dir.display()))?;
        let mark = repo_root.join("brand/assets/mark.svg");
        copy_file(&mark, &icon_dir.join("sharbh.svg"))?;
        fs::write(
            apps_dir.join("sharbh.desktop"),
            "[Desktop Entry]\nName=Sharbh\nComment=Modular pure-Rust Agentic Development Environment\nExec=srx-ui\nIcon=sharbh\nType=Application\nCategories=Development;IDE;\n",
        )
        .map_err(|e| format!("Cannot write sharbh.desktop: {e}"))?;
        let _ =
            super::stage_desktop_sidecar_fonts(repo_root, &appdir.join("usr/share/fonts/sharbh"))?;
    }

    // Pure-Rust .deb (works on macOS and Linux).
    deb::build_deb(
        &appdir,
        &opts
            .out_dir
            .join(format!("sharbh-v{version}-{deb_arch}.deb")),
        version,
        deb_arch,
    )?;

    // Arch Linux .pkg.tar.zst (requires zstd).
    if command_exists("zstd") {
        deb::build_arch_pkg(
            &appdir,
            &opts
                .out_dir
                .join(format!("sharbh-v{version}-{rpm_arch}.pkg.tar.zst")),
            version,
            rpm_arch,
        )?;
        create_tar_zst(
            &appdir.join("usr"),
            &opts
                .out_dir
                .join(format!("sharbh-v{version}-{triple}.tar.zst")),
        )?;
    }

    // RPM via rpmbuild when installed, otherwise zero-dependency pure-Rust builder.
    let rpm_out = opts
        .out_dir
        .join(format!("sharbh-v{version}-{rpm_arch}.rpm"));
    if !deb::build_rpm(&appdir, &rpm_out, version, rpm_arch, bins)? {
        rpm::build_rpm_pure_rust(&appdir, &rpm_out, version, rpm_arch)?;
    }

    // Stage AppImage-only root entries after .deb/.pkg.tar.zst/.rpm are finalized.
    if desktop && command_exists("appimagetool") {
        copy_file(
            &appdir.join("usr/share/icons/hicolor/scalable/apps/sharbh.svg"),
            &appdir.join("sharbh.svg"),
        )?;
        copy_file(
            &appdir.join("usr/share/applications/sharbh.desktop"),
            &appdir.join("sharbh.desktop"),
        )?;
        #[cfg(unix)]
        {
            let apprun = appdir.join("AppRun");
            if apprun.exists() || fs::symlink_metadata(&apprun).is_ok() {
                let _ = fs::remove_file(&apprun);
            }
            std::os::unix::fs::symlink("usr/bin/srx-ui", &apprun)
                .map_err(|e| format!("Cannot create AppRun symlink: {e}"))?;
        }
        let mut cmd = Command::new("appimagetool");
        cmd.arg(&appdir).arg(
            opts.out_dir
                .join(format!("Sharbh-v{version}-{triple}.AppImage")),
        );
        run_cmd(cmd, "appimagetool")?;
    }

    let _ = fs::remove_dir_all(&appdir);
    Ok(())
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    let desktop = has_desktop_crates(repo_root);
    let bins_list = if desktop {
        V01_DESKTOP_BINS.join(" ")
    } else {
        available_bundle_bins(repo_root).join(" ")
    };

    if opts.dry_run {
        println!(
            "[linux v{version}] Dry-run plan (3 isolated builds, {} binaries):",
            if desktop {
                V01_DESKTOP_BINS.len()
            } else {
                V01_CLI_BINS.len()
            }
        );
        let triples: Vec<&str> = if !opts.triples.is_empty() {
            opts.triples
                .iter()
                .map(String::as_str)
                .filter(|t| t.contains("-linux-gnu"))
                .collect()
        } else {
            TARGETS.to_vec()
        };
        for t in triples {
            let deb_arch = deb::deb_arch_for_triple(t);
            let rpm_arch = deb::rpm_arch_for_triple(t);
            println!("  - Target {t}:");
            println!(
                "      Pass 1: cargo build --profile {} --target {t} -p srxd --no-default-features",
                opts.profile
            );
            println!(
                "      Pass 2: cargo build --profile {} --target {t} -p srx-sandbox --bins --features proxy,jail",
                opts.profile
            );
            println!(
                "      Pass 3: remaining CLI/TUI{} crates",
                if desktop { " + desktop" } else { "" }
            );
            println!(
                "      Verify native ldd excludes libwebkit*, libgtk*, libssl* and GLIBC <= 2.35"
            );
            println!(
                "      pure-Rust .deb -> {}/sharbh-v{version}-{deb_arch}.deb",
                opts.out_dir.display()
            );
            println!(
                "      Arch .pkg.tar.zst -> {}/sharbh-v{version}-{rpm_arch}.pkg.tar.zst",
                opts.out_dir.display()
            );
            println!(
                "      pure-Rust .rpm (or rpmbuild) -> {}/sharbh-v{version}-{rpm_arch}.rpm",
                opts.out_dir.display()
            );
            if desktop {
                println!(
                    "      appimagetool -> {}/Sharbh-v{version}-{t}.AppImage",
                    opts.out_dir.display()
                );
            }
            println!(
                "      tar --zstd ({bins_list}) -> {}/sharbh-v{version}-{t}.tar.zst",
                opts.out_dir.display()
            );
        }
        return Ok(());
    }

    ensure_runtime_crate(repo_root, "srxd")?;
    if !command_exists("cargo") {
        return Err("cargo not found.".to_owned());
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;

    let host = host_triple();
    let installed = installed_rustup_targets();
    let triples: Vec<String> = if !opts.triples.is_empty() {
        opts.triples
            .iter()
            .filter(|t| t.contains("-linux-gnu"))
            .cloned()
            .collect()
    } else if opts.host_only && host.contains("-linux-gnu") {
        vec![host.clone()]
    } else {
        TARGETS.iter().map(|t| (*t).to_owned()).collect()
    };

    let mut built_any = false;
    for t in &triples {
        let builder = match select_cargo_builder(t, &host, &installed) {
            Ok(b) => b,
            Err(reason) => {
                if opts.strict_all || !opts.triples.is_empty() {
                    return Err(reason);
                }
                println!("SKIP linux target {t}: {reason}");
                continue;
            }
        };
        package_triple(repo_root, version, opts, t, builder, false)?;
        built_any = true;
    }

    if !built_any {
        return Err("No Linux targets available to build on this host.".to_owned());
    }
    Ok(())
}
