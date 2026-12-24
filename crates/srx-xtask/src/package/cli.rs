use super::{
    BuildScope, CargoBuilder, PackageOpts, SUPPORTED_TRIPLES, V01_CLI_BINS, copy_file,
    create_tar_gz, create_tar_zst, create_zip, ensure_runtime_crate, host_triple,
    installed_rustup_targets, is_musl_triple, manifests, reset_dir, run_cmd_bounded,
    run_three_pass_build, select_cargo_builder, set_executable_if_unix, target_bin_dir,
};
use crate::dispatch::command_exists;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const LDD_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const LDD_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const LDD_MAX_STDERR_BYTES: usize = 256 * 1024;

pub fn resolve_triples(opts: &PackageOpts) -> Result<Vec<(String, CargoBuilder)>, String> {
    let host = host_triple();
    let installed = installed_rustup_targets();

    if !opts.triples.is_empty() {
        let mut selected = Vec::with_capacity(opts.triples.len());
        for explicit in &opts.triples {
            let builder = select_cargo_builder(explicit, &host, &installed)?;
            selected.push((explicit.clone(), builder));
        }
        return Ok(selected);
    }
    if opts.host_only {
        let builder = select_cargo_builder(&host, &host, &installed)?;
        return Ok(vec![(host, builder)]);
    }

    let mut selected = Vec::new();
    let mut skipped = Vec::new();
    for triple in SUPPORTED_TRIPLES {
        match select_cargo_builder(triple, &host, &installed) {
            Ok(builder) => selected.push(((*triple).to_owned(), builder)),
            Err(reason) => skipped.push(((*triple).to_owned(), reason)),
        }
    }
    if opts.strict_all && !skipped.is_empty() {
        let lines: Vec<String> = skipped
            .iter()
            .map(|(t, r)| format!("  - {t}: {r}"))
            .collect();
        return Err(format!(
            "Missing toolchains for --strict-all:\n{}",
            lines.join("\n")
        ));
    }
    for (triple, reason) in &skipped {
        println!("SKIP target {triple}: {reason}");
    }
    if selected.is_empty() {
        return Err("No buildable target triples found on this host.".to_owned());
    }
    Ok(selected)
}

pub fn package_triple(
    repo_root: &Path,
    version: &str,
    opts: &PackageOpts,
    triple: &str,
    builder: CargoBuilder,
    already_built: bool,
) -> Result<(), String> {
    let stage = opts.out_dir.join(format!("stage-cli-{triple}"));
    reset_dir(&stage)?;
    if !already_built {
        run_three_pass_build(
            repo_root,
            builder,
            &opts.profile,
            triple,
            BuildScope::CliOnly,
            false,
        )?;
    }

    for doc in ["LICENSE", "NOTICE", "README.md"] {
        copy_file(&repo_root.join(doc), &stage.join(doc))?;
    }
    let bin_dir = target_bin_dir(repo_root, triple, &opts.profile);
    let is_win = triple.contains("windows");
    for bin in V01_CLI_BINS {
        let name = if is_win {
            format!("{bin}.exe")
        } else {
            (*bin).to_owned()
        };
        let dst = if is_win {
            stage.join(&name)
        } else if *bin == "srx" {
            stage.join("bin").join(&name)
        } else {
            stage.join("libexec/sharbh").join(&name)
        };
        copy_file(&bin_dir.join(&name), &dst)?;
        if !is_win {
            set_executable_if_unix(&dst)?;
        }
    }

    let target_arch = triple.split('-').next().unwrap_or("");
    if is_musl_triple(triple)
        && std::env::consts::OS == "linux"
        && target_arch == std::env::consts::ARCH
        && command_exists("ldd")
    {
        let check_bin = stage.join("bin/srx");
        let mut ldd_cmd = Command::new("ldd");
        ldd_cmd.arg(&check_bin);
        let out = run_cmd_bounded(
            &mut ldd_cmd,
            LDD_PROBE_TIMEOUT,
            LDD_MAX_STDOUT_BYTES,
            LDD_MAX_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed to run ldd on {}: {e}", check_bin.display()))?;
        if out.stdout_truncated {
            return Err(format!(
                "ldd output for {} exceeded {LDD_MAX_STDOUT_BYTES} bytes.",
                check_bin.display()
            ));
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let lower = combined.to_ascii_lowercase();
        let is_static =
            lower.contains("not a dynamic executable") || lower.contains("statically linked");
        if !is_static || lower.contains(".so.") || lower.contains(" => ") {
            return Err(format!(
                "Expected static musl binary for {}, got ldd output:\n{}",
                check_bin.display(),
                combined.trim()
            ));
        }
    }

    if is_win {
        create_zip(
            &stage,
            &opts
                .out_dir
                .join(format!("sharbh-cli-v{version}-{triple}.zip")),
        )?;
    } else {
        create_tar_gz(
            &stage,
            &opts
                .out_dir
                .join(format!("sharbh-cli-v{version}-{triple}.tar.gz")),
        )?;
        if command_exists("zstd") {
            create_tar_zst(
                &stage,
                &opts
                    .out_dir
                    .join(format!("sharbh-cli-v{version}-{triple}.tar.zst")),
            )?;
        }
    }
    let _ = fs::remove_dir_all(&stage);
    Ok(())
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    let bins_list = V01_CLI_BINS.join(" ");
    if opts.dry_run {
        println!(
            "[cli v{version}] Dry-run plan ({} binaries across 3 isolated Cargo passes, profile={}):",
            V01_CLI_BINS.len(),
            opts.profile
        );
        let triples: Vec<&str> = if !opts.triples.is_empty() {
            opts.triples.iter().map(String::as_str).collect()
        } else if opts.host_only {
            vec!["<host>"]
        } else {
            SUPPORTED_TRIPLES.to_vec()
        };
        for t in triples {
            let profile_flag = if opts.profile == "release" {
                "--release".to_owned()
            } else {
                format!("--profile {}", opts.profile)
            };
            println!("  - Target {t}:");
            println!(
                "      Pass 1: cargo build {profile_flag} --target {t} -p srxd --no-default-features"
            );
            println!(
                "      Pass 2: cargo build {profile_flag} --target {t} -p srx-sandbox --bins --features proxy,jail"
            );
            println!(
                "      Pass 3: cargo build {profile_flag} --target {t} -p srx-pty -p srx-llm -p srx-agent -p srx-oracle -p srx-lint -p srx"
            );
            let ext = if t.contains("windows") {
                "zip"
            } else {
                "tar.gz (+ .tar.zst)"
            };
            println!(
                "      Archive ({bins_list}) -> {}/sharbh-cli-v{version}-{t}.{ext}",
                opts.out_dir.display()
            );
        }
        if !opts.skip_manifests {
            println!(
                "  - Emit Homebrew, Scoop, WinGet, AUR, Chocolatey, Nix manifests -> {}/manifests/",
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

    let targets = resolve_triples(opts)?;
    for (triple, builder) in &targets {
        println!(
            "==> [cli] Building {triple} via {} (profile={})",
            builder.display_label(),
            opts.profile
        );
        package_triple(repo_root, version, opts, triple, *builder, false)?;
    }

    if !opts.skip_manifests {
        manifests::assemble_dir(version, &opts.out_dir, false)?;
    }
    Ok(())
}
