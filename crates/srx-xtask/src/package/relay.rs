use super::{
    CargoBuilder, PackageOpts, copy_file, create_tar_gz, create_zip, ensure_runtime_crate,
    host_triple, installed_rustup_targets, reset_dir, run_cargo_build_profile,
    select_cargo_builder, set_executable_if_unix, target_bin_dir,
};
use crate::dispatch::command_exists;
use std::fs;
use std::path::Path;

pub fn package_triple(
    repo_root: &Path,
    version: &str,
    opts: &PackageOpts,
    triple: &str,
    builder: CargoBuilder,
    suffixed: bool,
) -> Result<(), String> {
    super::deb::validate_package_version(version)?;
    ensure_runtime_crate(repo_root, "srx-relay")?;
    run_cargo_build_profile(
        repo_root,
        builder,
        &opts.profile,
        Some(triple),
        &["-p", "srx-relay"],
    )?;

    let stage = opts.out_dir.join(format!("stage-relay-{triple}"));
    reset_dir(&stage)?;
    let is_win = triple.contains("windows");
    let bin_name = if is_win { "srx-relay.exe" } else { "srx-relay" };
    let bin_src = target_bin_dir(repo_root, triple, &opts.profile).join(bin_name);
    let bin_dst = stage.join(bin_name);
    copy_file(&bin_src, &bin_dst)?;
    if !is_win {
        set_executable_if_unix(&bin_dst)?;
    }
    for doc in ["LICENSE", "NOTICE"] {
        copy_file(&repo_root.join(doc), &stage.join(doc))?;
    }
    super::manifests::write_atomic_nofollow(
        &stage.join("srx-relay.toml"),
        b"config_version = 1\nlisten_addr = \"0.0.0.0:443\"\nmax_client_hello_bytes = 4096\nhandshake_timeout_ms = 2000\nmax_streams_per_tenant = 32\nmax_bandwidth_mbps = 50\nmailbox_ttl_days = 14\n",
    )
    .map_err(|e| format!("Cannot write srx-relay.toml: {e}"))?;

    let archive_stem = if suffixed {
        format!("sharbh-relay-v{version}-{triple}")
    } else {
        format!("sharbh-relay-v{version}")
    };
    if is_win {
        create_zip(&stage, &opts.out_dir.join(format!("{archive_stem}.zip")))?;
    } else {
        create_tar_gz(&stage, &opts.out_dir.join(format!("{archive_stem}.tar.gz")))?;
    }
    let _ = fs::remove_dir_all(&stage);

    let containerfile = format!(
        "FROM gcr.io/distroless/cc-debian12:nonroot\nLABEL org.opencontainers.image.title=\"Sharbh Relay\"\nLABEL org.opencontainers.image.version=\"{version}\"\nLABEL org.opencontainers.image.licenses=\"Apache-2.0\"\nCOPY srx-relay /usr/local/bin/srx-relay\nCOPY srx-relay.toml /etc/srx/srx-relay.toml\nEXPOSE 443\nENTRYPOINT [\"/usr/local/bin/srx-relay\", \"--config\", \"/etc/srx/srx-relay.toml\"]\n"
    );
    super::manifests::write_atomic_nofollow(
        &opts.out_dir.join("Containerfile.relay"),
        containerfile.as_bytes(),
    )
    .map_err(|e| format!("Cannot write Containerfile.relay: {e}"))?;
    Ok(())
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    super::deb::validate_package_version(version)?;
    if opts.dry_run {
        println!("[relay v{version}] Dry-run plan:");
        println!("  - cargo build --profile {} -p srx-relay", opts.profile);
        println!(
            "  - Bundle srx-relay, LICENSE, NOTICE, and sample srx-relay.toml -> {}/sharbh-relay-v{version}.tar.gz",
            opts.out_dir.display()
        );
        println!("  - Emit {}/Containerfile.relay", opts.out_dir.display());
        return Ok(());
    }

    ensure_runtime_crate(repo_root, "srx-relay")?;
    if !command_exists("cargo") {
        return Err("cargo not found.".to_owned());
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;

    let host = host_triple();
    let installed = installed_rustup_targets();
    if opts.triples.is_empty() {
        let builder = select_cargo_builder(&host, &host, &installed)?;
        return package_triple(repo_root, version, opts, &host, builder, false);
    }
    for t in &opts.triples {
        let builder = select_cargo_builder(t, &host, &installed)?;
        package_triple(repo_root, version, opts, t, builder, true)?;
    }
    Ok(())
}
