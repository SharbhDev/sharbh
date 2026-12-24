use super::{
    PackageOpts, copy_file, create_tar_gz, ensure_runtime_crate, reset_dir, run_cargo_build,
    run_cmd, run_cmd_bounded,
};
use crate::dispatch::command_exists;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const WEB_PAYLOAD_WARN_BYTES: usize = 1_572_864;
pub const WEB_PAYLOAD_CAP_BYTES: usize = 2_097_152;
const MAX_WEB_RAW_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Budget verdict returned by [`evaluate_web_payload_budget`] and [`verify_web_stage_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebBudgetVerdict {
    WithinTarget { gzip_bytes: usize },
    WarnAboveTarget { gzip_bytes: usize },
}

/// Evaluates a measured gzip payload size against the `1.5 MiB` target and `2.0 MiB` hard cap.
pub fn evaluate_web_payload_budget(gzip_bytes: usize) -> Result<WebBudgetVerdict, String> {
    if gzip_bytes == 0 {
        return Err("srx-web gzip payload must be non-empty.".to_owned());
    }
    if gzip_bytes > WEB_PAYLOAD_CAP_BYTES {
        return Err(format!(
            "srx-web gzip payload ({gzip_bytes} B) exceeds 2.0 MiB (2,097,152 B) hard cap."
        ));
    }
    if gzip_bytes > WEB_PAYLOAD_WARN_BYTES {
        return Ok(WebBudgetVerdict::WarnAboveTarget { gzip_bytes });
    }
    Ok(WebBudgetVerdict::WithinTarget { gzip_bytes })
}

/// Measures and validates a staged `srx-web` payload directory against the `W5` size budget.
pub fn verify_web_stage_bundle(stage: &Path) -> Result<WebBudgetVerdict, String> {
    let gzip_bytes = measure_gzip_payload(stage)?;
    evaluate_web_payload_budget(gzip_bytes)
}

/// Rejects desktop GPU/C-parser tokens and requires an explicit Canvas2D/DOM software fallback marker.
pub fn check_web_failover_markers(bundle_text: &str) -> Result<(), String> {
    if bundle_text.trim().is_empty() {
        return Err("srx-web bundle text must be non-empty.".to_owned());
    }
    let lower = bundle_text.to_ascii_lowercase();
    for banned in ["wgpu", "naga", "vello", "tree_sitter_"] {
        if lower.contains(banned) {
            return Err(format!(
                "srx-web bundle must not embed forbidden token '{banned}'."
            ));
        }
    }
    let has_failover = [
        "canvas",
        "getcontext(\"2d\")",
        "getcontext('2d')",
        "dom",
        "fallback",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    if !has_failover {
        return Err(
            "srx-web bundle must declare an explicit Canvas2D/DOM failover marker.".to_owned(),
        );
    }
    Ok(())
}

pub fn has_forbidden_web_deps(cargo_tree_output: &str) -> bool {
    cargo_tree_output.lines().any(|line| {
        let Some(pkg) = line.split_whitespace().next() else {
            return false;
        };
        pkg == "wgpu"
            || pkg.starts_with("wgpu-")
            || pkg == "naga"
            || pkg.starts_with("naga-")
            || pkg == "vello"
            || pkg.starts_with("vello-")
            || pkg.starts_with("vello_")
            || pkg == "tree-sitter"
            || pkg.starts_with("tree-sitter-")
    })
}

pub fn run(repo_root: &Path, version: &str, opts: &PackageOpts) -> Result<(), String> {
    if opts.dry_run {
        println!("[web v{version}] Dry-run plan:");
        println!(
            "  - Assert zero excluded GPU/C deps (wgpu, naga, vello, tree-sitter) via cargo tree --prefix none -p srx-web --target wasm32-unknown-unknown -e normal"
        );
        println!("  - cargo build --release --target wasm32-unknown-unknown -p srx-web");
        println!(
            "  - Bundle via trunk or wasm-bindgen, then run wasm-opt -Oz (Binaryen >= 119 flags) on both paths"
        );
        println!(
            "  - Enforce <= 2.0 MiB (2,097,152 B) gzip hard cap (<= 1.5 MiB / 1,572,864 B warning target) on *.wasm, *.js, and *.html separately from static assets"
        );
        if let Some(ref stage) = opts.stage_dir {
            println!(
                "  - Stage output into {} without asset copies, tarball, Containerfile, or stage cleanup",
                stage.display()
            );
        } else {
            println!(
                "  - Include index.html (if present), LICENSE, NOTICE, and brand/assets/{{mark.svg,mono.svg,icon.jpg}}"
            );
            println!(
                "  - Emit {}/sharbh-web-v{version}.tar.gz and runnable srx web serve {}/Containerfile",
                opts.out_dir.display(),
                opts.out_dir.display()
            );
        }
        return Ok(());
    }

    package_web(repo_root, version, &opts.out_dir, opts.stage_dir.as_deref())
}

pub fn package_web(
    repo_root: &Path,
    version: &str,
    out_dir: &Path,
    stage_dir: Option<&Path>,
) -> Result<(), String> {
    super::deb::validate_package_version(version)?;
    ensure_runtime_crate(repo_root, "srx-web")?;
    if !command_exists("cargo") {
        return Err("cargo not found.".to_owned());
    }

    let mut tree_cmd = Command::new("cargo");
    tree_cmd
        .args([
            "tree",
            "--prefix",
            "none",
            "-p",
            "srx-web",
            "--target",
            "wasm32-unknown-unknown",
            "-e",
            "normal",
        ])
        .current_dir(repo_root);
    let tree_out = run_cmd_bounded(
        &mut tree_cmd,
        Duration::from_secs(60),
        4 * 1024 * 1024,
        256 * 1024,
    )
    .map_err(|e| format!("Failed to run cargo tree: {e}"))?;
    if !tree_out.status.success() {
        return Err("cargo tree failed for srx-web.".to_owned());
    }
    if tree_out.stdout_truncated {
        return Err("cargo tree output for srx-web exceeded 4 MiB.".to_owned());
    }
    if has_forbidden_web_deps(&String::from_utf8_lossy(&tree_out.stdout)) {
        return Err("srx-web must not depend on wgpu, naga, vello, or tree-sitter.".to_owned());
    }

    let stage = if let Some(custom) = stage_dir {
        reset_dir(custom)?;
        custom.to_path_buf()
    } else {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
        let s = out_dir.join("stage-web");
        reset_dir(&s)?;
        fs::create_dir_all(s.join("assets"))
            .map_err(|e| format!("Cannot create {}: {e}", s.join("assets").display()))?;
        s
    };

    if command_exists("trunk") {
        let mut cmd = Command::new("trunk");
        cmd.args(["build", "--release", "--dist"])
            .arg(&stage)
            .current_dir(repo_root);
        run_cmd(cmd, "trunk")?;
    } else {
        if !command_exists("wasm-bindgen") {
            return Err("Neither trunk nor wasm-bindgen found.".to_owned());
        }
        run_cargo_build(
            repo_root,
            "cargo",
            &["build"],
            Some("wasm32-unknown-unknown"),
            &["-p", "srx-web"],
        )?;
        let mut wb = Command::new("wasm-bindgen");
        wb.arg(repo_root.join("target/wasm32-unknown-unknown/release/srx_web.wasm"))
            .arg("--out-dir")
            .arg(&stage)
            .args(["--target", "web"]);
        run_cmd(wb, "wasm-bindgen")?;
    }

    if command_exists("wasm-opt") {
        for entry in fs::read_dir(&stage)
            .map_err(|e| format!("Cannot read {}: {e}", stage.display()))?
            .flatten()
        {
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
                && path.extension().and_then(|e| e.to_str()) == Some("wasm")
            {
                let mut opt = Command::new("wasm-opt");
                opt.args([
                    "-Oz",
                    "--enable-bulk-memory",
                    "--enable-nontrapping-float-to-int",
                    "--enable-sign-ext",
                    "--enable-mutable-globals",
                    "-o",
                ])
                .arg(&path)
                .arg(&path);
                run_cmd(opt, "wasm-opt")?;
            }
        }
    }

    let index_src = repo_root.join("crates/srx-web/index.html");
    let index_dst = stage.join("index.html");
    if index_src.is_file() && !index_dst.is_file() {
        copy_file(&index_src, &index_dst)?;
    }

    if let WebBudgetVerdict::WarnAboveTarget { gzip_bytes } = verify_web_stage_bundle(&stage)? {
        eprintln!(
            "WARNING: srx-web gzip payload ({gzip_bytes} B) exceeds 1.5 MiB (1,572,864 B) target."
        );
    }

    if stage_dir.is_some() {
        return Ok(());
    }

    for doc in ["LICENSE", "NOTICE"] {
        copy_file(&repo_root.join(doc), &stage.join(doc))?;
    }
    for asset in ["mark.svg", "mono.svg", "icon.jpg"] {
        copy_file(
            &repo_root.join("brand/assets").join(asset),
            &stage.join("assets").join(asset),
        )?;
    }
    create_tar_gz(
        &stage,
        &out_dir.join(format!("sharbh-web-v{version}.tar.gz")),
    )?;

    let containerfile = format!(
        "FROM gcr.io/distroless/cc-debian12:nonroot\nLABEL org.opencontainers.image.title=\"Sharbh Web\"\nLABEL org.opencontainers.image.version=\"{version}\"\nLABEL org.opencontainers.image.licenses=\"Apache-2.0\"\nCOPY srx /usr/local/bin/srx\nCOPY web /srv/sharbh-web\nEXPOSE 8443\nENTRYPOINT [\"/usr/local/bin/srx\", \"web\", \"serve\", \"--root\", \"/srv/sharbh-web\"]\n"
    );
    fs::write(out_dir.join("Containerfile"), containerfile)
        .map_err(|e| format!("Cannot write Containerfile: {e}"))?;
    let _ = fs::remove_dir_all(&stage);
    Ok(())
}

pub fn measure_gzip_payload(stage: &Path) -> Result<usize, String> {
    let mut files = Vec::new();
    let mut total_raw_bytes = 0u64;
    for entry in fs::read_dir(stage)
        .map_err(|e| format!("Cannot read {}: {e}", stage.display()))?
        .flatten()
    {
        let path = entry.path();
        let is_payload_ext = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("wasm" | "js" | "html")
        );
        if !is_payload_ext {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "srx-web payload entry '{}' must not be a symlink.",
                path.display()
            ));
        }
        if meta.file_type().is_file() {
            total_raw_bytes = total_raw_bytes
                .checked_add(meta.len())
                .ok_or_else(|| "srx-web raw payload size overflow.".to_owned())?;
            if total_raw_bytes > MAX_WEB_RAW_PAYLOAD_BYTES {
                return Err(format!(
                    "srx-web raw payload ({total_raw_bytes} B) exceeds {MAX_WEB_RAW_PAYLOAD_BYTES} B cap."
                ));
            }
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "No *.wasm, *.js, or *.html payload files produced in {}.",
            stage.display()
        ));
    }

    let mut gzip = Command::new("gzip")
        .args(["-9", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start gzip: {e}"))?;
    let mut stdin = gzip
        .stdin
        .take()
        .ok_or_else(|| "Failed to open gzip stdin pipe.".to_owned())?;
    let files_for_writer = files;
    let writer = std::thread::spawn(move || -> Result<(), String> {
        for path in &files_for_writer {
            let bytes =
                fs::read(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
            stdin
                .write_all(&bytes)
                .map_err(|e| format!("Failed writing to gzip stdin: {e}"))?;
        }
        drop(stdin);
        Ok(())
    });
    let out = gzip
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for gzip: {e}"))?;
    writer
        .join()
        .map_err(|_| "gzip writer thread panicked.".to_owned())??;
    if !out.status.success() {
        return Err(format!(
            "gzip failed while measuring srx-web payload: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout.len())
}
