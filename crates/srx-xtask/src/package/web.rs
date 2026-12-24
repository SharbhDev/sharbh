use super::{
    PackageOpts, copy_file, create_tar_gz, ensure_runtime_crate, reset_dir, run_cargo_build,
    run_cmd, run_cmd_bounded,
};
use crate::dispatch::command_exists;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const WEB_PAYLOAD_WARN_BYTES: usize = 1_572_864;
pub const WEB_PAYLOAD_CAP_BYTES: usize = 2_097_152;
const MAX_WEB_RAW_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_GZIP_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_GZIP_STDERR_BYTES: usize = 64 * 1024;
const GZIP_TIMEOUT: Duration = Duration::from_secs(60);
const GZIP_POLL_INTERVAL: Duration = Duration::from_millis(10);

static NEXT_WEB_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

fn read_regular_bytes_nofollow_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let pre =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "srx-web payload entry '{}' must be a regular non-symlink file.",
            path.display()
        ));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "srx-web payload file '{}' ({} B) exceeds {max_bytes} B cap.",
            path.display(),
            pre.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|e| format!("Cannot stat opened {}: {e}", path.display()))?;
    if !post.file_type().is_file() {
        return Err(format!(
            "Opened srx-web payload '{}' is not a regular file.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!(
                "srx-web payload '{}' changed between stat and open.",
                path.display()
            ));
        }
    }
    if post.len() > max_bytes {
        return Err(format!(
            "srx-web payload file '{}' ({} B) exceeds {max_bytes} B cap.",
            path.display(),
            post.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "srx-web payload file '{}' exceeded {max_bytes} B cap during read.",
            path.display()
        ));
    }
    Ok(buf)
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("Cannot stat {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "Output directory '{}' must be a non-symlink directory.",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid output file name: {}", path.display()))?;
    let seq = NEXT_WEB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Cannot create temp file {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot write {}: {err}", path.display()));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot install {}: {err}", path.display()));
    }
    Ok(())
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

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
    write_atomic_nofollow(&out_dir.join("Containerfile"), containerfile.as_bytes())
        .map_err(|e| format!("Cannot write Containerfile: {e}"))?;
    let _ = fs::remove_dir_all(&stage);
    Ok(())
}

pub fn measure_gzip_payload(stage: &Path) -> Result<usize, String> {
    let stage_meta =
        fs::symlink_metadata(stage).map_err(|e| format!("Cannot stat {}: {e}", stage.display()))?;
    if stage_meta.file_type().is_symlink() || !stage_meta.file_type().is_dir() {
        return Err(format!(
            "srx-web stage directory '{}' must be a non-symlink directory.",
            stage.display()
        ));
    }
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
    let stdout_pipe = gzip
        .stdout
        .take()
        .ok_or_else(|| "Failed to open gzip stdout pipe.".to_owned())?;
    let stderr_pipe = gzip
        .stderr
        .take()
        .ok_or_else(|| "Failed to open gzip stderr pipe.".to_owned())?;

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_stream(stdout_pipe, MAX_GZIP_STDOUT_BYTES));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_stream(stderr_pipe, MAX_GZIP_STDERR_BYTES));

    let files_for_writer = files;
    let writer = std::thread::spawn(move || -> Result<(), String> {
        let mut remaining = MAX_WEB_RAW_PAYLOAD_BYTES;
        for path in &files_for_writer {
            let bytes = read_regular_bytes_nofollow_capped(path, remaining)?;
            remaining = remaining.saturating_sub(bytes.len() as u64);
            stdin
                .write_all(&bytes)
                .map_err(|e| format!("Failed writing to gzip stdin: {e}"))?;
        }
        drop(stdin);
        Ok(())
    });

    let deadline = Instant::now() + GZIP_TIMEOUT;
    let status = loop {
        match gzip.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = gzip.kill();
                    let _ = gzip.wait();
                    let _ = writer.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "gzip timed out after {}s while measuring srx-web payload.",
                        GZIP_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(GZIP_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = gzip.kill();
                let _ = gzip.wait();
                let _ = writer.join();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("Failed waiting for gzip: {e}"));
            }
        }
    };
    let writer_res = writer
        .join()
        .map_err(|_| "gzip writer thread panicked.".to_owned())?;
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "gzip stdout reader thread panicked.".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "gzip stderr reader thread panicked.".to_owned())?;
    writer_res?;
    if stdout_truncated {
        return Err(format!(
            "gzip output exceeded {MAX_GZIP_STDOUT_BYTES} B cap while measuring srx-web payload."
        ));
    }
    if !status.success() {
        return Err(format!(
            "gzip failed while measuring srx-web payload: {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    Ok(stdout.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_nofollow_writes_regular_file() {
        let dir = std::env::temp_dir().join(format!("srx-xtask-web-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let out = dir.join("Containerfile");
        write_atomic_nofollow(&out, b"FROM scratch\n")
            .unwrap_or_else(|e| panic!("write_atomic_nofollow failed: {e}"));
        let got = fs::read_to_string(&out).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(got, "FROM scratch\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_nofollow_and_measure_gzip_reject_symlinks() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-xtask-web-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let stage = base.join("stage");
        fs::create_dir_all(&stage).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

        let sentinel = base.join("sentinel.txt");
        fs::write(&sentinel, "original").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        let link_out = stage.join("Containerfile");
        symlink(&sentinel, &link_out).unwrap_or_else(|e| panic!("symlink out: {e}"));
        let write_err = write_atomic_nofollow(&link_out, b"overwrite")
            .err()
            .unwrap_or_else(|| panic!("expected symlink overwrite rejection"));
        assert!(write_err.contains("symlink"));
        let after = fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, "original");

        let link_stage = base.join("stage-link");
        symlink(&stage, &link_stage).unwrap_or_else(|e| panic!("symlink stage: {e}"));
        let dir_err = measure_gzip_payload(&link_stage)
            .err()
            .unwrap_or_else(|| panic!("expected symlink stage rejection"));
        assert!(dir_err.contains("non-symlink directory"));

        let link_js = stage.join("app.js");
        symlink(&sentinel, &link_js).unwrap_or_else(|e| panic!("symlink js: {e}"));
        let file_err = measure_gzip_payload(&stage)
            .err()
            .unwrap_or_else(|| panic!("expected symlink js rejection"));
        assert!(file_err.contains("symlink"));

        let _ = fs::remove_dir_all(&base);
    }
}
