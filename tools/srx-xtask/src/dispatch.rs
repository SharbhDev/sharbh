use crate::package::run_cmd_bounded;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_VERSION_FILE_BYTES: u64 = 64 * 1024;
const RUSTUP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const RUSTUP_PROBE_MAX_BYTES: usize = 64 * 1024;
const TOOL_CAPTURE_TIMEOUT: Duration = Duration::from_secs(900);
const TOOL_CAPTURE_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const TOOL_CAPTURE_MAX_STDERR_BYTES: usize = 1024 * 1024;
static INSTALL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static NEXT_DISPATCH_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

pub(crate) fn read_regular_bytes_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to read non-regular or symlink file {}.",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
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
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path {} is not a regular file.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path {} changed between stat and open.",
                path.display()
            ));
        }
    }
    if fmeta.len() > max_bytes {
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
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

pub(crate) fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let buf = read_regular_bytes_capped(path, max_bytes)?;
    String::from_utf8(buf).map_err(|e| format!("File {} is not valid UTF-8: {e}", path.display()))
}

pub(crate) fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("Cannot inspect output directory {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "Refusing to write inside symlink or non-directory {}.",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file {}.",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid output file name {}.", path.display()))?;
    let seq = NEXT_DISPATCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Cannot create temp file {}: {e}", tmp.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot write {}: {e}", tmp.display()));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file {}.",
            path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Cannot rename {} to {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    Ok(())
}

pub const TOOL_CRATES: &[(&str, &str)] = &[
    ("srx-xtask", "tools/srx-xtask"),
    ("srx-docgen", "tools/srx-docgen"),
    ("srx-font", "tools/srx-font"),
    ("srx-track", "tools/srx-track"),
    ("srx-flow", "tools/srx-flow"),
    ("srx-research", "tools/srx-research"),
    ("srx-dossier", "tools/srx-dossier"),
    ("srx-site", "tools/srx-site"),
    ("srx-pitch", "tools/srx-pitch"),
    ("srx-brand", "tools/srx-brand"),
];

pub fn find_repo_root() -> Result<PathBuf, String> {
    if let Ok(cwd) = env::current_dir()
        && let Some(root) = walk_for_root(&cwd)
    {
        return Ok(root);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(root) = manifest_dir.parent().and_then(Path::parent)
        && root.join("VERSION").is_file()
        && root.join("Cargo.toml").is_file()
    {
        return Ok(root.to_path_buf());
    }
    Err("Cannot locate Sharbh repository root (missing VERSION and Cargo.toml).".to_owned())
}

fn walk_for_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join("VERSION").is_file() && dir.join("Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

pub fn read_version(repo_root: &Path) -> Result<String, String> {
    let path = repo_root.join("VERSION");
    let raw = read_regular_utf8_capped(&path, MAX_VERSION_FILE_BYTES)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("VERSION file {} is empty.", path.display()));
    }
    let parsed = crate::release::parse_semver(trimmed)?;
    Ok(parsed.to_string())
}

fn probe_rustup_cargo() -> Option<PathBuf> {
    let mut cmd = Command::new("rustup");
    cmd.args(["which", "cargo"]);
    let out = run_cmd_bounded(
        &mut cmd,
        RUSTUP_PROBE_TIMEOUT,
        RUSTUP_PROBE_MAX_BYTES,
        RUSTUP_PROBE_MAX_BYTES,
    )
    .ok()?;
    if !out.status.success() || out.stdout_truncated {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

pub fn resolved_cargo_program() -> PathBuf {
    if let Some(candidate) = probe_rustup_cargo()
        && is_executable_file(&candidate)
    {
        return candidate;
    }
    PathBuf::from("cargo")
}

pub fn toolchain_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.is_dir() && !dirs.iter().any(|existing| existing == &p) {
            dirs.push(p);
        }
    };

    if let Some(cargo_path) = probe_rustup_cargo()
        && let Some(parent) = cargo_path.parent()
    {
        push_unique(parent.to_path_buf());
    }

    if let Some(home) = env::var_os("HOME") {
        push_unique(PathBuf::from(home).join(".cargo/bin"));
    }

    #[cfg(target_os = "macos")]
    {
        for extra in [
            "/opt/homebrew/opt/rustup/bin",
            "/opt/homebrew/opt/lld/bin",
            "/opt/homebrew/opt/llvm/bin",
            "/usr/local/opt/rustup/bin",
            "/usr/local/opt/lld/bin",
            "/usr/local/opt/llvm/bin",
        ] {
            push_unique(PathBuf::from(extra));
        }
    }

    dirs
}

pub fn enriched_path_env() -> std::ffi::OsString {
    let mut combined = toolchain_search_dirs();
    if let Some(existing) = env::var_os("PATH") {
        for dir in env::split_paths(&existing) {
            if !combined.iter().any(|p| p == &dir) {
                combined.push(dir);
            }
        }
    }
    env::join_paths(combined).unwrap_or_else(|_| env::var_os("PATH").unwrap_or_default())
}

pub fn command_exists(name: &str) -> bool {
    let path_var = enriched_path_env();
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return true;
        }
        #[cfg(windows)]
        {
            let with_exe = dir.join(format!("{name}.exe"));
            if is_executable_file(&with_exe) {
                return true;
            }
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn is_safe_prebuilt_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        meta.is_file() && (mode & 0o111) != 0 && (mode & 0o022) == 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

pub fn shared_tools_target_dir(repo_id: &str) -> PathBuf {
    if let Some(explicit) = env::var_os("CARGO_TARGET_DIR")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    let state_root = env::var_os("SRX_STATE_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .or_else(|| env::var_os("USERPROFILE"))
                .map(|h| PathBuf::from(h).join(".local").join("state").join("srx"))
        })
        .unwrap_or_else(|| PathBuf::from(".srx-state"));
    state_root.join("tools-target").join(repo_id)
}

pub fn prebuilt_is_fresh(bin: &Path, crate_dir: &Path) -> bool {
    if !is_safe_prebuilt_executable(bin) {
        return false;
    }
    let Ok(bin_mtime) = fs::metadata(bin).and_then(|m| m.modified()) else {
        return false;
    };
    let manifest = crate_dir.join("Cargo.toml");
    let Ok(manifest_mtime) = fs::metadata(&manifest).and_then(|m| m.modified()) else {
        return false;
    };
    if manifest_mtime > bin_mtime {
        return false;
    }
    if let Some(repo_root) = crate_dir.parent().and_then(Path::parent) {
        for root_file in ["Cargo.toml", "rust-toolchain.toml"] {
            let path = repo_root.join(root_file);
            if let Ok(meta) = fs::metadata(&path)
                && let Ok(mtime) = meta.modified()
                && mtime > bin_mtime
            {
                return false;
            }
        }
    }
    let src_dir = crate_dir.join("src");
    if src_dir.is_dir() && has_newer_rs(&src_dir, bin_mtime, 0) {
        return false;
    }
    let shared_root = crate_dir
        .parent()
        .and_then(Path::parent)
        .map(|r| r.join("crates"))
        .filter(|p| p.is_dir())
        .or_else(|| crate_dir.parent().map(Path::to_path_buf));
    if let Some(crates_dir) = shared_root {
        let shared_files: &[&str] = match crate_dir.file_name().and_then(|s| s.to_str()) {
            Some("srx-font") | Some("srx-pitch") => &[
                "srx-icons/src/ir.rs",
                "srx-icons/src/trinity_vectors.rs",
                "srx-icons/src/nerd_vectors.rs",
                "srx-icons/src/ui_icons.rs",
                "srx-icons/src/file_icons.rs",
            ],
            Some("srx-site") => &[
                "srx-icons/src/ir.rs",
                "srx-icons/src/trinity_vectors.rs",
                "srx-icons/src/ui_icons.rs",
                "srx-icons/src/file_icons.rs",
            ],
            _ => &[],
        };
        for shared_rel in shared_files {
            let shared = crates_dir.join(shared_rel);
            if let Ok(meta) = fs::metadata(&shared)
                && let Ok(mtime) = meta.modified()
                && mtime > bin_mtime
            {
                return false;
            }
        }
    }
    true
}

fn has_newer_rs(dir: &Path, bin_mtime: SystemTime, depth: usize) -> bool {
    const MAX_DEPTH: usize = 64;
    if depth > MAX_DEPTH {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return true;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            return true;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if has_newer_rs(&path, bin_mtime, depth + 1) {
                return true;
            }
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let Ok(mtime) = fs::metadata(&path).and_then(|m| m.modified()) else {
                return true;
            };
            if mtime > bin_mtime {
                return true;
            }
        }
    }
    false
}

fn resolve_prebuilt(bin_name: &str, crate_dir: &Path) -> Option<PathBuf> {
    if env::var("SRX_NO_PREBUILT").ok().as_deref() == Some("1") {
        return None;
    }
    let home = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))?;
    let home_path = PathBuf::from(home);
    let exe_name = if cfg!(windows) && !bin_name.ends_with(".exe") {
        format!("{bin_name}.exe")
    } else {
        bin_name.to_owned()
    };
    for rel in [".local/bin", ".cargo/bin"] {
        let candidate = home_path.join(rel).join(&exe_name);
        if prebuilt_is_fresh(&candidate, crate_dir) {
            return Some(candidate);
        }
    }
    None
}

fn build_tool_command(
    repo_root: &Path,
    bin_name: &str,
    crate_rel: &str,
    args: &[String],
) -> Command {
    let crate_dir = repo_root.join(crate_rel);
    if let Some(bin) = resolve_prebuilt(bin_name, &crate_dir) {
        let mut cmd = Command::new(bin);
        cmd.args(args).current_dir(repo_root);
        cmd
    } else {
        let mut cmd = Command::new("cargo");
        cmd.arg("run")
            .arg("--quiet")
            .arg("--manifest-path")
            .arg(crate_dir.join("Cargo.toml"))
            .arg("--")
            .args(args)
            .env("CARGO_TARGET_DIR", shared_tools_target_dir("sharbh"))
            .current_dir(repo_root);
        cmd
    }
}

pub fn run_tool_exit_code(
    repo_root: &Path,
    bin_name: &str,
    crate_rel: &str,
    args: &[String],
) -> Result<u8, String> {
    let mut cmd = build_tool_command(repo_root, bin_name, crate_rel, args);
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let status = cmd
        .status()
        .map_err(|e| format!("Failed to start {bin_name}: {e}"))?;
    let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
    Ok(code)
}

pub fn run_tool(
    repo_root: &Path,
    bin_name: &str,
    crate_rel: &str,
    args: &[String],
) -> Result<(), String> {
    let mut cmd = build_tool_command(repo_root, bin_name, crate_rel, args);
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let status = cmd
        .status()
        .map_err(|e| format!("Failed to start {bin_name}: {e}"))?;
    if !status.success() {
        let code = status.code().unwrap_or(1);
        return Err(format!("{bin_name} exited with code {code}."));
    }
    Ok(())
}

pub fn run_tool_capture(
    repo_root: &Path,
    bin_name: &str,
    crate_rel: &str,
    args: &[String],
) -> Result<String, String> {
    let mut cmd = build_tool_command(repo_root, bin_name, crate_rel, args);
    let output = run_cmd_bounded(
        &mut cmd,
        TOOL_CAPTURE_TIMEOUT,
        TOOL_CAPTURE_MAX_STDOUT_BYTES,
        TOOL_CAPTURE_MAX_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to start {bin_name}: {e}"))?;
    if !output.status.success() {
        let code = output.status.code().unwrap_or(1);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        if trimmed.is_empty() {
            return Err(format!("{bin_name} exited with code {code}."));
        }
        return Err(format!("{bin_name} exited with code {code}: {trimmed}"));
    }
    if output.stdout_truncated {
        return Err(format!(
            "{bin_name} stdout exceeded {TOOL_CAPTURE_MAX_STDOUT_BYTES} bytes."
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|e| format!("{bin_name} produced non-UTF-8 stdout: {e}"))
}

pub fn install_tools(repo_root: &Path) -> Result<(), String> {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .ok_or_else(|| "HOME or USERPROFILE is not set.".to_owned())?;
    let install_dir = PathBuf::from(home).join(".local").join("bin");
    fs::create_dir_all(&install_dir)
        .map_err(|e| format!("Cannot create {}: {e}", install_dir.display()))?;

    let target_dir = shared_tools_target_dir("sharbh");
    for (bin_name, crate_rel) in TOOL_CRATES {
        let crate_dir = repo_root.join(crate_rel);
        let manifest = crate_dir.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let status = Command::new("cargo")
            .args(["build", "--release", "--manifest-path"])
            .arg(&manifest)
            .env("CARGO_TARGET_DIR", &target_dir)
            .current_dir(repo_root)
            .status()
            .map_err(|e| format!("Failed to build {bin_name}: {e}"))?;
        if !status.success() {
            return Err(format!("Build failed for {bin_name}."));
        }
        let exe_name = if cfg!(windows) {
            format!("{bin_name}.exe")
        } else {
            (*bin_name).to_owned()
        };
        let src = target_dir.join("release").join(&exe_name);
        let dst = install_dir.join(&exe_name);
        if let Ok(dst_meta) = fs::symlink_metadata(&dst)
            && dst_meta.file_type().is_symlink()
        {
            return Err(format!(
                "Refusing to overwrite symlink install target {}.",
                dst.display()
            ));
        }
        let seq = INSTALL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".{exe_name}.tmp.{}.{nanos}.{seq}", std::process::id());
        let tmp = install_dir.join(tmp_name);
        let mut src_file =
            fs::File::open(&src).map_err(|e| format!("Cannot open {}: {e}", src.display()))?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        let mut tmp_file = opts
            .open(&tmp)
            .map_err(|e| format!("Cannot create temp {}: {e}", tmp.display()))?;
        if let Err(e) = std::io::copy(&mut src_file, &mut tmp_file) {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "Cannot copy {} to {}: {e}",
                src.display(),
                tmp.display()
            ));
        }
        drop(tmp_file);
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!(
                "Cannot replace {} with {}: {e}",
                dst.display(),
                tmp.display()
            )
        })?;
        println!("Installed {}", dst.display());
    }
    Ok(())
}

/// Returns the ordered `cargo` argument vectors required to build the core
/// `L0/L1` runtime and sibling helper binaries (`srx`, `srxd`, `srx-pty`,
/// `srx-agent`, `srx-verify`, `srx-oracle`, `srx-proxy`, `srx-jail`).
pub fn build_core_plans(release: bool) -> Vec<Vec<String>> {
    let mut core = vec!["build".to_owned()];
    let mut sandbox = vec!["build".to_owned()];
    if release {
        core.push("--release".to_owned());
        sandbox.push("--release".to_owned());
    }
    core.extend(
        [
            "-p",
            "srx",
            "-p",
            "srxd",
            "-p",
            "srx-pty",
            "-p",
            "srx-agent",
            "-p",
            "srx-verify",
            "-p",
            "srx-oracle",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    sandbox.extend(
        ["-p", "srx-sandbox", "--bins", "--features", "proxy,jail"]
            .into_iter()
            .map(str::to_owned),
    );
    vec![core, sandbox]
}

/// Builds core `L0/L1` binaries and sibling helpers (`--release`, `--dry-run`).
pub fn run_build_core(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut release = false;
    let mut dry_run = false;
    for arg in args {
        match arg.as_str() {
            "--release" => release = true,
            "--dry-run" => dry_run = true,
            "-h" | "--help" => {
                println!(
                    "Usage: cargo xtask build-core [--release] [--dry-run]\n\
                     Builds srx, srxd, srx-pty, srx-agent, srx-verify, srx-oracle, srx-proxy, and srx-jail."
                );
                return Ok(());
            }
            other => {
                return Err(format!(
                    "Unknown flag '{other}' for build-core (expected --release, --dry-run, or --help)."
                ));
            }
        }
    }
    let plans = build_core_plans(release);
    if dry_run {
        for plan in &plans {
            println!("cargo {}", plan.join(" "));
        }
        return Ok(());
    }
    let cargo = resolved_cargo_program();
    let path_env = enriched_path_env();
    for plan in &plans {
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(plan)
            .status()
            .map_err(|e| format!("Failed to invoke cargo {}: {e}", plan.join(" ")))?;
        if !status.success() {
            return Err(format!("cargo {} exited with {status}.", plan.join(" ")));
        }
    }
    println!(
        "Built core runtime and helpers ({}): srx, srxd, srx-pty, srx-agent, srx-verify, srx-oracle, srx-proxy, srx-jail",
        if release { "release" } else { "debug" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-xtask-dispatch-{label}-{}-{nanos}", std::process::id());
        let dir = env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn read_version_accepts_regular_semver_file() {
        let dir = unique_tmp_dir("semver");
        let _ = fs::write(dir.join("VERSION"), "0.1.0\n");

        let res = read_version(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(res.ok().as_deref(), Some("0.1.0"));
    }

    #[cfg(unix)]
    #[test]
    fn read_version_rejects_symlink_version_file() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let real = dir.join("real.txt");
        let _ = fs::write(&real, "0.1.0\n");
        let _ = symlink(&real, dir.join("VERSION"));

        let res = read_version(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err(), "expected symlinked VERSION to be rejected");
    }

    #[test]
    fn shared_tools_target_dir_ends_with_repo_id_when_unset() {
        if env::var_os("CARGO_TARGET_DIR").is_none() {
            let p = shared_tools_target_dir("sharbh");
            assert!(p.ends_with("tools-target/sharbh"));
        }
    }

    #[test]
    fn prebuilt_is_fresh_detects_newer_root_cargo_or_toolchain() {
        let dir = unique_tmp_dir("fresh-root");
        let crate_dir = dir.join("tools").join("demo");
        let _ = fs::create_dir_all(crate_dir.join("src"));
        let _ = fs::write(crate_dir.join("Cargo.toml"), "[package]\nname = \"demo\"\n");
        let _ = fs::write(crate_dir.join("src/main.rs"), "fn main() {}\n");
        let bin = dir.join("demo-bin");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        let _ = opts.open(&bin);
        assert!(prebuilt_is_fresh(&bin, &crate_dir));
        std::thread::sleep(Duration::from_millis(20));
        let _ = fs::write(dir.join("rust-toolchain.toml"), "[toolchain]\n");
        assert!(!prebuilt_is_fresh(&bin, &crate_dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardening_read_regular_bytes_capped_rejects_symlink_and_oversize()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp_dir("read-bytes-capped");
        fs::create_dir_all(&dir)?;

        let real = dir.join("sample.bin");
        fs::write(&real, b"\0asm\x01\0\0\0")?;
        let got = read_regular_bytes_capped(&real, 128)?;
        assert_eq!(got, b"\0asm\x01\0\0\0");

        #[cfg(unix)]
        {
            let link = dir.join("sample-link.bin");
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(
                read_regular_bytes_capped(&link, 128).is_err(),
                "expected symlink read to be rejected"
            );
        }

        let oversized = dir.join("oversized.bin");
        let file = fs::File::create(&oversized)?;
        file.set_len(129)?;
        assert!(
            read_regular_bytes_capped(&oversized, 128).is_err(),
            "expected oversized read to be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hardening_write_atomic_nofollow_rejects_symlink_and_preserves_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp_dir("write-atomic-nofollow");
        fs::create_dir_all(&dir)?;

        let out = dir.join("out.bin");
        write_atomic_nofollow(&out, b"payload-v1")?;
        let got = read_regular_bytes_capped(&out, 128)?;
        assert_eq!(got, b"payload-v1");

        #[cfg(unix)]
        {
            let sentinel = dir.join("sentinel.txt");
            write_atomic_nofollow(&sentinel, b"original")?;
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&sentinel, &link)?;
            assert!(
                write_atomic_nofollow(&link, b"tampered").is_err(),
                "expected symlink overwrite to be rejected"
            );
            let after = read_regular_bytes_capped(&sentinel, 128)?;
            assert_eq!(after, b"original");
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn build_core_plans_cover_core_and_sandbox_helpers() {
        let debug_plans = build_core_plans(false);
        assert_eq!(debug_plans.len(), 2);
        assert!(!debug_plans[0].iter().any(|a| a == "--release"));
        assert!(!debug_plans[1].iter().any(|a| a == "--release"));
        for pkg in [
            "srx",
            "srxd",
            "srx-pty",
            "srx-agent",
            "srx-verify",
            "srx-oracle",
        ] {
            assert!(
                debug_plans[0].iter().any(|a| a == pkg),
                "missing core package {pkg}"
            );
        }
        assert!(debug_plans[1].iter().any(|a| a == "srx-sandbox"));
        assert!(debug_plans[1].iter().any(|a| a == "proxy,jail"));

        let release_plans = build_core_plans(true);
        assert_eq!(release_plans.len(), 2);
        assert!(release_plans[0].iter().any(|a| a == "--release"));
        assert!(release_plans[1].iter().any(|a| a == "--release"));
    }

    #[test]
    fn build_core_dry_run_accepts_flags_and_rejects_unknown() {
        let root = Path::new(".");
        assert!(run_build_core(root, &["--dry-run".to_owned()]).is_ok());
        assert!(run_build_core(root, &["--release".to_owned(), "--dry-run".to_owned()]).is_ok());
        assert!(run_build_core(root, &["--bogus".to_owned()]).is_err());
    }
}
