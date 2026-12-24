use crate::package::run_cmd_bounded;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Read;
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

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to read non-regular or symlink file {}.",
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
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte cap.",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("File {} is not valid UTF-8: {e}", path.display()))
}

pub const TOOL_CRATES: &[(&str, &str)] = &[
    ("srx-xtask", "crates/srx-xtask"),
    ("srx-docgen", "crates/srx-docgen"),
    ("srx-font", "crates/srx-font"),
    ("srx-track", "crates/srx-track"),
    ("srx-flow", "crates/srx-flow"),
    ("srx-research", "crates/srx-research"),
    ("srx-dossier", "crates/srx-dossier"),
    ("srx-site", "crates/srx-site"),
    ("srx-pitch", "crates/srx-pitch"),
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
    let src_dir = crate_dir.join("src");
    if src_dir.is_dir() && has_newer_rs(&src_dir, bin_mtime, 0) {
        return false;
    }
    if let Some(crates_dir) = crate_dir.parent() {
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
            .current_dir(repo_root);
        cmd
    }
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

    for (bin_name, crate_rel) in TOOL_CRATES {
        let crate_dir = repo_root.join(crate_rel);
        let manifest = crate_dir.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let status = Command::new("cargo")
            .args(["build", "--release", "--manifest-path"])
            .arg(&manifest)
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
        let src = crate_dir.join("target").join("release").join(&exe_name);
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
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Cannot set mode 0755 on {}: {e}", tmp.display()))?;
        }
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
}
