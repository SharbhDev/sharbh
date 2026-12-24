//! Zero-dependency pure-Rust GUI verification runner (`K-INV-15`, swatches, workloads).

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const CARGO_TREE_TIMEOUT: Duration = Duration::from_secs(60);
const SMOKE_RUN_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_SUBPROCESS_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_SUBPROCESS_STDERR_BYTES: usize = 256 * 1024;
const MAX_GUI_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 64;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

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
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to read symlink or non-regular file {}",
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
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed stating {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path {} changed between stat and open",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("File {} is not valid UTF-8: {e}", path.display()))
}

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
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

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle = std::thread::spawn(move || drain_bounded_stream(stdout_pipe, max_stdout));
    let stderr_handle = std::thread::spawn(move || drain_bounded_stream(stderr_pipe, max_stderr));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

/// Surface crates governed by the `K-INV-15` GUI dependency wall.
pub const SURFACE_CRATES: &[&str] = &["srx-kit", "srx-ui", "srx-drive", "srx-web"];

/// Crates forbidden anywhere in the transitive dependency tree of `srx-ui --features gpui-native`.
pub const FORBIDDEN_GPUI_NATIVE_CRATES: &[&str] = &[
    "cbindgen",
    "option-ext",
    "uniffi",
    "openssl-sys",
    "native-tls",
    "aws-lc-rs",
    "onig",
    "onig_sys",
    "gtk4-sys",
    "webkit2gtk-sys",
    "fltk-sys",
    "mupdf",
    "wry",
    "tao",
    "rusqlite",
    "srxd",
    "tokio",
    "reqwest",
    "hyper",
    "iced",
    "floem",
    "rune",
    "libduckdb-sys",
    "wasmtime",
    "postage",
    "futures-concurrency",
];

/// Browser storage tokens forbidden inside `crates/srx-web/src` (`INV-SURF-06`).
pub const FORBIDDEN_WEB_STORAGE_TOKENS: &[&str] = &[
    "localStorage",
    "sessionStorage",
    "IndexedDB",
    "document.cookie",
];

/// Crates forbidden anywhere in the transitive dependency tree of [`SURFACE_CRATES`].
pub const FORBIDDEN_SURFACE_CRATES: &[&str] = &[
    "rusqlite",
    "tokio",
    "rustls",
    "native-tls",
    "uniffi",
    "cbindgen",
    "libduckdb-sys",
    "gtk4-sys",
    "webkit2gtk-sys",
    "fltk-sys",
    "mupdf",
    "wry",
    "tao",
    "srxd",
    "gpui",
    "iced",
    "floem",
    "wgpu",
    "ratatui",
    "wasmtime",
    "openssl-sys",
    "aws-lc-rs",
    "onig",
    "onig_sys",
];

/// Crates forbidden anywhere in the transitive dependency tree of `srx-tui` (permits `ratatui`).
pub const FORBIDDEN_TUI_CRATES: &[&str] = &[
    "rusqlite",
    "tokio",
    "rustls",
    "native-tls",
    "uniffi",
    "cbindgen",
    "libduckdb-sys",
    "gtk4-sys",
    "webkit2gtk-sys",
    "fltk-sys",
    "mupdf",
    "wry",
    "tao",
    "srxd",
    "gpui",
    "iced",
    "floem",
    "wgpu",
    "wasmtime",
    "openssl-sys",
    "aws-lc-rs",
    "onig",
    "onig_sys",
];

/// Crates that must appear in `deny.toml` `[bans].deny` for GUI/surface hygiene.
pub const REQUIRED_DENY_BANS: &[&str] = &[
    "gtk4-sys",
    "webkit2gtk-sys",
    "fltk-sys",
    "mupdf",
    "uniffi",
    "cbindgen",
    "libduckdb-sys",
    "openssl-sys",
    "native-tls",
    "aws-lc-rs",
    "onig",
];

fn print_usage() {
    println!(
        "Usage: cargo xtask gui <wall|check|swatches|workloads|tier0|linked-libs <binary>|all>"
    );
}

/// Dispatches `cargo xtask gui` subcommands.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("all");
    match sub {
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "wall" => run_wall(repo_root),
        "check" => run_check(repo_root),
        "swatches" => run_swatches(repo_root),
        "workloads" => run_workloads(repo_root),
        "tier0" => run_tier0(repo_root),
        "linked-libs" => {
            let Some(bin_rel) = args.get(1).map(String::as_str) else {
                print_usage();
                return Err("Missing binary path for 'gui linked-libs'.".to_owned());
            };
            check_binary_linked_libs(repo_root, bin_rel)?;
            println!("OK: dynamic-link audit clean for {bin_rel}.");
            Ok(())
        }
        "all" => {
            run_wall(repo_root)?;
            run_check(repo_root)?;
            run_swatches(repo_root)?;
            run_workloads(repo_root)?;
            run_tier0(repo_root)
        }
        other => {
            print_usage();
            Err(format!("Unknown gui subcommand '{other}'."))
        }
    }
}

/// Checks exact crate names emitted by `cargo tree --prefix none` against `forbidden`.
pub fn check_dependency_tree_against(
    pkg: &str,
    tree_stdout: &str,
    forbidden: &[&str],
) -> Result<(), String> {
    let mut found: Vec<&str> = Vec::new();
    for raw_line in tree_stdout.lines() {
        let Some(name) = raw_line.split_whitespace().next() else {
            continue;
        };
        if forbidden.contains(&name) && !found.contains(&name) {
            found.push(name);
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Forbidden surface crate(s) in {pkg}: {}",
            found.join(", ")
        ))
    }
}

/// Checks `cargo tree --prefix none -f "{p} {f}"` output to ensure `gpui` never enables `test-support`.
pub fn check_gpui_native_features_text(tree_stdout: &str) -> Result<(), String> {
    for raw_line in tree_stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("gpui ") && trimmed.contains("test-support") {
            return Err(format!(
                "Forbidden feature 'test-support' enabled on gpui in srx-ui[gpui-native]: {trimmed}"
            ));
        }
    }
    Ok(())
}

/// Checks exact crate names emitted by `cargo tree --prefix none` against [`FORBIDDEN_SURFACE_CRATES`].
pub fn check_dependency_tree_text(pkg: &str, tree_stdout: &str) -> Result<(), String> {
    check_dependency_tree_against(pkg, tree_stdout, FORBIDDEN_SURFACE_CRATES)
}

fn run_cargo_status(repo_root: &Path, args: &[&str], label: &str) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(args)
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed spawning cargo for {label}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{label} failed with exit status {status}."))
    }
}

/// Verifies the `K-INV-15` surface dependency wall across [`SURFACE_CRATES`] and `srx-ui --features gpui-native`.
pub fn run_wall(repo_root: &Path) -> Result<(), String> {
    for pkg in SURFACE_CRATES {
        let mut cmd = Command::new("cargo");
        cmd.args(["tree", "--prefix", "none", "-p", pkg])
            .current_dir(repo_root);
        let output = run_command_bounded(
            &mut cmd,
            CARGO_TREE_TIMEOUT,
            MAX_SUBPROCESS_STDOUT_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed running cargo tree for {pkg}: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "cargo tree failed for {pkg}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if output.stdout_truncated {
            return Err(format!(
                "cargo tree output for {pkg} exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes"
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        check_dependency_tree_text(pkg, &stdout)?;
    }

    let mut gpui_cmd = Command::new("cargo");
    gpui_cmd
        .args([
            "tree",
            "--prefix",
            "none",
            "-p",
            "srx-ui",
            "--features",
            "gpui-native",
        ])
        .current_dir(repo_root);
    let gpui_out = run_command_bounded(
        &mut gpui_cmd,
        CARGO_TREE_TIMEOUT,
        MAX_SUBPROCESS_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed running cargo tree for srx-ui[gpui-native]: {e}"))?;
    if !gpui_out.status.success() {
        return Err(format!(
            "cargo tree failed for srx-ui[gpui-native]: {}",
            String::from_utf8_lossy(&gpui_out.stderr).trim()
        ));
    }
    if gpui_out.stdout_truncated {
        return Err(format!(
            "cargo tree output for srx-ui[gpui-native] exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes"
        ));
    }
    let gpui_stdout = String::from_utf8_lossy(&gpui_out.stdout);
    check_dependency_tree_against(
        "srx-ui[gpui-native]",
        &gpui_stdout,
        FORBIDDEN_GPUI_NATIVE_CRATES,
    )?;

    let mut gpui_feat_cmd = Command::new("cargo");
    gpui_feat_cmd
        .args([
            "tree",
            "--prefix",
            "none",
            "-f",
            "{p} {f}",
            "-p",
            "srx-ui",
            "--features",
            "gpui-native",
        ])
        .current_dir(repo_root);
    let gpui_feat_out = run_command_bounded(
        &mut gpui_feat_cmd,
        CARGO_TREE_TIMEOUT,
        MAX_SUBPROCESS_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed running cargo tree features for srx-ui[gpui-native]: {e}"))?;
    if !gpui_feat_out.status.success() {
        return Err(format!(
            "cargo tree features failed for srx-ui[gpui-native]: {}",
            String::from_utf8_lossy(&gpui_feat_out.stderr).trim()
        ));
    }
    if gpui_feat_out.stdout_truncated {
        return Err(format!(
            "cargo tree features output for srx-ui[gpui-native] exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes"
        ));
    }
    let gpui_feat_stdout = String::from_utf8_lossy(&gpui_feat_out.stdout);
    check_gpui_native_features_text(&gpui_feat_stdout)?;

    let mut tui_cmd = Command::new("cargo");
    tui_cmd
        .args(["tree", "--prefix", "none", "-p", "srx-tui"])
        .current_dir(repo_root);
    let tui_out = run_command_bounded(
        &mut tui_cmd,
        CARGO_TREE_TIMEOUT,
        MAX_SUBPROCESS_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed running cargo tree for srx-tui: {e}"))?;
    if !tui_out.status.success() {
        return Err(format!(
            "cargo tree failed for srx-tui: {}",
            String::from_utf8_lossy(&tui_out.stderr).trim()
        ));
    }
    if tui_out.stdout_truncated {
        return Err(format!(
            "cargo tree output for srx-tui exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes"
        ));
    }
    let tui_stdout = String::from_utf8_lossy(&tui_out.stdout);
    check_dependency_tree_against("srx-tui", &tui_stdout, FORBIDDEN_TUI_CRATES)?;

    println!(
        "OK: K-INV-15 surface dependency wall clean (srx-kit, srx-ui, srx-ui[gpui-native], srx-tui, srx-drive, srx-web)."
    );
    Ok(())
}

/// Runs `srx-kit --no-default-features`, strict `clippy`, and surface tests.
pub fn run_check(repo_root: &Path) -> Result<(), String> {
    run_cargo_status(
        repo_root,
        &["check", "--no-default-features", "-p", "srx-kit"],
        "srx-kit no-default-features check",
    )?;
    run_cargo_status(
        repo_root,
        &[
            "clippy",
            "-p",
            "srx-kit",
            "-p",
            "srx-ui",
            "-p",
            "srx-tui",
            "-p",
            "srx-drive",
            "-p",
            "srx-web",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        "surface clippy",
    )?;
    run_cargo_status(
        repo_root,
        &[
            "test",
            "-p",
            "srx-kit",
            "-p",
            "srx-ui",
            "-p",
            "srx-tui",
            "-p",
            "srx-drive",
            "-p",
            "srx-web",
        ],
        "surface tests",
    )
}

/// Runs base and CVD-safe 22-theme swatch audits via `srx-drive`.
pub fn run_swatches(repo_root: &Path) -> Result<(), String> {
    run_cargo_status(
        repo_root,
        &["run", "-p", "srx-drive", "--", "swatches"],
        "srx-drive swatches",
    )?;
    run_cargo_status(
        repo_root,
        &["run", "-p", "srx-drive", "--", "swatches", "--cvd-safe"],
        "srx-drive swatches --cvd-safe",
    )
}

/// Verifies every crate in [`REQUIRED_DENY_BANS`] is declared in `deny.toml`.
pub fn check_deny_toml_bans(deny_text: &str) -> Result<(), String> {
    let mut missing: Vec<&str> = Vec::new();
    for name in REQUIRED_DENY_BANS {
        let needle = format!("crate = \"{name}\"");
        if !deny_text.contains(&needle) {
            missing.push(name);
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Missing required GUI/surface ban(s) in deny.toml: {}",
            missing.join(", ")
        ))
    }
}

/// Recursively verifies `srx-kit/src` contains no wall-clock calls (`Instant::now`, `SystemTime::now`).
pub fn check_kit_clock_hygiene(kit_src_dir: &Path) -> Result<(), String> {
    check_kit_clock_hygiene_at(kit_src_dir, 0)
}

fn check_kit_clock_hygiene_at(kit_src_dir: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err(format!(
            "Directory walk depth exceeded {MAX_WALK_DEPTH} at {}",
            kit_src_dir.display()
        ));
    }
    let entries = fs::read_dir(kit_src_dir)
        .map_err(|e| format!("Failed reading {}: {e}", kit_src_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed reading dir entry: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("Failed reading file type: {e}"))?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            check_kit_clock_hygiene_at(&path, depth + 1)?;
            continue;
        }
        if !ft.is_file() || path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = read_regular_utf8_capped(&path, MAX_GUI_SOURCE_BYTES)?;
        for forbidden in ["Instant::now", "SystemTime::now"] {
            if text.contains(forbidden) {
                return Err(format!(
                    "Forbidden wall-clock token '{forbidden}' in {}",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Recursively verifies `srx-web/src` contains no persistent browser storage tokens (`INV-SURF-06`).
pub fn check_web_storage_hygiene(web_src_dir: &Path) -> Result<(), String> {
    check_web_storage_hygiene_at(web_src_dir, 0)
}

fn check_web_storage_hygiene_at(web_src_dir: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err(format!(
            "Directory walk depth exceeded {MAX_WALK_DEPTH} at {}",
            web_src_dir.display()
        ));
    }
    let entries = fs::read_dir(web_src_dir)
        .map_err(|e| format!("Failed reading {}: {e}", web_src_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed reading dir entry: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("Failed reading file type: {e}"))?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            check_web_storage_hygiene_at(&path, depth + 1)?;
            continue;
        }
        if !ft.is_file() || path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = read_regular_utf8_capped(&path, MAX_GUI_SOURCE_BYTES)?;
        for forbidden in FORBIDDEN_WEB_STORAGE_TOKENS {
            if text.contains(forbidden) {
                return Err(format!(
                    "Forbidden browser storage token '{forbidden}' in {}",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Dynamic library prefixes forbidden inside core GUI binaries (`VER-SURF-34`).
pub const FORBIDDEN_LINKED_LIBS: &[&str] = &[
    "libgtk",
    "libwebkit",
    "libssl",
    "libcrypto",
    "libfltk",
    "libmupdf",
];

/// Checks `otool -L` or `ldd` output against [`FORBIDDEN_LINKED_LIBS`].
pub fn check_linked_libs_text(binary: &str, tool_stdout: &str) -> Result<(), String> {
    let lower = tool_stdout.to_ascii_lowercase();
    let mut found: Vec<&str> = Vec::new();
    for lib in FORBIDDEN_LINKED_LIBS {
        if lower.contains(lib) && !found.contains(lib) {
            found.push(lib);
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Forbidden dynamic library(s) linked into {binary}: {}",
            found.join(", ")
        ))
    }
}

/// Audits linked shared libraries for `binary_rel` using `otool -L` (macOS) or `ldd` (Linux).
pub fn check_binary_linked_libs(repo_root: &Path, binary_rel: &str) -> Result<(), String> {
    let bin_path = repo_root.join(binary_rel);
    if !bin_path.is_file() {
        return Err(format!(
            "Missing binary for dynamic-link audit: {}",
            bin_path.display()
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("otool");
        cmd.arg("-L").arg(&bin_path);
        let output = run_command_bounded(
            &mut cmd,
            Duration::from_secs(30),
            MAX_SUBPROCESS_STDOUT_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed running otool -L on {}: {e}", bin_path.display()))?;
        if !output.status.success() {
            return Err(format!(
                "otool -L failed for {}: {}",
                bin_path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if output.stdout_truncated {
            return Err(format!(
                "otool -L output for {} exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes",
                bin_path.display()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        check_linked_libs_text(binary_rel, &stdout)
    }
    #[cfg(target_os = "linux")]
    {
        let mut cmd = Command::new("ldd");
        cmd.arg(&bin_path);
        let output = run_command_bounded(
            &mut cmd,
            Duration::from_secs(30),
            MAX_SUBPROCESS_STDOUT_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed running ldd on {}: {e}", bin_path.display()))?;
        if !output.status.success() {
            return Err(format!(
                "ldd failed for {}: {}",
                bin_path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if output.stdout_truncated {
            return Err(format!(
                "ldd output for {} exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes",
                bin_path.display()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        check_linked_libs_text(binary_rel, &stdout)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = bin_path;
        Ok(())
    }
}

/// Runs Tier-0 GUI hygiene gates: `deny.toml` bans, `srx-kit` clock hygiene, `srx-web` storage hygiene, `srx-ui` state/srxcap round-trip, dynamic-link audit, and web/tv dry-runs.
pub fn run_tier0(repo_root: &Path) -> Result<(), String> {
    let deny_path = repo_root.join("deny.toml");
    let deny_text = read_regular_utf8_capped(&deny_path, MAX_GUI_SOURCE_BYTES)?;
    check_deny_toml_bans(&deny_text)?;

    check_kit_clock_hygiene(&repo_root.join("crates/srx-kit/src"))?;
    check_web_storage_hygiene(&repo_root.join("crates/srx-web/src"))?;

    let tmp_dir = std::env::temp_dir().join(format!("srx-gui-tier0-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating {}: {e}", tmp_dir.display()))?;
    let ui_state = tmp_dir.join("ui-state.json");
    let srxcap_dir = tmp_dir.join("srxcap");

    let roundtrip_res = (|| -> Result<(), String> {
        let mut cmd = Command::new("cargo");
        cmd.args(["run", "-p", "srx-ui", "--", "--smoke-render", "--cvd-safe"])
            .arg("--ui-state")
            .arg(&ui_state)
            .arg("--srxcap-dir")
            .arg(&srxcap_dir)
            .current_dir(repo_root);
        let output = run_command_bounded(
            &mut cmd,
            SMOKE_RUN_TIMEOUT,
            MAX_SUBPROCESS_STDOUT_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed spawning srx-ui tier0 smoke: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "srx-ui tier0 smoke failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for required in [
            "cvd_safe=true",
            "rotated_corrupt=false",
            "srx-ui srxcap: bytes=",
        ] {
            if !stdout.contains(required) {
                return Err(format!(
                    "srx-ui tier0 smoke output missing '{required}':\n{stdout}"
                ));
            }
        }
        let state_len = fs::metadata(&ui_state)
            .map_err(|e| format!("Missing {}: {e}", ui_state.display()))?
            .len();
        if state_len == 0 {
            return Err(format!("Empty ui-state file: {}", ui_state.display()));
        }
        let srxcap_file = srxcap_dir.join("smoke.srxcap");
        let srxcap_len = fs::metadata(&srxcap_file)
            .map_err(|e| format!("Missing {}: {e}", srxcap_file.display()))?
            .len();
        if srxcap_len == 0 {
            return Err(format!("Empty srxcap file: {}", srxcap_file.display()));
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    roundtrip_res?;

    check_binary_linked_libs(repo_root, "target/debug/srx-ui")?;

    let mut tui_smoke_cmd = Command::new("cargo");
    tui_smoke_cmd
        .args(["run", "-p", "srx", "--", "--smoke-render"])
        .current_dir(repo_root);
    let tui_smoke = run_command_bounded(
        &mut tui_smoke_cmd,
        SMOKE_RUN_TIMEOUT,
        MAX_SUBPROCESS_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed spawning srx tier0 smoke: {e}"))?;
    if !tui_smoke.status.success() {
        return Err(format!(
            "srx tier0 smoke failed: {}",
            String::from_utf8_lossy(&tui_smoke.stderr).trim()
        ));
    }
    let tui_smoke_stdout = String::from_utf8_lossy(&tui_smoke.stdout);
    if !tui_smoke_stdout.contains("srx-tui smoke render OK:") {
        return Err(format!(
            "srx tier0 smoke output missing 'srx-tui smoke render OK:':\n{tui_smoke_stdout}"
        ));
    }

    let mut tui_mini_cmd = Command::new("cargo");
    tui_mini_cmd
        .args(["run", "-p", "srx", "--", "--mini", "--smoke-render"])
        .current_dir(repo_root);
    let tui_mini = run_command_bounded(
        &mut tui_mini_cmd,
        SMOKE_RUN_TIMEOUT,
        MAX_SUBPROCESS_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed spawning srx mini tier0 smoke: {e}"))?;
    if !tui_mini.status.success() {
        return Err(format!(
            "srx mini tier0 smoke failed: {}",
            String::from_utf8_lossy(&tui_mini.stderr).trim()
        ));
    }
    let tui_mini_stdout = String::from_utf8_lossy(&tui_mini.stdout);
    if !tui_mini_stdout.contains("srx-tui mini smoke render OK:") {
        return Err(format!(
            "srx mini tier0 smoke output missing 'srx-tui mini smoke render OK:':\n{tui_mini_stdout}"
        ));
    }

    check_binary_linked_libs(repo_root, "target/debug/srx")?;

    crate::package::run(
        repo_root,
        &[
            "--target".to_owned(),
            "web".to_owned(),
            "--dry-run".to_owned(),
        ],
    )?;
    crate::package::run(
        repo_root,
        &[
            "--target".to_owned(),
            "tv".to_owned(),
            "--dry-run".to_owned(),
        ],
    )?;

    println!(
        "OK: GUI Tier-0 hygiene passed (deny bans, srx-kit clock hygiene, srx-web storage hygiene, srx-ui state/srxcap round-trip, srx-ui/srx dynamic-link audit, srx smoke/mini render, web/tv dry-run)."
    );
    Ok(())
}

/// Runs `srx-drive workloads --json` and asserts `"all_passed":true`.
pub fn run_workloads(repo_root: &Path) -> Result<(), String> {
    let mut cmd = Command::new("cargo");
    cmd.args(["run", "-p", "srx-drive", "--", "workloads", "--json"])
        .current_dir(repo_root);
    let output = run_command_bounded(
        &mut cmd,
        SMOKE_RUN_TIMEOUT,
        MAX_SUBPROCESS_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed spawning srx-drive workloads: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "srx-drive workloads failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout_truncated {
        return Err(format!(
            "srx-drive workloads output exceeded {MAX_SUBPROCESS_STDOUT_BYTES} bytes"
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    println!("{trimmed}");
    if trimmed.contains("\"all_passed\":true") {
        Ok(())
    } else {
        Err("srx-drive workloads JSON did not report \"all_passed\":true.".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"tree"), 4);
        assert_eq!(exact, b"tree");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"tree-overflow"), 4);
        assert_eq!(capped, b"tree");
        assert!(trunc_over);
    }

    #[test]
    fn gpui_native_feature_check_rejects_test_support_on_gpui() {
        let dirty = "srx-ui v0.0.1 gpui-native\ngpui v0.3.0 default,test-support,wayland\n";
        assert!(check_gpui_native_features_text(dirty).is_err());
        let clean = "srx-ui v0.0.1 gpui-native\ngpui v0.3.0 font-kit,wayland,x11\n";
        assert!(check_gpui_native_features_text(clean).is_ok());
    }

    #[test]
    fn hygiene_walkers_enforce_depth_and_skip_symlink_cycles() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-xtask-gui-hygiene-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("clean.rs"), "pub fn ok() -> bool { true }\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let _ = symlink(&dir, dir.join("self_loop"));
        }

        assert!(check_kit_clock_hygiene(&dir).is_ok());
        assert!(check_web_storage_hygiene(&dir).is_ok());
        assert!(check_kit_clock_hygiene_at(&dir, MAX_WALK_DEPTH + 1).is_err());
        assert!(check_web_storage_hygiene_at(&dir, MAX_WALK_DEPTH + 1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
