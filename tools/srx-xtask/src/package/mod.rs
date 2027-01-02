pub mod cli;
pub mod deb;
pub mod distros;
pub mod fonts;
pub mod icons;
pub mod installer_templates;
pub mod installers;
pub mod linux;
pub mod macos;
pub mod manifests;
pub mod mobile;
pub mod relay;
pub mod rpm;
pub mod sync;
pub mod taps;
pub mod tv;
pub mod web;
pub mod windows;

use crate::dispatch::{command_exists, read_version};
use crate::sha256::sha256_file;
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const PACKAGE_PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);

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

fn open_regular_nofollow_checked(path: &Path, label: &str) -> Result<fs::File, String> {
    let pre = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect {label} {}: {e}", path.display()))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!("{label} must be a regular file (not a symlink)."));
    }
    let mut opts = fs::OpenOptions::new();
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
        return Err(format!("Opened {label} is not a regular file."));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!("{label} changed between stat and open."));
        }
    }
    Ok(file)
}

fn run_cmd_bounded_with_stdin(
    cmd: &mut Command,
    stdin: Stdio,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCmdOutput, String> {
    cmd.stdin(stdin)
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
                std::thread::sleep(PACKAGE_PROBE_POLL_INTERVAL);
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
    Ok(BoundedCmdOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

pub struct BoundedCmdOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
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

pub fn run_cmd_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCmdOutput, String> {
    run_cmd_bounded_with_stdin(cmd, Stdio::null(), timeout, max_stdout, max_stderr)
}

pub const SUPPORTED_TRIPLES: &[&str] = &[
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
];

pub const MUSL_CLI_TRIPLES: &[&str] = &["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildScope {
    CliOnly,
    Desktop,
}

pub fn is_musl_triple(triple: &str) -> bool {
    triple.contains("-linux-musl")
}

pub const V01_CLI_BINS: &[&str] = &[
    "srxd",
    "srx-proxy",
    "srx-jail",
    "srx-pty",
    "srx-llm",
    "srx-agent",
    "srx-verify",
    "srx-oracle",
    "srx-lint",
    "srx-wasm",
    "srx",
];

pub const V01_DESKTOP_BINS: &[&str] = &[
    "srxd",
    "srx-proxy",
    "srx-jail",
    "srx-ui",
    "srx-pty",
    "srx",
    "srx-agent",
    "srx-llm",
    "srx-index",
    "srx-verify",
    "srx-oracle",
    "srx-lint",
    "srx-relay",
    "srx-webview",
    "srx-wasm",
    "srx-voice",
];

pub const PASS3_CLI_CRATES: &[&str] = &[
    "srx-pty",
    "srx-llm",
    "srx-agent",
    "srx-verify",
    "srx-oracle",
    "srx-lint",
    "srx-wasm",
    "srx",
];

pub const PASS3_DESKTOP_CRATES: &[&str] = &[
    "srx-ui",
    "srx-pty",
    "srx",
    "srx-agent",
    "srx-llm",
    "srx-index",
    "srx-verify",
    "srx-oracle",
    "srx-lint",
    "srx-relay",
    "srx-webview",
    "srx-wasm",
    "srx-voice",
];

/// Canonical 14 clean-room Apache-2.0 Sharbh Nerd Font desktop sidecar `.ttf` files (`VER-SURF-64`).
pub const DESKTOP_SIDECAR_FONT_FILES: &[&str] = &[
    "SharbhNerdFont-Regular.ttf",
    "SharbhNerdFont-Bold.ttf",
    "SharbhNerdFont-Italic.ttf",
    "SharbhNerdFont-BoldItalic.ttf",
    "SharbhMonoNerdFont-Regular.ttf",
    "SharbhMonoNerdFont-Bold.ttf",
    "SharbhMonoNerdFont-Italic.ttf",
    "SharbhMonoNerdFont-BoldItalic.ttf",
    "SharbhMonoNerdFontMono-Regular.ttf",
    "SharbhMonoNerdFontMono-Bold.ttf",
    "SharbhMonoNerdFontMono-Italic.ttf",
    "SharbhMonoNerdFontMono-BoldItalic.ttf",
    "SharbhSymbolsNerdFont-Regular.ttf",
    "SharbhSymbolsNerdFontMono-Regular.ttf",
];

/// Builds, verifies, and stages all 14 Apache-2.0 Sharbh Nerd Font sidecar TTFs + `MANIFEST.toml`
/// for desktop installers only (`srx-web`, `srx-cli`, `srx-mobile`, and `srx-relay` stay 0 B).
pub fn stage_desktop_sidecar_fonts(repo_root: &Path, dst_dir: &Path) -> Result<usize, String> {
    if !repo_root.join("tools/srx-font/Cargo.toml").is_file() {
        return Ok(0);
    }
    fs::create_dir_all(dst_dir).map_err(|e| format!("Cannot create {}: {e}", dst_dir.display()))?;
    let dst_str = dst_dir.to_string_lossy().into_owned();
    let foundry_dir = env::var("SRX_FOUNDRY_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if let Some(dir) = foundry_dir {
        crate::dispatch::run_tool(
            repo_root,
            "srx-font",
            "tools/srx-font",
            &[
                "build".to_owned(),
                "--out-dir".to_owned(),
                dst_str,
                "--foundry-dir".to_owned(),
                dir,
                "--write-manifest".to_owned(),
            ],
        )?;
        if !dst_dir.join("MANIFEST.toml").is_file() {
            return Err(format!(
                "Missing generated foundry MANIFEST.toml in {}",
                dst_dir.display()
            ));
        }
    } else {
        crate::dispatch::run_tool(
            repo_root,
            "srx-font",
            "tools/srx-font",
            &["build".to_owned(), "--out-dir".to_owned(), dst_str],
        )?;
        let manifest_src = repo_root.join("brand/fonts/sharbh/MANIFEST.toml");
        if manifest_src.is_file() {
            crate::dispatch::run_tool(
                repo_root,
                "srx-font",
                "tools/srx-font",
                &["check".to_owned()],
            )?;
            copy_file(&manifest_src, &dst_dir.join("MANIFEST.toml"))?;
        }
    }
    for file in DESKTOP_SIDECAR_FONT_FILES {
        let path = dst_dir.join(file);
        if !path.is_file() {
            return Err(format!("Missing staged sidecar font {}", path.display()));
        }
    }
    Ok(DESKTOP_SIDECAR_FONT_FILES.len())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoBuilder {
    Native,
    Zigbuild { glibc_floor: &'static str },
    Xwin,
}

impl CargoBuilder {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::Native => "cargo build",
            Self::Zigbuild { .. } => "cargo zigbuild",
            Self::Xwin => "cargo xwin build",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackageOpts {
    pub target: String,
    pub out_dir: PathBuf,
    pub dry_run: bool,
    pub stage_dir: Option<PathBuf>,
    pub arch: String,
    pub require_tvos: bool,
    pub triples: Vec<String>,
    pub host_only: bool,
    pub strict_all: bool,
    pub profile: String,
    pub skip_manifests: bool,
    pub skip_relay: bool,
    pub skip_fonts: bool,
    pub skip_icons: bool,
    pub require_signed: bool,
}

impl PackageOpts {
    pub fn default_for_dist(out_dir: PathBuf) -> Self {
        Self {
            target: "dist".to_owned(),
            out_dir,
            dry_run: false,
            stage_dir: None,
            arch: "all".to_owned(),
            require_tvos: false,
            triples: Vec::new(),
            host_only: false,
            strict_all: false,
            profile: "dist".to_owned(),
            skip_manifests: false,
            skip_relay: false,
            skip_fonts: false,
            skip_icons: false,
            require_signed: false,
        }
    }
}

pub fn parse_opts(repo_root: &Path, version: &str, args: &[String]) -> Result<PackageOpts, String> {
    let mut target = "all".to_owned();
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut dry_run = false;
    let mut stage_dir: Option<PathBuf> = None;
    let mut arch = "all".to_owned();
    let mut require_tvos = false;
    let mut triples: Vec<String> = Vec::new();
    let mut host_only = false;
    let mut strict_all = false;
    let mut profile = "release".to_owned();
    let mut skip_manifests = false;
    let mut skip_relay = false;
    let mut skip_fonts = false;
    let mut skip_icons = false;
    let mut require_signed = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--target requires a value.".to_owned())?;
                target = val.clone();
                i += 2;
            }
            "--out" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--out requires a directory path.".to_owned())?;
                out_dir = resolve_abs_path(Path::new(val))?;
                i += 2;
            }
            "--stage-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--stage-dir requires a directory path.".to_owned())?;
                stage_dir = Some(resolve_abs_path(Path::new(val))?);
                i += 2;
            }
            "--arch" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--arch requires x64, arm64, or all.".to_owned())?;
                if !matches!(val.as_str(), "x64" | "arm64" | "all") {
                    return Err(format!(
                        "Invalid --arch value '{val}'. Use x64, arm64, or all."
                    ));
                }
                arch = val.clone();
                i += 2;
            }
            "--triple" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--triple requires a Rust target triple.".to_owned())?;
                triples.push(val.clone());
                i += 2;
            }
            "--profile" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--profile requires dist or release.".to_owned())?;
                if !matches!(val.as_str(), "dist" | "release") {
                    return Err(format!(
                        "Invalid --profile value '{val}'. Use dist or release."
                    ));
                }
                profile = val.clone();
                i += 2;
            }
            "--host-only" => {
                host_only = true;
                i += 1;
            }
            "--strict-all" => {
                strict_all = true;
                i += 1;
            }
            "--skip-manifests" => {
                skip_manifests = true;
                i += 1;
            }
            "--skip-relay" => {
                skip_relay = true;
                i += 1;
            }
            "--skip-fonts" => {
                skip_fonts = true;
                i += 1;
            }
            "--skip-icons" => {
                skip_icons = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--require-tvos" => {
                require_tvos = true;
                i += 1;
            }
            "--require-signed" => {
                require_signed = true;
                i += 1;
            }
            other => {
                return Err(format!("Unknown package argument '{other}'."));
            }
        }
    }

    Ok(PackageOpts {
        target,
        out_dir,
        dry_run,
        stage_dir,
        arch,
        require_tvos,
        triples,
        host_only,
        strict_all,
        profile,
        skip_manifests,
        skip_relay,
        skip_fonts,
        skip_icons,
        require_signed,
    })
}

pub fn resolve_abs_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir().map_err(|e| format!("Cannot read current directory: {e}"))?;
    Ok(cwd.join(path))
}

pub fn host_triple() -> String {
    match (env::consts::ARCH, env::consts::OS) {
        ("aarch64", "macos") => return "aarch64-apple-darwin".to_owned(),
        ("x86_64", "macos") => return "x86_64-apple-darwin".to_owned(),
        ("x86_64", "linux") => return "x86_64-unknown-linux-gnu".to_owned(),
        ("aarch64", "linux") => return "aarch64-unknown-linux-gnu".to_owned(),
        ("x86_64", "windows") => return "x86_64-pc-windows-msvc".to_owned(),
        ("aarch64", "windows") => return "aarch64-pc-windows-msvc".to_owned(),
        _ => {}
    }
    let mut rustc = Command::new("rustc");
    rustc.arg("-vV");
    if let Ok(out) = run_cmd_bounded(&mut rustc, Duration::from_secs(15), 64 * 1024, 64 * 1024)
        && out.status.success()
        && !out.stdout_truncated
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(host) = line.strip_prefix("host:") {
                let trimmed = host.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
        }
    }
    format!("{}-unknown-{}", env::consts::ARCH, env::consts::OS)
}

pub fn installed_rustup_targets() -> Vec<String> {
    let mut rustup = Command::new("rustup");
    rustup.args(["target", "list", "--installed"]);
    let Ok(out) = run_cmd_bounded(&mut rustup, Duration::from_secs(15), 256 * 1024, 64 * 1024)
    else {
        return Vec::new();
    };
    if !out.status.success() || out.stdout_truncated {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

pub fn has_desktop_crates(repo_root: &Path) -> bool {
    ["srx-ui", "srx-index", "srx-verify", "srx-oracle"]
        .iter()
        .all(|c| repo_root.join("crates").join(c).is_dir())
}

pub fn available_bundle_bins(repo_root: &Path) -> &'static [&'static str] {
    if has_desktop_crates(repo_root) {
        V01_DESKTOP_BINS
    } else {
        V01_CLI_BINS
    }
}

pub fn available_pass3_crates(repo_root: &Path) -> &'static [&'static str] {
    if has_desktop_crates(repo_root) {
        PASS3_DESKTOP_CRATES
    } else {
        PASS3_CLI_CRATES
    }
}

pub fn select_cargo_builder(
    triple: &str,
    host: &str,
    installed: &[String],
) -> Result<CargoBuilder, String> {
    if triple == host {
        return Ok(CargoBuilder::Native);
    }
    let has_target = installed.iter().any(|t| t == triple);
    if host.ends_with("-apple-darwin") && triple.ends_with("-apple-darwin") {
        if has_target {
            return Ok(CargoBuilder::Native);
        }
        return Err(format!(
            "Target {triple} is not installed. Run: rustup target add {triple}"
        ));
    }
    if triple.contains("-linux-gnu") {
        if has_target && command_exists("cargo-zigbuild") && command_exists("zig") {
            return Ok(CargoBuilder::Zigbuild {
                glibc_floor: "2.35",
            });
        }
        if host.contains("-linux-gnu") && has_target {
            return Ok(CargoBuilder::Native);
        }
        let mut missing = Vec::new();
        if !has_target {
            missing.push(format!("rustup target add {triple}"));
        }
        if !host.contains("-linux-gnu") {
            if !command_exists("zig") {
                missing.push("install zig".to_owned());
            }
            if !command_exists("cargo-zigbuild") {
                missing.push("cargo install cargo-zigbuild".to_owned());
            }
        }
        return Err(format!(
            "Cannot build {triple} on {host}. Needed: {}",
            missing.join(", ")
        ));
    }
    if triple.contains("-linux-musl") {
        if has_target && command_exists("cargo-zigbuild") && command_exists("zig") {
            return Ok(CargoBuilder::Zigbuild { glibc_floor: "" });
        }
        let host_arch = host.split('-').next().unwrap_or("");
        let target_arch = triple.split('-').next().unwrap_or("");
        if host.contains("-linux-") && has_target && host_arch == target_arch {
            return Ok(CargoBuilder::Native);
        }
        let mut missing = Vec::new();
        if !has_target {
            missing.push(format!("rustup target add {triple}"));
        }
        if !command_exists("zig") {
            missing.push("install zig".to_owned());
        }
        if !command_exists("cargo-zigbuild") {
            missing.push("cargo install cargo-zigbuild".to_owned());
        }
        return Err(format!(
            "Cannot build {triple} on {host}. Needed: {}",
            missing.join(", ")
        ));
    }
    if triple.contains("-windows-msvc") {
        if host.contains("-windows-msvc") && has_target {
            return Ok(CargoBuilder::Native);
        }
        let has_xwin_tools = command_exists("cargo-xwin")
            && command_exists("clang-cl")
            && command_exists("lld-link");
        if has_target && has_xwin_tools {
            return Ok(CargoBuilder::Xwin);
        }
        let mut missing = Vec::new();
        if !has_target {
            missing.push(format!("rustup target add {triple}"));
        }
        if !host.contains("-windows-msvc") {
            if !command_exists("cargo-xwin") {
                missing.push("cargo install cargo-xwin".to_owned());
            }
            if !command_exists("clang-cl") || !command_exists("lld-link") {
                missing.push("brew install llvm lld".to_owned());
            }
        }
        return Err(format!(
            "Cannot build {triple} on {host}. Needed: {}",
            missing.join(", ")
        ));
    }
    Err(format!(
        "Unsupported target triple '{triple}' on host '{host}'."
    ))
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let opts = parse_opts(repo_root, &version, args)?;

    println!(
        "==> Sharbh Packager v{version} (target={}, dry_run={}, out={})",
        opts.target,
        u8::from(opts.dry_run),
        opts.out_dir.display()
    );

    match opts.target.as_str() {
        "all" => {
            cli::run(repo_root, &version, &opts)?;
            macos::run(repo_root, &version, &opts)?;
            linux::run(repo_root, &version, &opts)?;
            windows::run(repo_root, &version, &opts)?;
            web::run(repo_root, &version, &opts)?;
            mobile::run(repo_root, &version, &opts)?;
            tv::run(repo_root, &version, &opts)?;
            relay::run(repo_root, &version, &opts)?;
            if !opts.skip_fonts {
                fonts::run(repo_root, &version, &opts)?;
            }
            if !opts.skip_icons {
                icons::run(repo_root, &version, &opts)?;
            }
            if !opts.skip_manifests {
                manifests::generate_all(repo_root, &version, &opts)?;
            }
        }
        "tablet" => {
            println!("NOTE: 'tablet' is merged into Universal 'mobile' packaging.");
            mobile::run(repo_root, &version, &opts)?;
        }
        "cli" => cli::run(repo_root, &version, &opts)?,
        "macos" => macos::run(repo_root, &version, &opts)?,
        "macos-universal" => macos::merge_universal(repo_root, &version, &opts)?,
        "linux" => linux::run(repo_root, &version, &opts)?,
        "windows" => windows::run(repo_root, &version, &opts)?,
        "web" => web::run(repo_root, &version, &opts)?,
        "mobile" => mobile::run(repo_root, &version, &opts)?,
        "tv" => tv::run(repo_root, &version, &opts)?,
        "relay" => relay::run(repo_root, &version, &opts)?,
        "fonts" => fonts::run(repo_root, &version, &opts)?,
        "icons" => icons::run(repo_root, &version, &opts)?,
        "manifests" => {
            manifests::generate_all(repo_root, &version, &opts)?;
            return Ok(());
        }
        other => {
            return Err(format!(
                "Invalid target '{other}'. Use all|cli|macos|macos-universal|linux|windows|web|mobile|tablet|tv|relay|fonts|icons|manifests."
            ));
        }
    }

    if opts.target == "web" && opts.stage_dir.is_some() {
        return Ok(());
    }

    if opts.dry_run {
        println!(
            "[dry-run] Would write SHA256SUMS inside {}",
            opts.out_dir.display()
        );
        if let Ok(key) = env::var("SHARBH_SIGNING_KEY")
            && !key.is_empty()
        {
            println!("[dry-run] Would sign SHA256SUMS with ssh-keygen -Y sign -f {key} -n file");
        }
        println!("==> Dry-run complete for Sharbh v{version}");
        return Ok(());
    }

    write_sha256sums(&opts.out_dir)?;
    sign_sha256sums_if_configured(&opts.out_dir)?;

    println!("==> Packaging complete: {}", opts.out_dir.display());
    Ok(())
}

fn validate_cli_path(path: &Path, label: &str) -> Result<(), String> {
    let text = path.to_string_lossy();
    if text.chars().any(crate::is_invisible_or_control) {
        return Err(format!(
            "Invalid {label} path: contains control or Unicode BiDi characters."
        ));
    }
    Ok(())
}

fn ensure_regular_safe_path(path: &Path, label: &str) -> Result<(), String> {
    validate_cli_path(path, label)?;
    if path.to_string_lossy().starts_with('-') {
        return Err(format!("Invalid {label} path: starts with '-'."));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular file (not a symlink)."));
    }
    Ok(())
}

pub fn sign_sha256sums_if_configured(out_dir: &Path) -> Result<(), String> {
    if let Ok(key) = env::var("SHARBH_SIGNING_KEY")
        && !key.is_empty()
    {
        if key.starts_with('-') || key.chars().any(crate::is_invisible_or_control) {
            return Err("Invalid SHARBH_SIGNING_KEY path.".to_owned());
        }
        let key_path = Path::new(&key);
        let key_meta = fs::symlink_metadata(key_path)
            .map_err(|e| format!("Cannot inspect SHARBH_SIGNING_KEY: {e}"))?;
        if key_meta.file_type().is_symlink() || !key_meta.file_type().is_file() {
            return Err("SHARBH_SIGNING_KEY must be a regular file (not a symlink).".to_owned());
        }
        let sums_path = out_dir.join("SHA256SUMS");
        ensure_regular_safe_path(&sums_path, "SHA256SUMS")?;
        let mut sign_cmd = Command::new("ssh-keygen");
        sign_cmd
            .args(["-Y", "sign", "-f", &key, "-n", "file"])
            .arg(&sums_path);
        let out = run_cmd_bounded(&mut sign_cmd, Duration::from_secs(60), 64 * 1024, 64 * 1024)
            .map_err(|e| format!("Failed to execute ssh-keygen: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "ssh-keygen signing failed for SHA256SUMS: {}",
                stderr.trim()
            ));
        }
        println!("==> Signed {}.sig", sums_path.display());
    }
    Ok(())
}

pub fn verify_sha256sums_sig(
    out_dir: &Path,
    allowed_signers: &Path,
    principal: &str,
) -> Result<(), String> {
    if principal.is_empty()
        || principal.starts_with('-')
        || principal
            .chars()
            .any(|c| c.is_whitespace() || crate::is_invisible_or_control(c))
    {
        return Err(format!("Invalid SSH signing principal '{principal}'."));
    }
    let sums_path = out_dir.join("SHA256SUMS");
    let sig_path = out_dir.join("SHA256SUMS.sig");
    ensure_regular_safe_path(&sums_path, "SHA256SUMS")?;
    ensure_regular_safe_path(&sig_path, "SHA256SUMS.sig")?;
    ensure_regular_safe_path(allowed_signers, "allowed_signers")?;
    let sums_file = open_regular_nofollow_checked(&sums_path, "SHA256SUMS")?;
    let mut verify_cmd = Command::new("ssh-keygen");
    verify_cmd
        .args(["-Y", "verify", "-f"])
        .arg(allowed_signers)
        .args(["-I", principal, "-n", "file", "-s"])
        .arg(&sig_path);
    let out = run_cmd_bounded_with_stdin(
        &mut verify_cmd,
        Stdio::from(sums_file),
        Duration::from_secs(60),
        64 * 1024,
        64 * 1024,
    )
    .map_err(|e| format!("Failed to execute ssh-keygen: {e}"))?;
    if !out.status.success() {
        return Err("ssh-keygen signature verification failed for SHA256SUMS.".to_owned());
    }
    Ok(())
}

pub fn write_sha256sums(out_dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(out_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "Refusing to write SHA256SUMS in symlink or non-directory {}",
            out_dir.display()
        ));
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let mut files = Vec::new();
    let entries =
        fs::read_dir(out_dir).map_err(|e| format!("Cannot read {}: {e}", out_dir.display()))?;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(name, "SHA256SUMS" | "SHA256SUMS.sig") {
            continue;
        }
        if name.chars().any(crate::is_invisible_or_control) {
            return Err(format!(
                "Refusing to hash filename with control or Unicode BiDi characters in {}.",
                out_dir.display()
            ));
        }
        files.push((name.to_owned(), path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut content = String::new();
    for (name, path) in files {
        let hash =
            sha256_file(&path).map_err(|e| format!("Cannot hash {}: {e}", path.display()))?;
        content.push_str(&format!("{hash}  {name}\n"));
    }
    let sums_path = out_dir.join("SHA256SUMS");
    match fs::symlink_metadata(&sums_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                sums_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", sums_path.display())),
    }
    static SUMS_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SUMS_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = out_dir.join(format!(".SHA256SUMS.tmp.{}.{seq}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_path.display()))?;
    if let Err(e) =
        std::io::Write::write_all(&mut file, content.as_bytes()).and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    fs::rename(&tmp_path, &sums_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Cannot rename {} to SHA256SUMS: {e}", tmp_path.display())
    })
}

pub fn run_cmd(mut cmd: Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("Failed to start {label}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "{label} exited with code {}.",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

pub fn run_cargo_build(
    repo_root: &Path,
    program: &str,
    subargs: &[&str],
    target: Option<&str>,
    extra_args: &[&str],
) -> Result<(), String> {
    let mut cmd = if program == "cargo" {
        Command::new(crate::dispatch::resolved_cargo_program())
    } else {
        Command::new(program)
    };
    cmd.env("PATH", crate::dispatch::enriched_path_env())
        .args(subargs)
        .arg("--release");
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    cmd.args(extra_args).current_dir(repo_root);
    run_cmd(cmd, program)
}

pub fn run_cargo_build_profile(
    repo_root: &Path,
    builder: CargoBuilder,
    profile: &str,
    target: Option<&str>,
    extra_args: &[&str],
) -> Result<(), String> {
    let mut cmd = Command::new(crate::dispatch::resolved_cargo_program());
    cmd.env("PATH", crate::dispatch::enriched_path_env());
    match builder {
        CargoBuilder::Native => {
            cmd.arg("build");
        }
        CargoBuilder::Zigbuild { .. } => {
            cmd.arg("zigbuild");
        }
        CargoBuilder::Xwin => {
            cmd.args(["xwin", "build"]);
            if target == Some("aarch64-pc-windows-msvc") {
                // psm skips -xassembler-with-cpp under clang-cl, and cargo-xwin's clang sysroot
                // shadows arm_neon.h with MSVC struct intrinsics incompatible with blake3_neon.c.
                cmd.args(["--cross-compiler", "clang"]);
                cmd.env("CARGO_FEATURE_NO_NEON", "1");
            }
        }
    }
    if profile == "release" {
        cmd.arg("--release");
    } else {
        cmd.args(["--profile", profile]);
    }
    let zig_target;
    if let Some(t) = target {
        match builder {
            CargoBuilder::Zigbuild { glibc_floor }
                if t.contains("-linux-gnu") && !glibc_floor.is_empty() =>
            {
                zig_target = format!("{t}.{glibc_floor}");
                cmd.args(["--target", &zig_target]);
            }
            _ => {
                cmd.args(["--target", t]);
            }
        }
    }
    cmd.args(extra_args).current_dir(repo_root);
    run_cmd(cmd, builder.display_label())
}

pub fn target_bin_dir(repo_root: &Path, triple: &str, profile: &str) -> PathBuf {
    target_bin_dir_in(repo_root, env::var_os("CARGO_TARGET_DIR"), triple, profile)
}

/// Binary directory for `triple` below `cargo_target_dir`. A relative value joins `repo_root`,
/// which is the working directory of the packaging build.
pub fn target_bin_dir_in(
    repo_root: &Path,
    cargo_target_dir: Option<std::ffi::OsString>,
    triple: &str,
    profile: &str,
) -> PathBuf {
    let clean_triple = triple.strip_suffix(".2.35").unwrap_or(triple);
    let target = cargo_target_dir
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from("target"), PathBuf::from);
    repo_root.join(target).join(clean_triple).join(profile)
}

/// Returns `true` when packaging should compile `srx-ui` with `--features gpui-native`.
pub fn should_build_gpui_native(builder: CargoBuilder, has_desktop: bool) -> bool {
    has_desktop && builder == CargoBuilder::Native
}

pub fn run_three_pass_build(
    repo_root: &Path,
    builder: CargoBuilder,
    profile: &str,
    triple: &str,
    scope: BuildScope,
    include_relay: bool,
) -> Result<(), String> {
    // Pass 1: srxd without optional proxy/jail crates (K-INV-15).
    run_cargo_build_profile(
        repo_root,
        builder,
        profile,
        Some(triple),
        &["-p", "srxd", "--no-default-features"],
    )?;

    // Pass 2: isolated srx-proxy and srx-jail binaries (K-INV-15).
    run_cargo_build_profile(
        repo_root,
        builder,
        profile,
        Some(triple),
        &["-p", "srx-sandbox", "--bins", "--features", "proxy,jail"],
    )?;

    // Pass 3: remaining CLI/TUI (and desktop if scope == Desktop) binaries.
    let desktop_build = scope == BuildScope::Desktop && has_desktop_crates(repo_root);
    let build_native_ui = should_build_gpui_native(builder, desktop_build);
    let mut pass3: Vec<&str> = Vec::new();
    let pass3_crates = if desktop_build {
        PASS3_DESKTOP_CRATES
    } else {
        PASS3_CLI_CRATES
    };
    for pkg in pass3_crates {
        if (build_native_ui && *pkg == "srx-ui") || (desktop_build && *pkg == "srx-webview") {
            continue;
        }
        pass3.push("-p");
        pass3.push(pkg);
    }
    if include_relay && !desktop_build && repo_root.join("crates/srx-relay").is_dir() {
        pass3.push("-p");
        pass3.push("srx-relay");
    }
    run_cargo_build_profile(repo_root, builder, profile, Some(triple), &pass3)?;
    if desktop_build && repo_root.join("crates/srx-webview").is_dir() {
        run_cargo_build_profile(
            repo_root,
            builder,
            profile,
            Some(triple),
            &["-p", "srx-webview", "--features", "html"],
        )?;
    }
    if build_native_ui {
        run_cargo_build_profile(
            repo_root,
            builder,
            profile,
            Some(triple),
            &["-p", "srx-ui", "--features", "gpui-native"],
        )?;
    }
    Ok(())
}

pub fn run_three_pass_cli_build(
    repo_root: &Path,
    builder: CargoBuilder,
    profile: &str,
    triple: &str,
    include_relay: bool,
) -> Result<(), String> {
    let scope = if has_desktop_crates(repo_root) && !is_musl_triple(triple) {
        BuildScope::Desktop
    } else {
        BuildScope::CliOnly
    };
    run_three_pass_build(repo_root, builder, profile, triple, scope, include_relay)
}

pub fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    let src_meta = fs::symlink_metadata(src)
        .map_err(|e| format!("Cannot inspect source {}: {e}", src.display()))?;
    if src_meta.file_type().is_dir() {
        return Err(format!("Refusing to copy directory {}", src.display()));
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst)
        && dst_meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to overwrite symlink destination {}",
            dst.display()
        ));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("Cannot copy {} to {}: {e}", src.display(), dst.display()))
}

pub fn reset_dir(path: &Path) -> Result<(), String> {
    validate_cli_path(path, "staging dir")?;
    if path.as_os_str().is_empty() {
        return Err("Refusing to reset empty staging dir path.".to_owned());
    }
    let mut normal_count = 0usize;
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(format!(
                    "Refusing to reset staging dir containing '..': {}",
                    path.display()
                ));
            }
            std::path::Component::Normal(_) => normal_count += 1,
            _ => {}
        }
    }
    let min_normals = if path.is_absolute() { 2 } else { 1 };
    if normal_count < min_normals {
        return Err(format!(
            "Refusing to reset shallow staging dir: {}",
            path.display()
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing to reset symlink or non-directory path: {}",
                    path.display()
                ));
            }
            if path.join(".git").exists() {
                return Err(format!(
                    "Refusing to reset directory containing .git: {}",
                    path.display()
                ));
            }
            fs::remove_dir_all(path)
                .map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", path.display())),
    }
    fs::create_dir_all(path).map_err(|e| format!("Cannot create {}: {e}", path.display()))
}

pub fn create_tar_gz(stage: &Path, out_archive: &Path) -> Result<(), String> {
    let abs_out = resolve_abs_path(out_archive)?;
    let abs_stage = resolve_abs_path(stage)?;
    if let Some(parent) = abs_out.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let mut cmd = Command::new("tar");
    cmd.env("COPYFILE_DISABLE", "1")
        .arg("-czf")
        .arg(&abs_out)
        .arg("-C")
        .arg(&abs_stage)
        .arg(".");
    run_cmd(cmd, "tar")
}

pub fn create_tar_zst(stage: &Path, out_archive: &Path) -> Result<(), String> {
    if !command_exists("zstd") {
        return Err("zstd not found.".to_owned());
    }
    let abs_out = resolve_abs_path(out_archive)?;
    let abs_stage = resolve_abs_path(stage)?;
    if let Some(parent) = abs_out.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(&abs_out)
        && (meta.file_type().is_symlink() || meta.file_type().is_dir())
    {
        return Err(format!(
            "Refusing to overwrite symlink or directory {}.",
            abs_out.display()
        ));
    }
    let mut tar = Command::new("tar")
        .arg("-C")
        .arg(&abs_stage)
        .args(["-cf", "-", "."])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start tar: {e}"))?;
    let Some(tar_stdout) = tar.stdout.take() else {
        let _ = tar.kill();
        let _ = tar.wait();
        return Err("Failed to capture tar stdout.".to_owned());
    };
    let zstd_status = match Command::new("zstd")
        .args(["-19", "-f", "-q", "-o"])
        .arg(&abs_out)
        .stdin(Stdio::from(tar_stdout))
        .status()
    {
        Ok(st) => st,
        Err(e) => {
            let _ = tar.kill();
            let _ = tar.wait();
            return Err(format!("Failed to start zstd: {e}"));
        }
    };
    let tar_status = tar
        .wait()
        .map_err(|e| format!("Failed waiting for tar: {e}"))?;
    if !tar_status.success() {
        return Err("tar failed while creating .tar.zst archive.".to_owned());
    }
    if !zstd_status.success() {
        return Err("zstd failed while creating .tar.zst archive.".to_owned());
    }
    Ok(())
}

pub fn windows_bsdtar_path_from(system_root: Option<&std::ffi::OsStr>) -> PathBuf {
    system_root
        .map(PathBuf::from)
        .map(|sr| sr.join("System32").join("tar.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("tar"))
}

pub fn windows_bsdtar_path() -> PathBuf {
    windows_bsdtar_path_from(env::var_os("SystemRoot").as_deref())
}

pub fn create_zip(stage: &Path, out_archive: &Path) -> Result<(), String> {
    let abs_out = resolve_abs_path(out_archive)?;
    let abs_stage = resolve_abs_path(stage)?;
    if let Some(parent) = abs_out.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    if abs_out.exists() {
        let _ = fs::remove_file(&abs_out);
    }
    if command_exists("zip") {
        let mut cmd = Command::new("zip");
        cmd.arg("-qr")
            .arg(&abs_out)
            .arg(".")
            .current_dir(&abs_stage);
        return run_cmd(cmd, "zip");
    }
    if cfg!(windows) {
        let tar_bin = windows_bsdtar_path();
        if tar_bin.is_file() || command_exists("tar") {
            let mut cmd = Command::new(&tar_bin);
            cmd.args(["-a", "-cf"])
                .arg(&abs_out)
                .arg("-C")
                .arg(&abs_stage)
                .arg(".");
            if run_cmd(cmd, "tar").is_ok() {
                return Ok(());
            }
            let _ = fs::remove_file(&abs_out);
        }
        validate_cli_path(&abs_stage, "archive stage")?;
        validate_cli_path(&abs_out, "archive output")?;
        let stage_glob = abs_stage.join("*").to_string_lossy().replace('\'', "''");
        let out_escaped = abs_out.to_string_lossy().replace('\'', "''");
        let ps_cmd = format!(
            "$ErrorActionPreference = 'Stop'; Compress-Archive -Path '{stage_glob}' -DestinationPath '{out_escaped}' -Force"
        );
        let (shell, label) = if command_exists("pwsh") {
            ("pwsh", "pwsh Compress-Archive")
        } else {
            ("powershell", "powershell Compress-Archive")
        };
        let mut cmd = Command::new(shell);
        cmd.args(["-NoProfile", "-Command", &ps_cmd]);
        return run_cmd(cmd, label);
    }
    Err("zip not found.".to_owned())
}

pub fn ensure_runtime_crate(repo_root: &Path, crate_name: &str) -> Result<(), String> {
    if !repo_root.join("crates").join(crate_name).is_dir() {
        return Err(format!(
            "Runtime crate crates/{crate_name} not found yet (v0.0.1 design hold). Use --dry-run."
        ));
    }
    Ok(())
}

pub fn pass3_flags() -> Vec<&'static str> {
    let mut out = Vec::with_capacity(PASS3_DESKTOP_CRATES.len() * 2);
    for pkg in PASS3_DESKTOP_CRATES {
        out.push("-p");
        out.push(pkg);
    }
    out
}

pub fn dir_size_bytes(dir: &Path) -> u64 {
    dir_size_bytes_bounded(dir, 0)
}

fn dir_size_bytes_bounded(dir: &Path, depth: usize) -> u64 {
    const MAX_DIR_WALK_DEPTH: usize = 64;
    if depth > MAX_DIR_WALK_DEPTH {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            total = total.saturating_add(dir_size_bytes_bounded(&path, depth + 1));
        } else if file_type.is_file()
            && let Ok(meta) = entry.metadata()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

pub fn set_executable_if_unix(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Cannot chmod 0755 {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod bounded_cmd_tests {
    use super::drain_bounded_stream;
    #[cfg(unix)]
    use super::{open_regular_nofollow_checked, write_sha256sums};

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"pkg"), 3);
        assert_eq!(exact, b"pkg");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"pkg-overflow"), 3);
        assert_eq!(capped, b"pkg");
        assert!(trunc_over);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_and_write_sha256sums_reject_symlinks() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-pkg-mod-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("dist");
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let real = base.join("real.txt");
        fs::write(&real, b"hello").unwrap_or_else(|e| panic!("write: {e}"));
        let link_file = dir.join("link.txt");
        symlink(&real, &link_file).unwrap_or_else(|e| panic!("symlink file: {e}"));

        let open_err = open_regular_nofollow_checked(&link_file, "SHA256SUMS")
            .err()
            .unwrap_or_else(|| panic!("expected symlink rejection"));
        assert!(open_err.contains("symlink"));

        let link_dir = base.join("dist-link");
        symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
        let dir_err = write_sha256sums(&link_dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink out_dir rejection"));
        assert!(dir_err.contains("symlink"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0034_package_cli_path_rejects_invisible_format_scalars() {
        for ch in ['\u{200B}', '\u{3164}', '\u{FFF9}', '\u{E0001}'] {
            let p = format!("dist/out{ch}bin");
            assert!(
                super::validate_cli_path(std::path::Path::new(&p), "out").is_err(),
                "expected rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn parse_opts_handles_require_signed_flag() {
        let root = std::path::Path::new(".");
        let default_opts =
            super::parse_opts(root, "0.2.0", &[]).unwrap_or_else(|e| panic!("default: {e}"));
        assert!(!default_opts.require_signed);
        let signed_opts = super::parse_opts(root, "0.2.0", &["--require-signed".to_owned()])
            .unwrap_or_else(|e| panic!("require-signed: {e}"));
        assert!(signed_opts.require_signed);
    }
}

#[cfg(test)]
mod cli_bins_contract_tests {
    // The CLI archive list and the three-pass CLI build must agree: pass 1 builds
    // srxd, pass 2 srx-proxy and srx-jail, pass 3 the PASS3_CLI_CRATES set. A bin
    // listed but not built, or built but not listed, would ship a broken package.
    #[test]
    fn v01_cli_bins_match_the_three_pass_cli_build() {
        let mut built: Vec<&str> = vec!["srxd", "srx-proxy", "srx-jail"];
        built.extend_from_slice(super::PASS3_CLI_CRATES);
        built.sort_unstable();
        let mut listed: Vec<&str> = super::V01_CLI_BINS.to_vec();
        listed.sort_unstable();
        assert_eq!(
            listed, built,
            "V01_CLI_BINS and the three-pass CLI build disagree"
        );
    }

    // The daemon resolves srx-verify to finish an edit (crates/srxd/src/cuj1.rs).
    // A CLI package without srx-verify cannot change a file, so the archive list
    // must ship every helper the daemon's edit path needs.
    #[test]
    fn cli_package_ships_the_helpers_the_edit_path_needs() {
        let cuj1 =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/srxd/src/cuj1.rs");
        let src = std::fs::read_to_string(&cuj1)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", cuj1.display()));
        assert!(
            src.contains("locate_helper(\"srx-verify\")"),
            "cuj1.rs no longer resolves srx-verify; revisit this packaging contract"
        );
        assert!(
            super::V01_CLI_BINS.contains(&"srx-verify"),
            "srx-verify is needed at run time but missing from V01_CLI_BINS"
        );
    }
}
