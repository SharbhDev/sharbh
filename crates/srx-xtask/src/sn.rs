//! Isolated Track B `cargo xtask sn` runner (`specs/sn.md` §6, `adr/0009-shulini.md`).
//!
//! `srx-sn` stays outside `dispatch::TOOL_CRATES` so Track A `install-tools` never couples to Track B.

use crate::sha256::sha256_file;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const SN_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const SN_RUN_TIMEOUT: Duration = Duration::from_secs(120);
const SN_HW_PROBE_TIMEOUT: Duration = Duration::from_secs(600);
const SN_G2_DEFAULT_TIMEOUT_SECS: u64 = 7_200;
const SN_G2_MIN_TIMEOUT_SECS: u64 = 60;
const SN_G2_MAX_TIMEOUT_SECS: u64 = 14_400;
const MAX_SN_STDOUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_SN_STDERR_BYTES: usize = 512 * 1024;
const MAX_SN_FILE_BYTES: u64 = 4 * 1024 * 1024;
const SN_POLL_INTERVAL: Duration = Duration::from_millis(10);

static NEXT_SN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
    let pre = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} B) exceeds {max_bytes} B cap",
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
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let post = file.metadata().map_err(|e| e.to_string())?;
    if !post.file_type().is_file() {
        return Err(format!("opened '{}' is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!(
                "file '{}' changed between stat and open",
                path.display()
            ));
        }
    }
    if post.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} B) exceeds {max_bytes} B cap",
            path.display(),
            post.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file '{}' exceeded {max_bytes} B cap during read",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_regular_utf8_nofollow_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_regular_bytes_nofollow_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "output directory '{}' must be a non-symlink directory",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output file name '{}'", path.display()))?;
    let seq = NEXT_SN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp).map_err(|e| e.to_string())?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

struct BoundedSnOutput {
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

fn run_sn_command_bounded(cmd: &mut Command, timeout: Duration) -> Result<BoundedSnOutput, String> {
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
    let stdout_handle =
        std::thread::spawn(move || drain_bounded_stream(stdout_pipe, MAX_SN_STDOUT_BYTES));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_stream(stderr_pipe, MAX_SN_STDERR_BYTES));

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
                std::thread::sleep(SN_POLL_INTERVAL);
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
    Ok(BoundedSnOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

const SHULNI_WORKSPACE_MANIFEST: &str = "shulni/Cargo.toml";
const SN_MANIFEST: &str = "shulni/crates/srx-sn/Cargo.toml";
const TOOLCHAIN_MANIFEST: &str = ".srx/c11-toolchains.yaml";
const BENCH_MANIFEST: &str = "shulni/crates/srx-sn/bench/llm/tasks.yaml";
const MAX_SBC_PROBE_LINES: usize = 300;
const MIN_BENCH_TASKS: usize = 30;
const MAX_BENCH_TASKS: usize = 50;
const MAX_STDLIB_INDEX_TOKENS: u64 = 2000;
const MAX_TURN_PROMPT_TOKENS: u64 = 4000;
const MAX_LLGUIDANCE_P95_MS: u64 = 50;
const REQUIRED_ARMS: [&str; 3] = ["raw_rust", "constrained_rust", "shulini_minimal"];
const SN_CORPUS: [(&str, &str); 12] = [
    ("shulni/crates/srx-sn/probes/blood/main.sn", "shulni"),
    ("prangri/probes/sbc/main.sn", "prangri"),
    ("shulni/crates/srx-sn/probes/rp2350/main.sn", "shulni"),
    ("shulni/crates/srx-sn/wave1/lint/rules.sn", "shulni"),
    ("shulni/crates/srx-sn/wave1/proto/proto.sn", "shulni"),
    ("prangri/wave2/sbc/sbc.sn", "prangri"),
    ("shulni/crates/srx-sn/wave3/runtime/runtime.sn", "shulni"),
    ("shulni/crates/srx-sn/wave4/stage2/lexer.sn", "shulni"),
    ("shulni/crates/srx-sn/wave4/stage2/parser.sn", "shulni"),
    ("shulni/crates/srx-sn/wave4/stage2/checker.sn", "shulni"),
    ("shulni/crates/srx-sn/wave4/stage2/emitter.sn", "shulni"),
    ("shulni/crates/srx-sn/wave4/stage2/cas.sn", "shulni"),
];

const BRIDGE_SEAM_HEADERS: [&str; 5] = [
    "cedar_policy.h",
    "ropey_buffer.h",
    "storage_doc.h",
    "transport_stream.h",
    "treesitter_parse.h",
];

const REQUIRED_ADE_ROLLBACK_ENVS: [&str; 7] = [
    "SRX_BACKEND_SRXD",
    "SRX_BACKEND_SRX_PTY",
    "SRX_BACKEND_SRX_EDITOR",
    "SRX_BACKEND_SRX_KIT",
    "SRX_BACKEND_SRX_AGENT",
    "SRX_BACKEND_SRX_VCS",
    "SRX_BACKEND_SRX_LINT",
];

#[derive(Debug, PartialEq, Eq)]
struct ToolchainPin {
    target: String,
    cc: String,
    sha256: String,
}

struct ProbeSpec<'a> {
    name: &'a str,
    submodule: &'a str,
    sn_rel: &'a str,
    c_rel: &'a str,
    standalone_define: &'a str,
}

const PROBE_SPECS: [ProbeSpec<'static>; 3] = [
    ProbeSpec {
        name: "blood",
        submodule: "shulni",
        sn_rel: "shulni/crates/srx-sn/probes/blood/main.sn",
        c_rel: "shulni/crates/srx-sn/probes/blood/baseline.c",
        standalone_define: "SRX_BLOOD_STANDALONE",
    },
    ProbeSpec {
        name: "sbc",
        submodule: "prangri",
        sn_rel: "prangri/probes/sbc/main.sn",
        c_rel: "prangri/probes/sbc/main.c",
        standalone_define: "SRX_SBC_STANDALONE",
    },
    ProbeSpec {
        name: "rp2350",
        submodule: "shulni",
        sn_rel: "shulni/crates/srx-sn/probes/rp2350/main.sn",
        c_rel: "shulni/crates/srx-sn/probes/rp2350/spsc_harness.c",
        standalone_define: "SRX_RP2350_STANDALONE",
    },
];

fn sn_bin_path(repo_root: &Path) -> PathBuf {
    let bin_name = format!("srx-sn{}", std::env::consts::EXE_SUFFIX);
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("shulni/target"));
    target_root.join("debug").join(bin_name)
}

fn sn_bridge_bin_path(repo_root: &Path) -> PathBuf {
    let bin_name = format!("sn-bridge{}", std::env::consts::EXE_SUFFIX);
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("shulni/target"));
    target_root.join("debug").join(bin_name)
}

fn require_submodule_file(repo_root: &Path, rel: &str, submodule: &str) -> Result<PathBuf, String> {
    let path = repo_root.join(rel);
    if !path.is_file() {
        return Err(format!(
            "Missing submodule file '{rel}'. Initialize submodules with `git submodule update --init {submodule}`."
        ));
    }
    Ok(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateStatus {
    Measured,
    BlockedMissingPrereq,
    Failed,
}

impl GateStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "Measured",
            Self::BlockedMissingPrereq => "Blocked_MissingPrereq",
            Self::Failed => "Failed",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProbeFlags {
    require_hardware: bool,
    help: bool,
}

fn parse_probe_flags(args: &[String]) -> Result<ProbeFlags, String> {
    let mut flags = ProbeFlags::default();
    for arg in args {
        match arg.as_str() {
            "--require-hardware" => flags.require_hardware = true,
            "-h" | "--help" | "help" => flags.help = true,
            other => {
                return Err(format!(
                    "Unknown sn probe flag '{other}'. Expected --require-hardware."
                ));
            }
        }
    }
    Ok(flags)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct BenchFlags {
    require_models: bool,
    help: bool,
}

fn parse_bench_flags(args: &[String]) -> Result<BenchFlags, String> {
    let mut flags = BenchFlags::default();
    for arg in args {
        match arg.as_str() {
            "--require-models" => flags.require_models = true,
            "-h" | "--help" | "help" => flags.help = true,
            other => {
                return Err(format!(
                    "Unknown sn bench flag '{other}'. Expected --require-models."
                ));
            }
        }
    }
    Ok(flags)
}

fn evaluate_gate_status(
    gate: &str,
    checks_passed: bool,
    missing_prereqs: &[String],
    strict: bool,
) -> (GateStatus, Result<(), String>) {
    if !checks_passed {
        return (GateStatus::Failed, Err(format!("sn {gate} failed.")));
    }
    if missing_prereqs.is_empty() {
        return (GateStatus::Measured, Ok(()));
    }
    if strict {
        return (
            GateStatus::BlockedMissingPrereq,
            Err(format!(
                "sn {gate} blocked under strict mode (Blocked_MissingPrereq): {}",
                missing_prereqs.join("; ")
            )),
        );
    }
    (GateStatus::BlockedMissingPrereq, Ok(()))
}

fn parse_pkg_config_flags(raw: &str) -> Result<Vec<OsString>, String> {
    let mut flags = Vec::new();
    for token in raw.split_whitespace() {
        let allowed = token.starts_with("-I")
            || token.starts_with("-L")
            || token.starts_with("-l")
            || token.starts_with("-D")
            || token.starts_with("-Wl,")
            || !token.starts_with('-');
        if !allowed {
            return Err(format!("Unexpected pkg-config flag '{token}'."));
        }
        flags.push(OsString::from(token));
    }
    if flags.is_empty() {
        return Err("pkg-config returned no flags for libdrm.".to_owned());
    }
    Ok(flags)
}

fn probe_libdrm_flags() -> Result<Vec<OsString>, String> {
    let mut cmd = Command::new("pkg-config");
    cmd.args(["--cflags", "--libs", "libdrm"]);
    let out = run_sn_command_bounded(&mut cmd, SN_PROBE_TIMEOUT)
        .map_err(|e| format!("Failed invoking pkg-config for libdrm: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "pkg-config --cflags --libs libdrm failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_pkg_config_flags(&stdout)
}

fn build_sbc_drm_compile_args(
    src: &Path,
    out_bin: &Path,
    libdrm_flags: &[OsString],
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-std=c11"),
        OsString::from("-pedantic-errors"),
        OsString::from("-Wall"),
        OsString::from("-Wextra"),
        OsString::from("-Werror"),
        OsString::from("-ffp-contract=off"),
        OsString::from("-DSRX_SBC_STANDALONE"),
        OsString::from("-DSRX_SBC_HAS_DRM"),
        src.as_os_str().to_owned(),
    ];
    args.extend(libdrm_flags.iter().cloned());
    args.push(OsString::from("-o"));
    args.push(out_bin.as_os_str().to_owned());
    args
}

fn verify_sbc_drm_probe_output(stdout: &str) -> Result<(), String> {
    for needle in [
        "sbc probe ok:",
        "drm_dev=",
        "selected_fmt=",
        "vm_rss_kib=",
        "idle_timers=0",
    ] {
        if !stdout.contains(needle) {
            return Err(format!(
                "SBC DRM probe output missing expected marker '{needle}'."
            ));
        }
    }
    Ok(())
}

fn verify_sbc_json_passed(stdout: &str, label: &str) -> Result<(), String> {
    if !stdout.contains("\"passed\":true") {
        return Err(format!("{label} did not report \"passed\":true."));
    }
    Ok(())
}

fn collect_probe_hardware_prereqs() -> Vec<String> {
    let mut missing = Vec::new();
    for tool in [
        "arm-none-eabi-gcc",
        "arm-none-eabi-nm",
        "riscv32-unknown-elf-gcc",
    ] {
        if resolve_in_path(tool).is_none() {
            missing.push(format!(
                "{tool} not installed (RP2350 cross-compile gate deferred to hardware)"
            ));
        }
    }
    if !Path::new("/dev/dri/card0").exists() {
        missing.push(
            "/dev/dri/card0 absent (physical SBC KMS/DRM G14 probe deferred to hardware)"
                .to_owned(),
        );
    } else if probe_libdrm_flags().is_err() {
        missing.push(
            "pkg-config libdrm not available (install libdrm-dev for physical SBC KMS/DRM G14 probe)"
                .to_owned(),
        );
    }
    missing
}

fn is_loopback_bench_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
}

fn check_bench_model_prereq(model_url: Option<&str>) -> Vec<String> {
    match model_url {
        Some(url) if !url.trim().is_empty() => {
            let trimmed = url.trim();
            if is_loopback_bench_url(trimmed) {
                Vec::new()
            } else {
                vec![format!(
                    "SRX_BENCH_MODEL_URL '{trimmed}' must target local loopback (127.0.0.1, localhost, or [::1])"
                )]
            }
        }
        _ => vec!["local 7B/14B model endpoint (SRX_BENCH_MODEL_URL) not configured".to_owned()],
    }
}

fn parse_g2_timeout(raw: Option<&str>) -> Result<Duration, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Duration::from_secs(SN_G2_DEFAULT_TIMEOUT_SECS));
    };
    let secs = trimmed
        .parse::<u64>()
        .map_err(|e| format!("Invalid SRX_BENCH_G2_TIMEOUT_SECS '{trimmed}': {e}"))?;
    if !(SN_G2_MIN_TIMEOUT_SECS..=SN_G2_MAX_TIMEOUT_SECS).contains(&secs) {
        return Err(format!(
            "SRX_BENCH_G2_TIMEOUT_SECS '{secs}' must be in {SN_G2_MIN_TIMEOUT_SECS}..={SN_G2_MAX_TIMEOUT_SECS}."
        ));
    }
    Ok(Duration::from_secs(secs))
}

fn resolve_repo_output_path(repo_root: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        repo_root.join(path)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_g2_runner_args(
    repo_root: &Path,
    endpoint: &str,
    model: Option<&str>,
    backend: Option<&str>,
    arms: Option<&str>,
    seeds: Option<&str>,
    grammar_sn: bool,
    out_json: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut args = vec![
        "g2".to_owned(),
        "--endpoint".to_owned(),
        endpoint.to_owned(),
    ];
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--model".to_owned());
        args.push(m.to_owned());
    }
    if let Some(b) = backend.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--backend".to_owned());
        args.push(b.to_owned());
    }
    if let Some(a) = arms.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--arms".to_owned());
        args.push(a.to_owned());
    }
    if let Some(s) = seeds.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = s
            .parse::<usize>()
            .map_err(|e| format!("Invalid SRX_BENCH_SEEDS '{s}': {e}"))?;
        if parsed == 0 {
            return Err("SRX_BENCH_SEEDS must be >= 1.".to_owned());
        }
        args.push("--seeds".to_owned());
        args.push(parsed.to_string());
    }
    if grammar_sn {
        args.push("--grammar-sn".to_owned());
    }
    if let Some(out) = out_json.map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = resolve_repo_output_path(repo_root, out);
        args.push("--out-json".to_owned());
        args.push(resolved.display().to_string());
    }
    Ok(args)
}

fn print_usage() {
    println!(
        "Usage: cargo xtask sn <check|test|deny|probe|bench|parity-lint|parity-proto|parity-sbc|parity-runtime|parity-bridge|bootstrap-stage2>"
    );
    println!("  check             Run cargo check on shulni workspace (sn-base, sn-sys, srx-sn)");
    println!(
        "  messaging-parity  Verify byte-identical Trinity descriptions across brand/narrative.yaml (or legacy brand/messaging.yaml) files"
    );
    println!(
        "  test              Verify .srx/c11-toolchains.yaml digests and run shulni workspace tests"
    );
    println!(
        "  deny              Run cargo deny --config deny.toml on shulni workspace (excludes srx-pqc-sys)"
    );
    println!(
        "  probe [--require-hardware]  Run Wave 0 probes (Measured | Blocked_MissingPrereq | Failed); fail if hardware is absent when --require-hardware is set"
    );
    println!(
        "  bench [--require-models]    Validate Wave 0 G2 manifest (Measured | Blocked_MissingPrereq | Failed); fail if local models are absent when --require-models is set"
    );
    println!(
        "  parity-lint       Build Wave 1 srx-lint .sn canary and verify byte-identical parity with Rust srx-lint"
    );
    println!(
        "  parity-proto      Build Wave 1 srx-proto non-crypto .sn seam and verify parity with Rust srx-proto"
    );
    println!(
        "  parity-sbc        Build Wave 2 srx-sbc Pratyangira .sn core and verify parity with Track A srx-kit"
    );
    println!(
        "  parity-runtime    Build Wave 3 srx-pty/srxd G12 runtime .sn core and verify 10,000-cancel ASan/UBSan parity"
    );
    println!(
        "  parity-bridge     Verify Wave 3 FoundationBridge seams, 7 ADE rollback switches, and sharbh-core C11 parity"
    );
    println!(
        "  bootstrap-stage2  Verify Wave 4 G8 Stage 2b == Stage 2c fixed-point bootstrap SHA-256"
    );
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing sn subcommand.".to_owned());
    };
    match sub {
        "check" => {
            let _ = require_submodule_file(repo_root, SHULNI_WORKSPACE_MANIFEST, "shulni")?;
            verify_trinity_messaging_parity(repo_root)?;
            run_cargo(
                repo_root,
                &[
                    "check",
                    "--manifest-path",
                    SHULNI_WORKSPACE_MANIFEST,
                    "--workspace",
                ],
            )
        }
        "messaging-parity" => verify_trinity_messaging_parity(repo_root),
        "test" => {
            verify_toolchain_manifest(repo_root)?;
            let _ = require_submodule_file(repo_root, SHULNI_WORKSPACE_MANIFEST, "shulni")?;
            run_cargo(
                repo_root,
                &[
                    "test",
                    "--manifest-path",
                    SHULNI_WORKSPACE_MANIFEST,
                    "--workspace",
                ],
            )
        }
        "deny" => run_deny(repo_root),
        "probe" => run_probe(repo_root, &args[1..]),
        "bench" => run_bench(repo_root, &args[1..]),
        "parity-lint" => run_parity_lint(repo_root),
        "parity-proto" => run_parity_proto(repo_root),
        "parity-sbc" => run_parity_sbc(repo_root),
        "parity-runtime" => run_parity_runtime(repo_root),
        "parity-bridge" => run_parity_bridge(repo_root),
        "bootstrap-stage2" => run_bootstrap_stage2(repo_root),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("Unknown sn subcommand '{other}'."))
        }
    }
}

fn unquote_messaging_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_trinity_block(
    yaml: &str,
    label: &str,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    let mut in_trinity = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_trinity = trimmed == "trinity:";
            continue;
        }
        if in_trinity
            && indent == 2
            && let Some((k, v)) = trimmed.split_once(':')
        {
            let key = k.trim();
            if matches!(key, "sharbh" | "shulni" | "prangri") {
                map.insert(key.to_owned(), unquote_messaging_value(v));
            }
        }
    }
    for key in ["sharbh", "shulni", "prangri"] {
        if !map.get(key).is_some_and(|v| !v.is_empty()) {
            return Err(format!("{label}: missing required key 'trinity.{key}'."));
        }
    }
    Ok(map)
}

fn resolve_trinity_manifest(dir: &Path) -> Option<(&'static str, std::path::PathBuf)> {
    let narrative = dir.join("brand/narrative.yaml");
    if narrative.is_file()
        && let Ok(raw) = read_regular_utf8_nofollow_capped(&narrative, MAX_SN_FILE_BYTES)
        && parse_trinity_block(&raw, "brand/narrative.yaml").is_ok()
    {
        return Some(("brand/narrative.yaml", narrative));
    }
    let messaging = dir.join("brand/messaging.yaml");
    if messaging.is_file() {
        return Some(("brand/messaging.yaml", messaging));
    }
    None
}

pub fn verify_trinity_messaging_parity(repo_root: &Path) -> Result<(), String> {
    let (root_rel, root_path) = resolve_trinity_manifest(repo_root).ok_or_else(|| {
        "Missing Trinity manifest: expected 'brand/narrative.yaml' (or legacy 'brand/messaging.yaml').".to_owned()
    })?;
    let root_raw = read_regular_utf8_nofollow_capped(&root_path, MAX_SN_FILE_BYTES)
        .map_err(|e| format!("Failed reading '{root_rel}': {e}"))?;
    let expected = parse_trinity_block(&root_raw, root_rel)?;

    let mut checked = 1usize;
    for sub in ["shulni", "prangri"] {
        let sub_dir = repo_root.join(sub);
        if !sub_dir.join("Cargo.toml").is_file() {
            continue;
        }
        let (sub_rel, sub_manifest) = resolve_trinity_manifest(&sub_dir).ok_or_else(|| {
            format!(
                "Missing Trinity manifest in '{sub}': expected 'brand/narrative.yaml' (or legacy 'brand/messaging.yaml')."
            )
        })?;
        let label = format!("{sub}/{sub_rel}");
        let raw = read_regular_utf8_nofollow_capped(&sub_manifest, MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading '{label}': {e}"))?;
        let actual = parse_trinity_block(&raw, &label)?;
        for key in ["sharbh", "shulni", "prangri"] {
            if expected.get(key) != actual.get(key) {
                return Err(format!(
                    "Trinity messaging drift in '{label}' key 'trinity.{key}': expected {:?}, got {:?}.",
                    expected.get(key),
                    actual.get(key)
                ));
            }
        }
        checked += 1;
    }
    println!("OK: Trinity messaging parity verified across {checked} manifest(s).");
    Ok(())
}

fn run_cargo(repo_root: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .current_dir(repo_root)
        .args(args)
        .status()
        .map_err(|e| format!("Failed invoking cargo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("cargo {:?} exited with {status}.", args))
    }
}

fn run_deny(repo_root: &Path) -> Result<(), String> {
    let mut probe_cmd = Command::new("cargo");
    probe_cmd.args(["deny", "--version"]);
    let probe = run_sn_command_bounded(&mut probe_cmd, SN_PROBE_TIMEOUT)
        .map_err(|e| format!("Failed probing cargo-deny: {e}"))?;
    if !probe.status.success() {
        return Err(
            "cargo-deny is not installed. Install it (`cargo install cargo-deny --locked`) and re-run `cargo xtask sn deny`."
                .to_owned(),
        );
    }
    let _ = require_submodule_file(repo_root, SHULNI_WORKSPACE_MANIFEST, "shulni")?;
    run_cargo(
        repo_root,
        &[
            "deny",
            "--config",
            "deny.toml",
            "--manifest-path",
            SHULNI_WORKSPACE_MANIFEST,
            "check",
            "licenses",
            "bans",
            "sources",
        ],
    )
}

fn run_probe(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let flags = parse_probe_flags(args)?;
    if flags.help {
        print_usage();
        return Ok(());
    }

    if let Err(err) = run_probe_host_checks(repo_root) {
        println!("STATUS: probe={}", GateStatus::Failed.as_str());
        return Err(err);
    }

    let missing_prereqs = collect_probe_hardware_prereqs();
    for reason in &missing_prereqs {
        println!("Blocked_MissingPrereq: {reason}.");
    }
    if missing_prereqs.is_empty()
        && let Err(err) = run_probe_hardware_checks(repo_root)
    {
        println!("STATUS: probe={}", GateStatus::Failed.as_str());
        return Err(err);
    }
    let (status, outcome) =
        evaluate_gate_status("probe", true, &missing_prereqs, flags.require_hardware);
    println!("STATUS: probe={}", status.as_str());
    outcome
}

fn run_probe_hardware_checks(repo_root: &Path) -> Result<(), String> {
    let shulni_dir = repo_root.join("shulni");
    let sn_xtask_manifest = repo_root.join("shulni/crates/sn-xtask/Cargo.toml");
    if !sn_xtask_manifest.is_file() {
        return Err("Missing shulni/crates/sn-xtask/Cargo.toml for hardware probes.".to_owned());
    }
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }
    let rp2350_sn = require_submodule_file(
        repo_root,
        "shulni/crates/srx-sn/probes/rp2350/main.sn",
        "shulni",
    )?;

    let tmp_root = repo_root.join("target/sn-probe-hw-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    let out_dir = tmp_root.join("out");
    let abi_dir = tmp_root.join("abi");
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", out_dir.display()))?;
    fs::create_dir_all(&abi_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", abi_dir.display()))?;

    let sram_res = (|| -> Result<(), String> {
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&out_dir)
                .args(["--abi-dir"])
                .arg(&abi_dir)
                .arg(&rp2350_sn),
            "srx-sn emit-c11 rp2350 hardware SRAM probe",
        )?;

        let mut sram_cmd = Command::new(crate::dispatch::resolved_cargo_program());
        sram_cmd
            .current_dir(&shulni_dir)
            .args(["run", "--quiet", "--manifest-path"])
            .arg(&sn_xtask_manifest)
            .args(["--", "bench", "sram", "--c-file"])
            .arg(out_dir.join("main.c"))
            .args(["--abi-dir"])
            .arg(&abi_dir);
        let sram_out = run_sn_command_bounded(&mut sram_cmd, SN_HW_PROBE_TIMEOUT)
            .map_err(|e| format!("Failed invoking sn-xtask bench sram: {e}"))?;
        let sram_stdout = String::from_utf8_lossy(&sram_out.stdout);
        let sram_trimmed = sram_stdout.trim();
        if !sram_trimmed.is_empty() {
            println!("{sram_trimmed}");
        }
        if !sram_out.status.success() || sram_trimmed.contains("\"status\": \"unmeasured\"") {
            return Err(format!(
                "sn-xtask bench sram failed ({}): {} {}",
                sram_out.status,
                sram_trimmed,
                String::from_utf8_lossy(&sram_out.stderr).trim()
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp_root);
    sram_res?;

    let mut g0_cmd = Command::new(crate::dispatch::resolved_cargo_program());
    g0_cmd
        .current_dir(&shulni_dir)
        .args(["run", "--quiet", "--manifest-path"])
        .arg(&sn_xtask_manifest)
        .args(["--", "bench", "g0", "--srx-sn"])
        .arg(&sn_bin);
    if let Ok(raw_out) = std::env::var("SRX_BENCH_G0_OUT") {
        let trimmed = raw_out.trim();
        if !trimmed.is_empty() {
            let resolved = resolve_repo_output_path(repo_root, trimmed);
            g0_cmd.args(["--json-out"]).arg(resolved);
        }
    }
    let g0_out = run_sn_command_bounded(&mut g0_cmd, SN_HW_PROBE_TIMEOUT)
        .map_err(|e| format!("Failed invoking sn-xtask bench g0: {e}"))?;
    let g0_stdout = String::from_utf8_lossy(&g0_out.stdout);
    let g0_trimmed = g0_stdout.trim();
    if !g0_trimmed.is_empty() {
        println!("{g0_trimmed}");
    }
    if !g0_out.status.success() {
        return Err(format!(
            "sn-xtask bench g0 failed ({}): {} {}",
            g0_out.status,
            g0_trimmed,
            String::from_utf8_lossy(&g0_out.stderr).trim()
        ));
    }

    // Step 3: Live KMS/DRM C11 plane + GAMMA_LUT + VmRSS probe (Linux /dev/dri/card0).
    let sbc_c = require_submodule_file(repo_root, "prangri/probes/sbc/main.c", "prangri")?;
    let tc = C11Toolchain::detect()?;
    if tc.is_msvc {
        return Err(
            "Live KMS/DRM SBC probe requires a Linux POSIX C11 compiler, not MSVC.".to_owned(),
        );
    }
    let libdrm_flags = probe_libdrm_flags()?;
    let drm_tmp_root = repo_root.join("target/sn-probe-hw-drm-tmp");
    let _ = fs::remove_dir_all(&drm_tmp_root);
    fs::create_dir_all(&drm_tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", drm_tmp_root.display()))?;
    let drm_bin = drm_tmp_root.join(format!("sbc_drm_probe{}", std::env::consts::EXE_SUFFIX));
    let drm_res = (|| -> Result<(), String> {
        let mut cc_cmd = Command::new(&tc.bin);
        cc_cmd.args(build_sbc_drm_compile_args(&sbc_c, &drm_bin, &libdrm_flags));
        run_cmd(
            &mut cc_cmd,
            &format!("{} compile live SBC DRM probe", tc.bin),
        )?;

        let mut probe_cmd = Command::new(&drm_bin);
        let probe_out = run_sn_command_bounded(&mut probe_cmd, SN_HW_PROBE_TIMEOUT)
            .map_err(|e| format!("Failed running live SBC DRM probe: {e}"))?;
        let probe_stdout = String::from_utf8_lossy(&probe_out.stdout);
        let probe_trimmed = probe_stdout.trim();
        if !probe_trimmed.is_empty() {
            println!("{probe_trimmed}");
        }
        if !probe_out.status.success() {
            return Err(format!(
                "Live SBC DRM probe failed ({}): {} {}",
                probe_out.status,
                probe_trimmed,
                String::from_utf8_lossy(&probe_out.stderr).trim()
            ));
        }
        verify_sbc_drm_probe_output(probe_trimmed)
    })();
    let _ = fs::remove_dir_all(&drm_tmp_root);
    drm_res?;

    // Step 4: Prangri pn-sbc G14 and G13 release harnesses with Linux VmRSS gate.
    let sbc_probe_manifest =
        require_submodule_file(repo_root, "prangri/probes/sbc/Cargo.toml", "prangri")?;
    let mut g14_cmd = Command::new(crate::dispatch::resolved_cargo_program());
    g14_cmd
        .args(["run", "--release", "--quiet", "--manifest-path"])
        .arg(&sbc_probe_manifest)
        .args([
            "--bin",
            "pn-sbc-g14-bench",
            "--",
            "--frames",
            "300",
            "--require-linux-rss",
        ]);
    if let Ok(raw_out) = std::env::var("SRX_BENCH_G14_OUT") {
        let trimmed = raw_out.trim();
        if !trimmed.is_empty() {
            let resolved = resolve_repo_output_path(repo_root, trimmed);
            g14_cmd.args(["--out-json"]).arg(resolved);
        }
    }
    let g14_out = run_sn_command_bounded(&mut g14_cmd, SN_HW_PROBE_TIMEOUT)
        .map_err(|e| format!("Failed invoking pn-sbc-g14-bench: {e}"))?;
    let g14_stdout = String::from_utf8_lossy(&g14_out.stdout);
    let g14_trimmed = g14_stdout.trim();
    if !g14_trimmed.is_empty() {
        println!("{g14_trimmed}");
    }
    if !g14_out.status.success() {
        return Err(format!(
            "pn-sbc-g14-bench failed ({}): {} {}",
            g14_out.status,
            g14_trimmed,
            String::from_utf8_lossy(&g14_out.stderr).trim()
        ));
    }
    verify_sbc_json_passed(g14_trimmed, "pn-sbc-g14-bench")?;

    let mut g13_cmd = Command::new(crate::dispatch::resolved_cargo_program());
    g13_cmd
        .args(["run", "--release", "--quiet", "--manifest-path"])
        .arg(&sbc_probe_manifest)
        .args(["--bin", "pn-sbc-g13-soak", "--", "--frames", "1000"]);
    if let Ok(raw_out) = std::env::var("SRX_BENCH_G13_OUT") {
        let trimmed = raw_out.trim();
        if !trimmed.is_empty() {
            let resolved = resolve_repo_output_path(repo_root, trimmed);
            g13_cmd.args(["--out-json"]).arg(resolved);
        }
    }
    let g13_out = run_sn_command_bounded(&mut g13_cmd, SN_HW_PROBE_TIMEOUT)
        .map_err(|e| format!("Failed invoking pn-sbc-g13-soak: {e}"))?;
    let g13_stdout = String::from_utf8_lossy(&g13_out.stdout);
    let g13_trimmed = g13_stdout.trim();
    if !g13_trimmed.is_empty() {
        println!("{g13_trimmed}");
    }
    if !g13_out.status.success() {
        return Err(format!(
            "pn-sbc-g13-soak failed ({}): {} {}",
            g13_out.status,
            g13_trimmed,
            String::from_utf8_lossy(&g13_out.stderr).trim()
        ));
    }
    verify_sbc_json_passed(g13_trimmed, "pn-sbc-g13-soak")?;

    Ok(())
}

fn run_probe_host_checks(repo_root: &Path) -> Result<(), String> {
    for spec in &PROBE_SPECS {
        let _ = require_submodule_file(repo_root, spec.sn_rel, spec.submodule)?;
        let _ = require_submodule_file(repo_root, spec.c_rel, spec.submodule)?;
    }

    let sbc_c_path = require_submodule_file(repo_root, "prangri/probes/sbc/main.c", "prangri")?;
    let sbc_c = read_regular_utf8_nofollow_capped(&sbc_c_path, MAX_SN_FILE_BYTES)
        .map_err(|e| format!("Failed reading sbc probe C source: {e}"))?;
    let sbc_lines = sbc_c.lines().count();
    if sbc_lines > MAX_SBC_PROBE_LINES {
        return Err(format!(
            "SBC probe exceeds {MAX_SBC_PROBE_LINES} LOC budget: got {sbc_lines} lines."
        ));
    }

    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let tmp_root = repo_root.join("target/sn-probe-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_root.display()))?;

    let result = run_host_probes(repo_root, &sn_bin, &tc, &tmp_root);
    let _ = fs::remove_dir_all(&tmp_root);
    result?;

    println!("OK: sbc probe line budget verified ({sbc_lines}/{MAX_SBC_PROBE_LINES} LOC).");
    Ok(())
}

fn run_host_probes(
    repo_root: &Path,
    sn_bin: &Path,
    tc: &C11Toolchain,
    tmp_root: &Path,
) -> Result<(), String> {
    for spec in &PROBE_SPECS {
        let sn_path = repo_root.join(spec.sn_rel);
        let c_path = repo_root.join(spec.c_rel);
        let probe_dir = tmp_root.join(spec.name);
        let out_dir = probe_dir.join("out");
        let abi_dir = probe_dir.join("abi");

        run_cmd(
            Command::new(sn_bin).args(["check"]).arg(&sn_path),
            &format!("srx-sn check {}", spec.sn_rel),
        )?;
        run_cmd(
            Command::new(sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&out_dir)
                .args(["--abi-dir"])
                .arg(&abi_dir)
                .arg(&sn_path),
            &format!("srx-sn emit-c11 {}", spec.sn_rel),
        )?;

        let emitted_c = out_dir.join("main.c");
        let emitted_o = out_dir.join(format!("main.{}", tc.obj_ext()));
        tc.compile_obj(
            &abi_dir,
            &emitted_c,
            &emitted_o,
            false,
            false,
            SanMode::None,
            false,
            &format!("{} compile emitted C11 for {}", tc.bin, spec.name),
        )?;

        let smoke_bin = probe_dir.join(format!(
            "{}_smoke{}",
            spec.name,
            std::env::consts::EXE_SUFFIX
        ));
        tc.compile_and_link(
            &probe_dir,
            None,
            &[spec.standalone_define],
            &[&c_path],
            &smoke_bin,
            false,
            false,
            SanMode::None,
            &format!("{} compile host smoke binary for {}", tc.bin, spec.name),
        )?;
        run_cmd(
            &mut Command::new(&smoke_bin),
            &format!("run host smoke binary for {}", spec.name),
        )?;
        println!(
            "OK: probe '{}' passed check, emit-c11, and host C11 smoke run.",
            spec.name
        );
    }
    Ok(())
}

fn run_parity_lint(repo_root: &Path) -> Result<(), String> {
    run_cargo(repo_root, &["build", "--package", "srx-lint", "--quiet"])?;
    let rust_bin_name = format!("srx-lint{}", std::env::consts::EXE_SUFFIX);
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("target"));
    let rust_bin = target_root.join("debug").join(rust_bin_name);
    if !rust_bin.is_file() {
        return Err(format!(
            "Built Rust srx-lint binary not found at '{}'.",
            rust_bin.display()
        ));
    }

    if std::env::var("SRX_BACKEND_SRX_LINT").as_deref() == Ok("rust") {
        let mut cmd = Command::new(&rust_bin);
        cmd.arg("--version");
        let out = run_sn_command_bounded(&mut cmd, SN_PROBE_TIMEOUT)
            .map_err(|e| format!("Failed invoking Rust srx-lint rollback binary: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Rust srx-lint rollback check exited with {}.",
                out.status
            ));
        }
        println!(
            "ROLLBACK: SRX_BACKEND_SRX_LINT=rust active; routed strictly to authoritative Rust srx-lint."
        );
        return Ok(());
    }

    let version = read_regular_utf8_nofollow_capped(&repo_root.join("VERSION"), MAX_SN_FILE_BYTES)
        .map_err(|e| format!("Failed reading VERSION: {e}"))?;
    let version = version.trim();

    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let tmp_root = repo_root.join("target/sn-parity-lint-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_root.display()))?;

    let result = run_parity_lint_inner(repo_root, &rust_bin, &sn_bin, &tc, version, &tmp_root);
    let _ = fs::remove_dir_all(&tmp_root);
    result
}

fn run_parity_lint_inner(
    repo_root: &Path,
    rust_bin: &Path,
    sn_bin: &Path,
    tc: &C11Toolchain,
    version: &str,
    tmp_root: &Path,
) -> Result<(), String> {
    let rules_sn = require_submodule_file(
        repo_root,
        "shulni/crates/srx-sn/wave1/lint/rules.sn",
        "shulni",
    )?;
    let tracked_h = require_submodule_file(
        repo_root,
        "shulni/crates/srx-sn/wave1/lint/abi/rules.h",
        "shulni",
    )?;
    let runtime_c = require_submodule_file(
        repo_root,
        "shulni/crates/srx-sn/wave1/lint/runtime.c",
        "shulni",
    )?;
    let out_dir = tmp_root.join("out");
    let abi_dir = tmp_root.join("abi");

    run_cmd(
        Command::new(sn_bin).args(["fmt", "--check"]).arg(&rules_sn),
        "srx-sn fmt --check wave1/lint/rules.sn",
    )?;
    run_cmd(
        Command::new(sn_bin).arg("check").arg(&rules_sn),
        "srx-sn check wave1/lint/rules.sn",
    )?;
    run_cmd(
        Command::new(sn_bin)
            .args(["emit-c11", "--out-dir"])
            .arg(&out_dir)
            .args(["--abi-dir"])
            .arg(&abi_dir)
            .arg(&rules_sn),
        "srx-sn emit-c11 wave1/lint/rules.sn",
    )?;

    let generated_h =
        read_regular_bytes_nofollow_capped(&abi_dir.join("rules.h"), MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading generated rules.h: {e}"))?;
    let committed_h = read_regular_bytes_nofollow_capped(&tracked_h, MAX_SN_FILE_BYTES)
        .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_h.display()))?;
    if generated_h != committed_h {
        return Err(
            "ABI drift (G16): generated rules.h differs from tracked shulni/crates/srx-sn/wave1/lint/abi/rules.h."
                .to_owned(),
        );
    }

    let canary_bin = tmp_root.join(format!("srx-lint-sn{}", std::env::consts::EXE_SUFFIX));
    let ver_define = format!("SRX_LINT_VERSION=\"{version}\"");
    let rules_c = out_dir.join("rules.c");
    tc.compile_and_link(
        tmp_root,
        Some(&abi_dir),
        &[&ver_define],
        &[&rules_c, &runtime_c],
        &canary_bin,
        false,
        true,
        SanMode::Ubsan,
        &format!("{} compile Wave 1 srx-lint-sn canary", tc.bin),
    )?;

    let corpus_path = tmp_root.join("corpus.md");
    let corpus = "\
# Heading with don't utilize compiling

We don't utilize this helper while compiling the code and we synergize and commence work now.
See [guide](../docs/using-stuff.md#section) and `don't utilize compiling` inline code.
Running tests stays fast. Setting values works. ADE handles routing.

```rust
let bad = \"don't utilize compiling\";
```

This sentence has one and two and three and four and five and six and seven and eight and nine and ten and eleven and twelve and thirteen and fourteen words.

- Click the button and wait for the window and verify the label and confirm the setting and save the file and restart the service now.
";
    write_atomic_nofollow(&corpus_path, corpus.as_bytes())
        .map_err(|e| format!("Failed writing '{}': {e}", corpus_path.display()))?;

    let glossary_str = repo_root
        .join(".srx/ste-glossary.toml")
        .display()
        .to_string();
    let corpus_str = corpus_path.display().to_string();

    let mut cases: Vec<Vec<String>> = vec![
        vec!["--help".to_owned()],
        vec!["--version".to_owned()],
        vec![
            "--glossary".to_owned(),
            glossary_str.clone(),
            corpus_str.clone(),
        ],
        vec![
            "--json".to_owned(),
            "--glossary".to_owned(),
            glossary_str.clone(),
            corpus_str.clone(),
        ],
        vec![
            "--errors-only".to_owned(),
            "--json".to_owned(),
            "--glossary".to_owned(),
            glossary_str.clone(),
            corpus_str,
        ],
    ];
    for doc in [
        "design/shulini.md",
        "adr/0009-shulini.md",
        "adr/0010-pqc.md",
        "specs/sn.md",
    ] {
        let doc_str = repo_root.join(doc).display().to_string();
        cases.push(vec![
            "--errors-only".to_owned(),
            "--glossary".to_owned(),
            glossary_str.clone(),
            doc_str.clone(),
        ]);
        cases.push(vec![
            "--errors-only".to_owned(),
            "--json".to_owned(),
            "--glossary".to_owned(),
            glossary_str.clone(),
            doc_str,
        ]);
    }

    for (idx, args) in cases.iter().enumerate() {
        let mut rust_cmd = Command::new(rust_bin);
        rust_cmd.args(args);
        let rust_out = run_sn_command_bounded(&mut rust_cmd, SN_RUN_TIMEOUT)
            .map_err(|e| format!("Failed running Rust srx-lint case {idx}: {e}"))?;
        let mut sn_cmd = Command::new(&canary_bin);
        sn_cmd.args(args);
        let sn_out = run_sn_command_bounded(&mut sn_cmd, SN_RUN_TIMEOUT)
            .map_err(|e| format!("Failed running srx-lint-sn case {idx}: {e}"))?;
        if rust_out.stdout_truncated || sn_out.stdout_truncated {
            return Err(format!(
                "Parity output exceeded {MAX_SN_STDOUT_BYTES} bytes on case {idx}"
            ));
        }

        if rust_out.status.code() != sn_out.status.code() {
            return Err(format!(
                "Parity exit-code mismatch on case {idx} ({args:?}): rust={:?} sn={:?}",
                rust_out.status.code(),
                sn_out.status.code()
            ));
        }
        if rust_out.stderr != sn_out.stderr {
            return Err(format!(
                "Parity stderr mismatch on case {idx} ({args:?}):\n--- rust ---\n{}\n--- sn ---\n{}",
                String::from_utf8_lossy(&rust_out.stderr),
                String::from_utf8_lossy(&sn_out.stderr)
            ));
        }
        if rust_out.stdout != sn_out.stdout {
            let r = String::from_utf8_lossy(&rust_out.stdout);
            let s = String::from_utf8_lossy(&sn_out.stdout);
            let first_diff = r
                .lines()
                .zip(s.lines())
                .enumerate()
                .find(|(_, (a, b))| a != b)
                .map(|(ln, (a, b))| format!("line {}:\n  rust: {a}\n  sn:   {b}", ln + 1))
                .unwrap_or_else(|| {
                    format!(
                        "length mismatch: rust={} bytes, sn={} bytes",
                        r.len(),
                        s.len()
                    )
                });
            return Err(format!(
                "Parity stdout mismatch on case {idx} ({args:?}): {first_diff}"
            ));
        }
    }

    println!(
        "OK: Wave 1 srx-lint G3 canary matched authoritative Rust srx-lint byte-for-byte across {} parity cases (SRX_ABI_VERSION=1u).",
        cases.len()
    );
    Ok(())
}

fn run_parity_proto(repo_root: &Path) -> Result<(), String> {
    if std::env::var("SRX_BACKEND_SRX_PROTO").as_deref() == Ok("rust") {
        run_cargo(repo_root, &["test", "-p", "srx-proto", "--lib", "--quiet"])?;
        println!(
            "ROLLBACK: SRX_BACKEND_SRX_PROTO=rust active; routed strictly to authoritative Rust srx-proto."
        );
        return Ok(());
    }

    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let tmp_root = repo_root.join("target/sn-parity-proto-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_root.display()))?;

    let result = (|| -> Result<(), String> {
        let proto_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave1/proto/proto.sn",
            "shulni",
        )?;
        let tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave1/proto/abi/proto.h",
            "shulni",
        )?;
        let runner_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave1/proto/parity_runner.c",
            "shulni",
        )?;
        let out_dir = tmp_root.join("out");
        let abi_dir = tmp_root.join("abi");

        run_cmd(
            Command::new(&sn_bin)
                .args(["fmt", "--check"])
                .arg(&proto_sn),
            "srx-sn fmt --check wave1/proto/proto.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&proto_sn),
            "srx-sn check wave1/proto/proto.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&out_dir)
                .args(["--abi-dir"])
                .arg(&abi_dir)
                .arg(&proto_sn),
            "srx-sn emit-c11 wave1/proto/proto.sn",
        )?;

        let generated_h =
            read_regular_bytes_nofollow_capped(&abi_dir.join("proto.h"), MAX_SN_FILE_BYTES)
                .map_err(|e| format!("Failed reading generated proto.h: {e}"))?;
        let committed_h = read_regular_bytes_nofollow_capped(&tracked_h, MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_h.display()))?;
        if generated_h != committed_h {
            return Err(
                "ABI drift (G16): generated proto.h differs from tracked shulni/crates/srx-sn/wave1/proto/abi/proto.h."
                    .to_owned(),
            );
        }

        let bin_path = tmp_root.join(format!("proto_parity{}", std::env::consts::EXE_SUFFIX));
        let proto_c = out_dir.join("proto.c");
        tc.compile_and_link(
            &tmp_root,
            Some(&abi_dir),
            &[],
            &[&proto_c, &runner_c],
            &bin_path,
            false,
            true,
            SanMode::Ubsan,
            &format!("{} compile Wave 1 srx-proto parity runner", tc.bin),
        )?;
        run_cmd(
            &mut Command::new(&bin_path),
            "run Wave 1 srx-proto parity runner",
        )?;
        run_cargo(repo_root, &["test", "-p", "srx-proto", "--lib", "--quiet"])?;
        println!(
            "OK: Wave 1 srx-proto non-crypto .sn seam passed parity and G16 ABI check (SRX_ABI_VERSION=1u)."
        );
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    result
}

fn run_parity_sbc(repo_root: &Path) -> Result<(), String> {
    if std::env::var("SRX_GUI_BACKEND").as_deref() == Ok("gpui") {
        run_cargo(repo_root, &["test", "-p", "srx-kit", "--quiet"])?;
        println!(
            "ROLLBACK: SRX_GUI_BACKEND=gpui active; routed strictly to Track A gpui / srx-kit."
        );
        return Ok(());
    }

    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let tmp_root = repo_root.join("target/sn-parity-sbc-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_root.display()))?;

    let result = (|| -> Result<(), String> {
        let sbc_sn = require_submodule_file(repo_root, "prangri/wave2/sbc/sbc.sn", "prangri")?;
        let tracked_h =
            require_submodule_file(repo_root, "prangri/wave2/sbc/abi/sbc.h", "prangri")?;
        let harness_c =
            require_submodule_file(repo_root, "prangri/wave2/sbc/sbc_harness.c", "prangri")?;
        let out_dir = tmp_root.join("out");
        let abi_dir = tmp_root.join("abi");

        run_cmd(
            Command::new(&sn_bin).args(["fmt", "--check"]).arg(&sbc_sn),
            "srx-sn fmt --check wave2/sbc/sbc.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&sbc_sn),
            "srx-sn check wave2/sbc/sbc.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&out_dir)
                .args(["--abi-dir"])
                .arg(&abi_dir)
                .arg(&sbc_sn),
            "srx-sn emit-c11 wave2/sbc/sbc.sn",
        )?;

        let generated_h =
            read_regular_bytes_nofollow_capped(&abi_dir.join("sbc.h"), MAX_SN_FILE_BYTES)
                .map_err(|e| format!("Failed reading generated sbc.h: {e}"))?;
        let committed_h = read_regular_bytes_nofollow_capped(&tracked_h, MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_h.display()))?;
        if generated_h != committed_h {
            return Err(
                "ABI drift (G16): generated sbc.h differs from tracked prangri/wave2/sbc/abi/sbc.h."
                    .to_owned(),
            );
        }

        let bin_path = tmp_root.join(format!("sbc_parity{}", std::env::consts::EXE_SUFFIX));
        let sbc_c = out_dir.join("sbc.c");
        tc.compile_and_link(
            &tmp_root,
            Some(&abi_dir),
            &[],
            &[&sbc_c, &harness_c],
            &bin_path,
            false,
            true,
            SanMode::Ubsan,
            &format!("{} compile Wave 2 srx-sbc parity harness", tc.bin),
        )?;
        run_cmd(
            &mut Command::new(&bin_path),
            "run Wave 2 srx-sbc parity harness",
        )?;
        run_cargo(repo_root, &["test", "-p", "srx-kit", "--quiet"])?;
        let repo_str = repo_root.to_string_lossy().into_owned();
        run_cargo(
            repo_root,
            &[
                "run",
                "--manifest-path",
                "crates/srx-docgen/Cargo.toml",
                "--quiet",
                "--",
                "sbc-check",
                "--repo",
                &repo_str,
            ],
        )?;
        let _ = require_submodule_file(repo_root, "prangri/Cargo.toml", "prangri")?;
        run_cargo(
            repo_root,
            &[
                "test",
                "--manifest-path",
                "prangri/Cargo.toml",
                "--workspace",
                "--quiet",
            ],
        )?;
        println!(
            "OK: Wave 2 srx-sbc Pratyangira .sn core and pn-sbc workspace tests passed G13 RGB565/C8 LUT + 1000-frame parity and G16 ABI check (SRX_ABI_VERSION=1u)."
        );
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    result
}

fn verify_bridge_abi_output(stdout: &str) -> Result<usize, String> {
    let has_abi = stdout
        .lines()
        .any(|line| line.trim() == "SRX_ABI_VERSION=1");
    if !has_abi {
        return Err("sn-bridge verify-abi output missing 'SRX_ABI_VERSION=1'.".to_owned());
    }
    let struct_count = stdout
        .lines()
        .filter(|line| line.contains("size=") && line.contains("align="))
        .count();
    if struct_count < 5 {
        return Err(format!(
            "sn-bridge verify-abi reported only {struct_count} struct layout(s); expected at least 5."
        ));
    }
    Ok(struct_count)
}

fn verify_ade_rollback_list(stdout: &str) -> Result<(), String> {
    let found: BTreeSet<&str> = stdout
        .lines()
        .filter_map(|line| line.split('\t').nth(3))
        .map(str::trim)
        .collect();
    for env_key in REQUIRED_ADE_ROLLBACK_ENVS {
        if !found.contains(env_key) {
            return Err(format!(
                "sn-bridge list-ade missing required rollback switch '{env_key}'."
            ));
        }
    }
    Ok(())
}

fn run_parity_bridge(repo_root: &Path) -> Result<(), String> {
    if std::env::var("SRX_BACKEND_SHARBH_CORE").as_deref() == Ok("rust") {
        run_cargo(repo_root, &["test", "-p", "srx-policy", "--lib", "--quiet"])?;
        println!(
            "ROLLBACK: SRX_BACKEND_SHARBH_CORE=rust active; routed strictly to Track A Rust ADE crates."
        );
        return Ok(());
    }

    let _ = require_submodule_file(repo_root, SHULNI_WORKSPACE_MANIFEST, "shulni")?;
    let core_manifest =
        require_submodule_file(repo_root, "shulni/stdlib/sharbh-core/sn.toml", "shulni")?;
    let tracked_core_h = require_submodule_file(
        repo_root,
        "shulni/stdlib/sharbh-core/abi/sharbh_core.h",
        "shulni",
    )?;
    for header in BRIDGE_SEAM_HEADERS {
        let rel = format!("shulni/crates/sn-bridge/abi/{header}");
        let _ = require_submodule_file(repo_root, &rel, "shulni")?;
    }

    run_cargo(
        repo_root,
        &[
            "build",
            "--manifest-path",
            SHULNI_WORKSPACE_MANIFEST,
            "-p",
            "srx-sn",
            "-p",
            "sn-bridge",
        ],
    )?;
    let sn_bin = sn_bin_path(repo_root);
    let bridge_bin = sn_bridge_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }
    if !bridge_bin.is_file() {
        return Err(format!(
            "Built sn-bridge binary not found at '{}'.",
            bridge_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let tmp_root = repo_root.join("target/sn-parity-bridge-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_root.display()))?;

    let result = (|| -> Result<usize, String> {
        run_cmd(Command::new(&bridge_bin).arg("check"), "sn-bridge check")?;

        let abi_out =
            run_sn_command_bounded(Command::new(&bridge_bin).arg("verify-abi"), SN_RUN_TIMEOUT)?;
        if !abi_out.status.success() {
            return Err(format!(
                "sn-bridge verify-abi failed ({}): {}",
                abi_out.status,
                String::from_utf8_lossy(&abi_out.stderr)
            ));
        }
        let abi_stdout = String::from_utf8(abi_out.stdout)
            .map_err(|e| format!("sn-bridge verify-abi output was not valid UTF-8: {e}"))?;
        let struct_count = verify_bridge_abi_output(&abi_stdout)?;

        let ade_out =
            run_sn_command_bounded(Command::new(&bridge_bin).arg("list-ade"), SN_RUN_TIMEOUT)?;
        if !ade_out.status.success() {
            return Err(format!(
                "sn-bridge list-ade failed ({}): {}",
                ade_out.status,
                String::from_utf8_lossy(&ade_out.stderr)
            ));
        }
        let ade_stdout = String::from_utf8(ade_out.stdout)
            .map_err(|e| format!("sn-bridge list-ade output was not valid UTF-8: {e}"))?;
        verify_ade_rollback_list(&ade_stdout)?;

        let bridge_out = tmp_root.join("bridge");
        let bridge_abi = bridge_out.join("abi");
        run_cmd(
            Command::new(&bridge_bin)
                .args(["emit", "--seam", "all", "--out-dir"])
                .arg(&bridge_out),
            "sn-bridge emit --seam all",
        )?;
        for header in BRIDGE_SEAM_HEADERS {
            let gen_path = bridge_abi.join(header);
            let tracked_path = repo_root.join(format!("shulni/crates/sn-bridge/abi/{header}"));
            let generated_h = fs::read(&gen_path)
                .map_err(|e| format!("Failed reading generated '{}': {e}", gen_path.display()))?;
            let committed_h = fs::read(&tracked_path)
                .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_path.display()))?;
            if generated_h != committed_h {
                return Err(format!(
                    "ABI drift (G16): generated {header} differs from tracked shulni/crates/sn-bridge/abi/{header}."
                ));
            }
        }

        let core_out = tmp_root.join("core_out");
        let core_abi = tmp_root.join("core_abi");
        run_cmd(
            Command::new(&sn_bin)
                .args(["pkg-check", "--locked"])
                .arg(&core_manifest),
            "srx-sn pkg-check --locked stdlib/sharbh-core/sn.toml",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["pkg-emit-c11", "--out-dir"])
                .arg(&core_out)
                .args(["--abi-dir"])
                .arg(&core_abi)
                .arg("--locked")
                .arg(&core_manifest),
            "srx-sn pkg-emit-c11 --locked stdlib/sharbh-core/sn.toml",
        )?;

        let gen_core_h = fs::read(core_abi.join("sharbh_core.h"))
            .map_err(|e| format!("Failed reading generated sharbh_core.h: {e}"))?;
        let committed_core_h = fs::read(&tracked_core_h)
            .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_core_h.display()))?;
        if gen_core_h != committed_core_h {
            return Err(
                "ABI drift (G16): generated sharbh_core.h differs from tracked shulni/stdlib/sharbh-core/abi/sharbh_core.h."
                    .to_owned(),
            );
        }

        for header in BRIDGE_SEAM_HEADERS {
            fs::copy(bridge_abi.join(header), core_abi.join(header))
                .map_err(|e| format!("Failed staging '{header}' into core_abi: {e}"))?;
        }

        let driver_c = tmp_root.join("driver.c");
        let mut driver_src = String::from("#include \"sharbh_core.h\"\n");
        for header in BRIDGE_SEAM_HEADERS {
            driver_src.push_str(&format!("#include \"{header}\"\n"));
        }
        driver_src
            .push_str("int main(void) { return sn_sharbh_core_parity_suite() == 0u ? 0 : 1; }\n");
        fs::write(&driver_c, driver_src)
            .map_err(|e| format!("Failed writing '{}': {e}", driver_c.display()))?;

        let core_c = core_out.join("sharbh_core.c");
        let bin_path = tmp_root.join(format!("bridge_parity{}", std::env::consts::EXE_SUFFIX));
        tc.compile_and_link(
            &tmp_root,
            Some(&core_abi),
            &[],
            &[&core_c, &driver_c],
            &bin_path,
            false,
            true,
            SanMode::None,
            "compile sharbh_core + FoundationBridge C11 parity driver",
        )?;
        run_cmd(
            &mut Command::new(&bin_path),
            "run sharbh_core + FoundationBridge C11 parity driver",
        )?;

        Ok(struct_count)
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    let struct_count = result?;
    println!(
        "OK: Wave 3 FoundationBridge (5 seams, {struct_count} structs, 7 ADE rollback switches) and sharbh-core C11 parity verified (SRX_ABI_VERSION=1, 0 ABI drift)."
    );
    Ok(())
}

fn run_parity_runtime(repo_root: &Path) -> Result<(), String> {
    if std::env::var("SRX_BACKEND_SRX_PTY").as_deref() == Ok("rust")
        || std::env::var("SRX_BACKEND_SRXD").as_deref() == Ok("rust")
    {
        run_cargo(repo_root, &["test", "-p", "srx-pty", "--lib", "--quiet"])?;
        println!(
            "ROLLBACK: SRX_BACKEND_SRX_PTY/SRXD=rust active; routed strictly to Track A Rust runtime."
        );
        return Ok(());
    }

    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let tmp_root = repo_root.join("target/sn-parity-runtime-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_root.display()))?;

    let result = (|| -> Result<(), String> {
        let rt_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave3/runtime/runtime.sn",
            "shulni",
        )?;
        let tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave3/runtime/abi/runtime.h",
            "shulni",
        )?;
        let harness_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave3/runtime/runtime_harness.c",
            "shulni",
        )?;
        let out_dir = tmp_root.join("out");
        let abi_dir = tmp_root.join("abi");

        run_cmd(
            Command::new(&sn_bin).args(["fmt", "--check"]).arg(&rt_sn),
            "srx-sn fmt --check wave3/runtime/runtime.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&rt_sn),
            "srx-sn check wave3/runtime/runtime.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&out_dir)
                .args(["--abi-dir"])
                .arg(&abi_dir)
                .arg(&rt_sn),
            "srx-sn emit-c11 wave3/runtime/runtime.sn",
        )?;

        let generated_h =
            read_regular_bytes_nofollow_capped(&abi_dir.join("runtime.h"), MAX_SN_FILE_BYTES)
                .map_err(|e| format!("Failed reading generated runtime.h: {e}"))?;
        let committed_h = read_regular_bytes_nofollow_capped(&tracked_h, MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_h.display()))?;
        if generated_h != committed_h {
            return Err(
                "ABI drift (G16): generated runtime.h differs from tracked shulni/crates/srx-sn/wave3/runtime/abi/runtime.h."
                    .to_owned(),
            );
        }

        let bin_path = tmp_root.join(format!("runtime_parity{}", std::env::consts::EXE_SUFFIX));
        let rt_c = out_dir.join("runtime.c");
        tc.compile_and_link(
            &tmp_root,
            Some(&abi_dir),
            &[],
            &[&rt_c, &harness_c],
            &bin_path,
            false,
            true,
            SanMode::AsanUbsan,
            &format!(
                "{} compile Wave 3 srx-pty/srxd runtime parity harness",
                tc.bin
            ),
        )?;
        run_cmd(
            &mut Command::new(&bin_path),
            "run Wave 3 srx-pty/srxd runtime parity harness",
        )?;
        run_cargo(repo_root, &["test", "-p", "srx-pty", "--lib", "--quiet"])?;
        println!(
            "OK: Wave 3 srx-pty/srxd G12 runtime .sn core passed 10,000-cancel ASan/UBSan parity and G16 ABI check (SRX_ABI_VERSION=1u)."
        );
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    result
}

fn run_bootstrap_stage2(repo_root: &Path) -> Result<(), String> {
    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let tc = C11Toolchain::detect()?;
    let obj_name = format!("lexer.{}", tc.obj_ext());
    let tmp_root = repo_root.join("target/sn-stage2-bootstrap-tmp");
    let _ = fs::remove_dir_all(&tmp_root);
    let s2a_dir = tmp_root.join("stage2a");
    let s2a_abi = s2a_dir.join("abi");
    let s2b_dir = tmp_root.join("stage2b");
    let s2c_dir = tmp_root.join("stage2c");
    fs::create_dir_all(&s2b_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", s2b_dir.display()))?;
    fs::create_dir_all(&s2c_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", s2c_dir.display()))?;

    let result = (|| -> Result<(), String> {
        let lexer_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/lexer.sn",
            "shulni",
        )?;
        let tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/abi/lexer.h",
            "shulni",
        )?;
        let driver_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/stage2_driver.c",
            "shulni",
        )?;

        run_cmd(
            Command::new(&sn_bin)
                .args(["fmt", "--check"])
                .arg(&lexer_sn),
            "srx-sn fmt --check wave4/stage2/lexer.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&lexer_sn),
            "srx-sn check wave4/stage2/lexer.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&s2a_dir)
                .args(["--abi-dir"])
                .arg(&s2a_abi)
                .arg(&lexer_sn),
            "srx-sn emit-c11 wave4/stage2/lexer.sn",
        )?;

        let generated_h =
            read_regular_bytes_nofollow_capped(&s2a_abi.join("lexer.h"), MAX_SN_FILE_BYTES)
                .map_err(|e| format!("Failed reading generated lexer.h: {e}"))?;
        let committed_h = read_regular_bytes_nofollow_capped(&tracked_h, MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading tracked '{}': {e}", tracked_h.display()))?;
        if generated_h != committed_h {
            return Err(
                "ABI drift (G16): generated lexer.h differs from tracked shulni/crates/srx-sn/wave4/stage2/abi/lexer.h."
                    .to_owned(),
            );
        }

        let s2a_bin = s2a_dir.join(format!("stage2a{}", std::env::consts::EXE_SUFFIX));
        let s2a_lexer_c = s2a_dir.join("lexer.c");
        tc.compile_and_link(
            &s2a_dir,
            Some(&s2a_abi),
            &[],
            &[&s2a_lexer_c, &driver_c],
            &s2a_bin,
            true,
            true,
            SanMode::Ubsan,
            &format!("{} compile Wave 4 Stage 2a lexer", tc.bin),
        )?;
        run_cmd(
            Command::new(&s2a_bin).arg("--self-test"),
            "run Stage 2a lexer --self-test",
        )?;
        run_cmd(
            Command::new(&s2a_bin)
                .arg("--bootstrap-emit")
                .arg(&lexer_sn)
                .arg(s2a_dir.join("lexer.c"))
                .arg(s2a_abi.join("lexer.h"))
                .arg(s2b_dir.join("lexer.c"))
                .arg(s2b_dir.join("lexer.h")),
            "Stage 2a bootstrap-emit Stage 2b",
        )?;

        let compile_obj = |stage_dir: &Path, label: &str| -> Result<(), String> {
            let src = stage_dir.join("lexer.c");
            let obj = stage_dir.join(&obj_name);
            tc.compile_obj(
                stage_dir,
                &src,
                &obj,
                true,
                true,
                SanMode::None,
                true,
                label,
            )
        };
        let link_bin = |stage_dir: &Path, name: &str| -> Result<PathBuf, String> {
            let bin = stage_dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            let obj = stage_dir.join(&obj_name);
            tc.compile_and_link(
                stage_dir,
                Some(stage_dir),
                &[],
                &[&obj, &driver_c],
                &bin,
                true,
                true,
                SanMode::None,
                &format!("{} link {name}", tc.bin),
            )?;
            Ok(bin)
        };

        compile_obj(&s2b_dir, &format!("{} compile Stage 2b {obj_name}", tc.bin))?;
        let s2b_bin = link_bin(&s2b_dir, "stage2b")?;

        run_cmd(
            Command::new(&s2b_bin)
                .arg("--bootstrap-emit")
                .arg(&lexer_sn)
                .arg(s2b_dir.join("lexer.c"))
                .arg(s2b_dir.join("lexer.h"))
                .arg(s2c_dir.join("lexer.c"))
                .arg(s2c_dir.join("lexer.h")),
            "Stage 2b bootstrap-emit Stage 2c",
        )?;
        compile_obj(&s2c_dir, &format!("{} compile Stage 2c {obj_name}", tc.bin))?;
        let s2c_bin = link_bin(&s2c_dir, "stage2c")?;

        let mut c_sha = String::new();
        let mut obj_sha = String::new();
        for name in ["lexer.c", "lexer.h", obj_name.as_str()] {
            let b_sha = sha256_file(&s2b_dir.join(name))
                .map_err(|e| format!("Failed hashing Stage 2b {name}: {e}"))?;
            let c_file_sha = sha256_file(&s2c_dir.join(name))
                .map_err(|e| format!("Failed hashing Stage 2c {name}: {e}"))?;
            if b_sha != c_file_sha {
                return Err(format!(
                    "G8 fixed-point mismatch on {name}: Stage2b={b_sha} Stage2c={c_file_sha}"
                ));
            }
            if name == "lexer.c" {
                c_sha = b_sha;
            } else if name == obj_name {
                obj_sha = b_sha;
            }
        }

        let corpus = SN_CORPUS;
        let mut corpus_paths = Vec::with_capacity(corpus.len());
        for (rel, sub) in corpus {
            let full = require_submodule_file(repo_root, rel, sub)?;
            let mut cmd_b = Command::new(&s2b_bin);
            cmd_b.arg("--lex").arg(&full);
            let out_b = run_sn_command_bounded(&mut cmd_b, SN_RUN_TIMEOUT)
                .map_err(|e| format!("Stage 2b --lex {rel}: {e}"))?;
            let mut cmd_c = Command::new(&s2c_bin);
            cmd_c.arg("--lex").arg(&full);
            let out_c = run_sn_command_bounded(&mut cmd_c, SN_RUN_TIMEOUT)
                .map_err(|e| format!("Stage 2c --lex {rel}: {e}"))?;
            if !out_b.status.success() || !out_c.status.success() {
                return Err(format!("Stage 2 --lex failed on {rel}."));
            }
            if out_b.stdout_truncated || out_c.stdout_truncated {
                return Err(format!(
                    "Stage 2 --lex output exceeded {MAX_SN_STDOUT_BYTES} bytes on {rel}."
                ));
            }
            if out_b.stdout != out_c.stdout {
                return Err(format!(
                    "G8 Stage 2b vs Stage 2c lex manifest mismatch on {rel}."
                ));
            }
            corpus_paths.push(full);
        }

        let parser_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/parser.sn",
            "shulni",
        )?;
        let parser_tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/abi/parser.h",
            "shulni",
        )?;
        let parser_driver_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/parser_driver.c",
            "shulni",
        )?;
        let parser_out_dir = tmp_root.join("parser_out");
        let parser_abi_dir = tmp_root.join("parser_abi");

        run_cmd(
            Command::new(&sn_bin)
                .args(["fmt", "--check"])
                .arg(&parser_sn),
            "srx-sn fmt --check wave4/stage2/parser.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&parser_sn),
            "srx-sn check wave4/stage2/parser.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&parser_out_dir)
                .args(["--abi-dir"])
                .arg(&parser_abi_dir)
                .arg(&parser_sn),
            "srx-sn emit-c11 wave4/stage2/parser.sn",
        )?;
        let parser_gen_h =
            read_regular_bytes_nofollow_capped(&parser_abi_dir.join("parser.h"), MAX_SN_FILE_BYTES)
                .map_err(|e| format!("Failed reading generated parser.h: {e}"))?;
        let parser_ref_h = read_regular_bytes_nofollow_capped(&parser_tracked_h, MAX_SN_FILE_BYTES)
            .map_err(|e| {
                format!(
                    "Failed reading tracked '{}': {e}",
                    parser_tracked_h.display()
                )
            })?;
        if parser_gen_h != parser_ref_h {
            return Err(
                "ABI drift (G16): generated parser.h differs from tracked shulni/crates/srx-sn/wave4/stage2/abi/parser.h."
                    .to_owned(),
            );
        }
        let parser_bin = tmp_root.join(format!("stage2_parser{}", std::env::consts::EXE_SUFFIX));
        let parser_c = parser_out_dir.join("parser.c");
        tc.compile_and_link(
            &tmp_root,
            Some(&parser_abi_dir),
            &[],
            &[&parser_c, &parser_driver_c],
            &parser_bin,
            true,
            true,
            SanMode::Ubsan,
            &format!("{} compile Wave 4 Stage 2 parser", tc.bin),
        )?;
        let mut parser_cmd = Command::new(&parser_bin);
        for path in &corpus_paths {
            parser_cmd.arg(path);
        }
        run_cmd(
            &mut parser_cmd,
            "run Wave 4 Stage 2 parser UBSan self-check",
        )?;

        let checker_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/checker.sn",
            "shulni",
        )?;
        let checker_tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/abi/checker.h",
            "shulni",
        )?;
        let checker_driver_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/checker_driver.c",
            "shulni",
        )?;
        let checker_out_dir = tmp_root.join("checker_out");
        let checker_abi_dir = tmp_root.join("checker_abi");

        run_cmd(
            Command::new(&sn_bin)
                .args(["fmt", "--check"])
                .arg(&checker_sn),
            "srx-sn fmt --check wave4/stage2/checker.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&checker_sn),
            "srx-sn check wave4/stage2/checker.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&checker_out_dir)
                .args(["--abi-dir"])
                .arg(&checker_abi_dir)
                .arg(&checker_sn),
            "srx-sn emit-c11 wave4/stage2/checker.sn",
        )?;
        let checker_gen_h = read_regular_bytes_nofollow_capped(
            &checker_abi_dir.join("checker.h"),
            MAX_SN_FILE_BYTES,
        )
        .map_err(|e| format!("Failed reading generated checker.h: {e}"))?;
        let checker_ref_h =
            read_regular_bytes_nofollow_capped(&checker_tracked_h, MAX_SN_FILE_BYTES).map_err(
                |e| {
                    format!(
                        "Failed reading tracked '{}': {e}",
                        checker_tracked_h.display()
                    )
                },
            )?;
        if checker_gen_h != checker_ref_h {
            return Err(
                "ABI drift (G16): generated checker.h differs from tracked shulni/crates/srx-sn/wave4/stage2/abi/checker.h."
                    .to_owned(),
            );
        }
        let checker_bin = tmp_root.join(format!("stage2_checker{}", std::env::consts::EXE_SUFFIX));
        let checker_c = checker_out_dir.join("checker.c");
        tc.compile_and_link(
            &tmp_root,
            Some(&checker_abi_dir),
            &[],
            &[&checker_c, &checker_driver_c],
            &checker_bin,
            true,
            true,
            SanMode::Ubsan,
            &format!("{} compile Wave 4 Stage 2 checker", tc.bin),
        )?;
        let mut checker_cmd = Command::new(&checker_bin);
        for path in &corpus_paths {
            checker_cmd.arg(path);
        }
        run_cmd(
            &mut checker_cmd,
            "run Wave 4 Stage 2 checker UBSan self-check",
        )?;

        let emitter_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/emitter.sn",
            "shulni",
        )?;
        let emitter_tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/abi/emitter.h",
            "shulni",
        )?;
        let emitter_driver_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/emitter_driver.c",
            "shulni",
        )?;
        let emitter_out_dir = tmp_root.join("emitter_out");
        let emitter_abi_dir = tmp_root.join("emitter_abi");

        run_cmd(
            Command::new(&sn_bin)
                .args(["fmt", "--check"])
                .arg(&emitter_sn),
            "srx-sn fmt --check wave4/stage2/emitter.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&emitter_sn),
            "srx-sn check wave4/stage2/emitter.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&emitter_out_dir)
                .args(["--abi-dir"])
                .arg(&emitter_abi_dir)
                .arg(&emitter_sn),
            "srx-sn emit-c11 wave4/stage2/emitter.sn",
        )?;
        let emitter_gen_h = read_regular_bytes_nofollow_capped(
            &emitter_abi_dir.join("emitter.h"),
            MAX_SN_FILE_BYTES,
        )
        .map_err(|e| format!("Failed reading generated emitter.h: {e}"))?;
        let emitter_ref_h =
            read_regular_bytes_nofollow_capped(&emitter_tracked_h, MAX_SN_FILE_BYTES).map_err(
                |e| {
                    format!(
                        "Failed reading tracked '{}': {e}",
                        emitter_tracked_h.display()
                    )
                },
            )?;
        if emitter_gen_h != emitter_ref_h {
            return Err(
                "ABI drift (G16): generated emitter.h differs from tracked shulni/crates/srx-sn/wave4/stage2/abi/emitter.h."
                    .to_owned(),
            );
        }
        let emitter_bin = tmp_root.join(format!("stage2_emitter{}", std::env::consts::EXE_SUFFIX));
        let emitter_c = emitter_out_dir.join("emitter.c");
        tc.compile_and_link(
            &tmp_root,
            Some(&emitter_abi_dir),
            &[],
            &[&emitter_c, &emitter_driver_c],
            &emitter_bin,
            true,
            true,
            SanMode::Ubsan,
            &format!("{} compile Wave 4 Stage 2 emitter", tc.bin),
        )?;
        let cas_sn = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/cas.sn",
            "shulni",
        )?;
        let cas_tracked_h = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/abi/cas.h",
            "shulni",
        )?;
        let stage2_driver_c = require_submodule_file(
            repo_root,
            "shulni/crates/srx-sn/wave4/stage2/srx_sn_stage2.c",
            "shulni",
        )?;
        let cas_out_dir = tmp_root.join("cas_out");
        let cas_abi_dir = tmp_root.join("cas_abi");

        run_cmd(
            Command::new(&sn_bin).args(["fmt", "--check"]).arg(&cas_sn),
            "srx-sn fmt --check wave4/stage2/cas.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin).arg("check").arg(&cas_sn),
            "srx-sn check wave4/stage2/cas.sn",
        )?;
        run_cmd(
            Command::new(&sn_bin)
                .args(["emit-c11", "--out-dir"])
                .arg(&cas_out_dir)
                .args(["--abi-dir"])
                .arg(&cas_abi_dir)
                .arg(&cas_sn),
            "srx-sn emit-c11 wave4/stage2/cas.sn",
        )?;
        let cas_gen_h =
            read_regular_bytes_nofollow_capped(&cas_abi_dir.join("cas.h"), MAX_SN_FILE_BYTES)
                .map_err(|e| format!("Failed reading generated cas.h: {e}"))?;
        let cas_ref_h = read_regular_bytes_nofollow_capped(&cas_tracked_h, MAX_SN_FILE_BYTES)
            .map_err(|e| format!("Failed reading tracked '{}': {e}", cas_tracked_h.display()))?;
        if cas_gen_h != cas_ref_h {
            return Err(
                "ABI drift (G16): generated cas.h differs from tracked shulni/crates/srx-sn/wave4/stage2/abi/cas.h."
                    .to_owned(),
            );
        }

        let mut emitter_cmd = Command::new(&emitter_bin);
        for (sn_path, crate_name, h_path) in [
            (&lexer_sn, "lexer", &tracked_h),
            (&parser_sn, "parser", &parser_tracked_h),
            (&checker_sn, "checker", &checker_tracked_h),
            (&emitter_sn, "emitter", &emitter_tracked_h),
            (&cas_sn, "cas", &cas_tracked_h),
        ] {
            emitter_cmd
                .arg("--verify-header")
                .arg(sn_path)
                .arg(crate_name)
                .arg(h_path);
        }
        for path in &corpus_paths {
            emitter_cmd.arg(path);
        }
        run_cmd(
            &mut emitter_cmd,
            "run Wave 4 Stage 2 emitter UBSan self-check",
        )?;

        for (name, c_src_path, h_src_path) in [
            (
                "parser",
                parser_out_dir.join("parser.c"),
                parser_abi_dir.join("parser.h"),
            ),
            (
                "checker",
                checker_out_dir.join("checker.c"),
                checker_abi_dir.join("checker.h"),
            ),
            (
                "emitter",
                emitter_out_dir.join("emitter.c"),
                emitter_abi_dir.join("emitter.h"),
            ),
            ("cas", cas_out_dir.join("cas.c"), cas_abi_dir.join("cas.h")),
        ] {
            let dir_a = tmp_root.join("repro_a").join(name);
            let dir_b = tmp_root.join("repro_b").join(name);
            fs::create_dir_all(&dir_a)
                .map_err(|e| format!("Failed creating '{}': {e}", dir_a.display()))?;
            fs::create_dir_all(&dir_b)
                .map_err(|e| format!("Failed creating '{}': {e}", dir_b.display()))?;
            let c_name = format!("{name}.c");
            let h_name = format!("{name}.h");
            let o_name = format!("{name}.{}", tc.obj_ext());
            fs::copy(&c_src_path, dir_a.join(&c_name))
                .map_err(|e| format!("Failed copying {c_name} to repro_a: {e}"))?;
            fs::copy(&h_src_path, dir_a.join(&h_name))
                .map_err(|e| format!("Failed copying {h_name} to repro_a: {e}"))?;
            fs::copy(&c_src_path, dir_b.join(&c_name))
                .map_err(|e| format!("Failed copying {c_name} to repro_b: {e}"))?;
            fs::copy(&h_src_path, dir_b.join(&h_name))
                .map_err(|e| format!("Failed copying {h_name} to repro_b: {e}"))?;
            let obj_a = dir_a.join(&o_name);
            let obj_b = dir_b.join(&o_name);
            tc.compile_obj(
                &dir_a,
                &dir_a.join(&c_name),
                &obj_a,
                true,
                true,
                SanMode::None,
                true,
                &format!("{} compile repro_a {o_name}", tc.bin),
            )?;
            tc.compile_obj(
                &dir_b,
                &dir_b.join(&c_name),
                &obj_b,
                true,
                true,
                SanMode::None,
                true,
                &format!("{} compile repro_b {o_name}", tc.bin),
            )?;
            let sha_a =
                sha256_file(&obj_a).map_err(|e| format!("Failed hashing repro_a {o_name}: {e}"))?;
            let sha_b =
                sha256_file(&obj_b).map_err(|e| format!("Failed hashing repro_b {o_name}: {e}"))?;
            if sha_a != sha_b {
                return Err(format!(
                    "G8 object reproducibility mismatch on {o_name}: repro_a={sha_a} repro_b={sha_b}"
                ));
            }
        }

        let mut obj_paths = Vec::with_capacity(5);
        for (name, abi_dir, c_path) in [
            ("lexer", &s2a_abi, s2a_dir.join("lexer.c")),
            ("parser", &parser_abi_dir, parser_out_dir.join("parser.c")),
            (
                "checker",
                &checker_abi_dir,
                checker_out_dir.join("checker.c"),
            ),
            (
                "emitter",
                &emitter_abi_dir,
                emitter_out_dir.join("emitter.c"),
            ),
            ("cas", &cas_abi_dir, cas_out_dir.join("cas.c")),
        ] {
            let obj_path = tmp_root.join(format!("{name}.{}", tc.obj_ext()));
            tc.compile_obj(
                abi_dir,
                &c_path,
                &obj_path,
                true,
                true,
                SanMode::Ubsan,
                false,
                &format!(
                    "{} compile Wave 4 Stage 2 object {name}.{}",
                    tc.bin,
                    tc.obj_ext()
                ),
            )?;
            obj_paths.push(obj_path);
        }

        let linked_bin = tmp_root.join(format!("srx_sn_stage2{}", std::env::consts::EXE_SUFFIX));
        let mut link_inputs: Vec<&Path> = obj_paths.iter().map(PathBuf::as_path).collect();
        link_inputs.push(&stage2_driver_c);
        tc.compile_and_link(
            &tmp_root,
            Some(&cas_abi_dir),
            &[],
            &link_inputs,
            &linked_bin,
            true,
            true,
            SanMode::Ubsan,
            &format!("{} link unified 5-module srx_sn_stage2", tc.bin),
        )?;
        run_cmd(
            Command::new(&linked_bin).arg("--self-test"),
            "run unified 5-module srx_sn_stage2 --self-test",
        )?;
        let mut stage2_vh_cmd = Command::new(&linked_bin);
        stage2_vh_cmd.arg("--verify-header");
        for (sn_path, crate_name, h_path) in [
            (&lexer_sn, "lexer", &tracked_h),
            (&parser_sn, "parser", &parser_tracked_h),
            (&checker_sn, "checker", &checker_tracked_h),
            (&emitter_sn, "emitter", &emitter_tracked_h),
            (&cas_sn, "cas", &cas_tracked_h),
        ] {
            stage2_vh_cmd.arg(sn_path).arg(crate_name).arg(h_path);
        }
        run_cmd(
            &mut stage2_vh_cmd,
            "run unified 5-module srx_sn_stage2 --verify-header",
        )?;
        let mut stage2_all_cmd = Command::new(&linked_bin);
        stage2_all_cmd.arg("--all");
        for path in &corpus_paths {
            stage2_all_cmd.arg(path);
        }
        run_cmd(
            &mut stage2_all_cmd,
            "run unified 5-module srx_sn_stage2 --all",
        )?;
        let mut stage2_cmd = Command::new(&linked_bin);
        for path in &corpus_paths {
            stage2_cmd.arg(path);
        }
        run_cmd(
            &mut stage2_cmd,
            "run unified 5-module srx_sn_stage2 UBSan self-check",
        )?;

        println!(
            "OK: Wave 4 G8 Stage 2 unified 5-module pipeline (5 reproducible objects: lexer.sn, parser.sn, checker.sn, emitter.sn, cas.sn; --self-test, --verify-header, --all) verified (cc={} files={} c_sha256={c_sha} obj_sha256={obj_sha} SRX_ABI_VERSION=1u).",
            tc.bin,
            corpus.len()
        );
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SanMode {
    None,
    Ubsan,
    AsanUbsan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct C11Toolchain {
    bin: String,
    is_msvc: bool,
}

impl C11Toolchain {
    fn from_bin(bin: String) -> Self {
        let lower = bin.to_ascii_lowercase();
        let is_msvc = lower == "cl" || lower.ends_with("cl.exe");
        Self { bin, is_msvc }
    }

    fn detect() -> Result<Self, String> {
        if let Ok(explicit) = std::env::var("SRX_SN_CC") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return Ok(Self::from_bin(trimmed.to_owned()));
            }
        }
        if cfg!(target_env = "msvc")
            && (resolve_in_path("cl").is_some()
                || run_sn_command_bounded(&mut Command::new("cl"), SN_PROBE_TIMEOUT).is_ok())
        {
            return Ok(Self::from_bin("cl".to_owned()));
        }
        for candidate in ["clang", "gcc", "cc"] {
            if resolve_in_path(candidate).is_some() {
                return Ok(Self::from_bin(candidate.to_owned()));
            }
        }
        Err("No host ISO C11 compiler (cl, clang, gcc, or cc) found on PATH.".to_owned())
    }

    fn obj_ext(&self) -> &'static str {
        if self.is_msvc { "obj" } else { "o" }
    }

    fn push_san_args(&self, args: &mut Vec<OsString>, san: SanMode) {
        if self.is_msvc || cfg!(target_os = "windows") {
            return;
        }
        match san {
            SanMode::None => {}
            SanMode::Ubsan => args.push(OsString::from("-fsanitize=undefined")),
            SanMode::AsanUbsan => args.push(OsString::from("-fsanitize=address,undefined")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_compile_obj_args(
        &self,
        include_dir: &Path,
        src: &Path,
        obj: &Path,
        opt: bool,
        strict_warnings: bool,
        san: SanMode,
        repro: bool,
    ) -> Vec<OsString> {
        let mut args = Vec::new();
        if self.is_msvc {
            args.push(OsString::from("/nologo"));
            args.push(OsString::from("/std:c11"));
            args.push(OsString::from(if strict_warnings { "/W4" } else { "/W3" }));
            args.push(OsString::from("/WX"));
            args.push(OsString::from("/permissive-"));
            args.push(OsString::from("/fp:strict"));
            args.push(OsString::from("/D_CRT_SECURE_NO_WARNINGS"));
            if opt {
                args.push(OsString::from("/O2"));
            }
            if repro {
                args.push(OsString::from("/Brepro"));
                args.push(OsString::from("/experimental:deterministic"));
            }
            args.push(OsString::from("/c"));
            args.push(OsString::from(format!("/I{}", include_dir.display())));
            args.push(src.as_os_str().to_owned());
            args.push(OsString::from(format!("/Fo:{}", obj.display())));
        } else {
            args.push(OsString::from("-std=c11"));
            args.push(OsString::from("-pedantic-errors"));
            if strict_warnings {
                args.push(OsString::from("-Wall"));
                args.push(OsString::from("-Wextra"));
            }
            args.push(OsString::from("-Werror"));
            args.push(OsString::from("-ffp-contract=off"));
            if opt {
                args.push(OsString::from("-O2"));
            }
            self.push_san_args(&mut args, san);
            args.push(OsString::from("-I"));
            args.push(include_dir.as_os_str().to_owned());
            args.push(OsString::from("-c"));
            args.push(src.as_os_str().to_owned());
            args.push(OsString::from("-o"));
            args.push(obj.as_os_str().to_owned());
        }
        args
    }

    #[allow(clippy::too_many_arguments)]
    fn build_compile_and_link_args(
        &self,
        include_dir: Option<&Path>,
        defines: &[&str],
        inputs: &[&Path],
        out_bin: &Path,
        opt: bool,
        strict_warnings: bool,
        san: SanMode,
    ) -> Vec<OsString> {
        let mut args = Vec::new();
        if self.is_msvc {
            args.push(OsString::from("/nologo"));
            args.push(OsString::from("/std:c11"));
            args.push(OsString::from(if strict_warnings { "/W4" } else { "/W3" }));
            args.push(OsString::from("/WX"));
            args.push(OsString::from("/permissive-"));
            args.push(OsString::from("/fp:strict"));
            args.push(OsString::from("/D_CRT_SECURE_NO_WARNINGS"));
            if opt {
                args.push(OsString::from("/O2"));
            }
            for def in defines {
                args.push(OsString::from(format!("/D{def}")));
            }
            if let Some(inc) = include_dir {
                args.push(OsString::from(format!("/I{}", inc.display())));
            }
            for input in inputs {
                args.push(input.as_os_str().to_owned());
            }
            args.push(OsString::from(format!("/Fe:{}", out_bin.display())));
        } else {
            args.push(OsString::from("-std=c11"));
            args.push(OsString::from("-pedantic-errors"));
            if strict_warnings {
                args.push(OsString::from("-Wall"));
                args.push(OsString::from("-Wextra"));
            }
            args.push(OsString::from("-Werror"));
            args.push(OsString::from("-ffp-contract=off"));
            if opt {
                args.push(OsString::from("-O2"));
            }
            self.push_san_args(&mut args, san);
            for def in defines {
                args.push(OsString::from(format!("-D{def}")));
            }
            if let Some(inc) = include_dir {
                args.push(OsString::from("-I"));
                args.push(inc.as_os_str().to_owned());
            }
            for input in inputs {
                args.push(input.as_os_str().to_owned());
            }
            args.push(OsString::from("-o"));
            args.push(out_bin.as_os_str().to_owned());
        }
        args
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_obj(
        &self,
        include_dir: &Path,
        src: &Path,
        obj: &Path,
        opt: bool,
        strict_warnings: bool,
        san: SanMode,
        repro: bool,
        label: &str,
    ) -> Result<(), String> {
        let mut cmd = Command::new(&self.bin);
        let rel_repro = repro
            .then(|| {
                let work_dir = src.parent()?;
                if include_dir == work_dir && obj.parent() == Some(work_dir) {
                    let src_name = src.file_name()?;
                    let obj_name = obj.file_name()?;
                    Some((work_dir, src_name, obj_name))
                } else {
                    None
                }
            })
            .flatten();
        let args = if let Some((work_dir, src_name, obj_name)) = rel_repro {
            cmd.current_dir(work_dir);
            self.build_compile_obj_args(
                Path::new("."),
                Path::new(src_name),
                Path::new(obj_name),
                opt,
                strict_warnings,
                san,
                true,
            )
        } else {
            self.build_compile_obj_args(include_dir, src, obj, opt, strict_warnings, san, repro)
        };
        cmd.args(args);
        run_cmd(&mut cmd, label)
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_and_link(
        &self,
        work_dir: &Path,
        include_dir: Option<&Path>,
        defines: &[&str],
        inputs: &[&Path],
        out_bin: &Path,
        opt: bool,
        strict_warnings: bool,
        san: SanMode,
        label: &str,
    ) -> Result<(), String> {
        let mut cmd = Command::new(&self.bin);
        cmd.current_dir(work_dir);
        cmd.args(self.build_compile_and_link_args(
            include_dir,
            defines,
            inputs,
            out_bin,
            opt,
            strict_warnings,
            san,
        ));
        run_cmd(&mut cmd, label)
    }
}

fn run_cmd(cmd: &mut Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("Failed running '{label}': {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("'{label}' exited with {status}."))
    }
}

fn run_bench(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let flags = parse_bench_flags(args)?;
    if flags.help {
        print_usage();
        return Ok(());
    }

    if let Err(err) = run_bench_validation(repo_root) {
        println!("STATUS: bench={}", GateStatus::Failed.as_str());
        return Err(err);
    }

    let model_url = std::env::var("SRX_BENCH_MODEL_URL").ok();
    let missing_prereqs = check_bench_model_prereq(model_url.as_deref());
    for reason in &missing_prereqs {
        println!("Blocked_MissingPrereq: {reason}.");
    }
    if missing_prereqs.is_empty()
        && let Some(url) = model_url.as_deref().map(str::trim)
    {
        let sn_xtask_manifest = repo_root.join("shulni/crates/sn-xtask/Cargo.toml");
        if !sn_xtask_manifest.is_file() {
            println!("STATUS: bench={}", GateStatus::Failed.as_str());
            return Err("Missing shulni/crates/sn-xtask/Cargo.toml for G2 runner.".to_owned());
        }
        let g2_timeout =
            match parse_g2_timeout(std::env::var("SRX_BENCH_G2_TIMEOUT_SECS").ok().as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    println!("STATUS: bench={}", GateStatus::Failed.as_str());
                    return Err(err);
                }
            };
        let model = std::env::var("SRX_BENCH_MODEL_NAME").ok();
        let backend = std::env::var("SRX_BENCH_BACKEND").ok();
        let arms = std::env::var("SRX_BENCH_ARMS").ok();
        let seeds = std::env::var("SRX_BENCH_SEEDS").ok();
        let grammar_sn = std::env::var("SRX_BENCH_GRAMMAR_SN")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
        let out_json = std::env::var("SRX_BENCH_OUT_JSON").ok();
        let g2_args = match build_g2_runner_args(
            repo_root,
            url,
            model.as_deref(),
            backend.as_deref(),
            arms.as_deref(),
            seeds.as_deref(),
            grammar_sn,
            out_json.as_deref(),
        ) {
            Ok(a) => a,
            Err(err) => {
                println!("STATUS: bench={}", GateStatus::Failed.as_str());
                return Err(err);
            }
        };
        let mut g2_cmd = Command::new(crate::dispatch::resolved_cargo_program());
        g2_cmd
            .current_dir(repo_root.join("shulni"))
            .args(["run", "--quiet", "--manifest-path"])
            .arg(&sn_xtask_manifest)
            .arg("--")
            .args(&g2_args);
        let g2_out = run_sn_command_bounded(&mut g2_cmd, g2_timeout).map_err(|e| {
            println!("STATUS: bench={}", GateStatus::Failed.as_str());
            format!("Failed invoking sn-xtask g2 runner: {e}")
        })?;
        let g2_stdout = String::from_utf8_lossy(&g2_out.stdout);
        let g2_trimmed = g2_stdout.trim();
        if !g2_trimmed.is_empty() {
            println!("{g2_trimmed}");
        }
        if !g2_out.status.success() {
            println!("STATUS: bench={}", GateStatus::Failed.as_str());
            return Err(format!(
                "sn-xtask g2 runner failed ({}): {} {}",
                g2_out.status,
                g2_trimmed,
                String::from_utf8_lossy(&g2_out.stderr).trim()
            ));
        }
    }
    let (status, outcome) =
        evaluate_gate_status("bench", true, &missing_prereqs, flags.require_models);
    println!("STATUS: bench={}", status.as_str());
    outcome
}

fn run_bench_validation(repo_root: &Path) -> Result<(), String> {
    let path = require_submodule_file(repo_root, BENCH_MANIFEST, "shulni")?;
    let content = read_regular_utf8_nofollow_capped(&path, MAX_SN_FILE_BYTES)
        .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
    let task_count = validate_bench_manifest(&content)?;

    let _ = require_submodule_file(repo_root, SN_MANIFEST, "shulni")?;
    run_cargo(repo_root, &["build", "--manifest-path", SN_MANIFEST])?;
    let sn_bin = sn_bin_path(repo_root);
    if !sn_bin.is_file() {
        return Err(format!(
            "Built srx-sn binary not found at '{}'.",
            sn_bin.display()
        ));
    }

    let max_tokens = MAX_STDLIB_INDEX_TOKENS.to_string();
    let mut idx_cmd = Command::new(&sn_bin);
    idx_cmd.args(["stdlib-index", "--max-tokens", &max_tokens]);
    let idx_out = run_sn_command_bounded(&mut idx_cmd, SN_RUN_TIMEOUT)
        .map_err(|e| format!("Failed running srx-sn stdlib-index: {e}"))?;
    if !idx_out.status.success() || idx_out.stdout.is_empty() || idx_out.stdout_truncated {
        return Err(format!(
            "srx-sn stdlib-index failed ({}): {}",
            idx_out.status,
            String::from_utf8_lossy(&idx_out.stderr)
        ));
    }

    let mut ebnf_cmd = Command::new(&sn_bin);
    ebnf_cmd.arg("grammar-ebnf");
    let ebnf_out = run_sn_command_bounded(&mut ebnf_cmd, SN_RUN_TIMEOUT)
        .map_err(|e| format!("Failed running srx-sn grammar-ebnf: {e}"))?;
    let ebnf_text = String::from_utf8_lossy(&ebnf_out.stdout);
    if !ebnf_out.status.success() || ebnf_out.stdout_truncated || !ebnf_text.contains("start:") {
        return Err(format!(
            "srx-sn grammar-ebnf failed ({}): {}",
            ebnf_out.status,
            String::from_utf8_lossy(&ebnf_out.stderr)
        ));
    }

    let checker_sn = require_submodule_file(
        repo_root,
        "shulni/crates/srx-sn/wave4/stage2/checker.sn",
        "shulni",
    )?;
    let mut graph_cmd = Command::new(&sn_bin);
    graph_cmd.args(["graph", "--json"]).arg(&checker_sn);
    let graph_out = run_sn_command_bounded(&mut graph_cmd, SN_RUN_TIMEOUT)
        .map_err(|e| format!("Failed running srx-sn graph: {e}"))?;
    let graph_text = String::from_utf8_lossy(&graph_out.stdout);
    if !graph_out.status.success()
        || graph_out.stdout_truncated
        || !graph_text.contains("\"schema_version\":1")
        || !graph_text.contains("\"functions\":[")
    {
        return Err(format!(
            "srx-sn graph failed ({}): {}",
            graph_out.status,
            String::from_utf8_lossy(&graph_out.stderr)
        ));
    }

    let mut budget_cmd = Command::new(&sn_bin);
    budget_cmd.args(["budget", "--json", "--max-sram-bytes", "262144"]);
    for (rel, sub) in SN_CORPUS {
        let full = require_submodule_file(repo_root, rel, sub)?;
        budget_cmd.arg(full);
    }
    let budget_out = run_sn_command_bounded(&mut budget_cmd, SN_RUN_TIMEOUT)
        .map_err(|e| format!("Failed running srx-sn budget: {e}"))?;
    let budget_text = String::from_utf8_lossy(&budget_out.stdout);
    if !budget_out.status.success()
        || budget_out.stdout_truncated
        || !budget_text.contains("\"within_rp2350_sram\":true")
        || !budget_text.contains("\"within_budget\":true")
    {
        return Err(format!(
            "srx-sn budget failed ({}): {} {}",
            budget_out.status,
            budget_text.trim(),
            String::from_utf8_lossy(&budget_out.stderr)
        ));
    }

    let lexer_sn = require_submodule_file(
        repo_root,
        "shulni/crates/srx-sn/wave4/stage2/lexer.sn",
        "shulni",
    )?;
    let mut fix_cmd = Command::new(&sn_bin);
    fix_cmd.args(["fix-plan", "--json"]).arg(&lexer_sn);
    let fix_out = run_sn_command_bounded(&mut fix_cmd, SN_RUN_TIMEOUT)
        .map_err(|e| format!("Failed running srx-sn fix-plan: {e}"))?;
    let fix_text = String::from_utf8_lossy(&fix_out.stdout);
    if !fix_out.status.success()
        || fix_out.stdout_truncated
        || !fix_text.contains("\"status\":\"clean\"")
    {
        return Err(format!(
            "srx-sn fix-plan failed ({}): {} {}",
            fix_out.status,
            fix_text.trim(),
            String::from_utf8_lossy(&fix_out.stderr)
        ));
    }

    let sn_xtask_manifest = repo_root.join("shulni/crates/sn-xtask/Cargo.toml");
    if sn_xtask_manifest.is_file() {
        let mut verify_cmd = Command::new(crate::dispatch::resolved_cargo_program());
        verify_cmd
            .current_dir(repo_root.join("shulni"))
            .args(["run", "--quiet", "--manifest-path"])
            .arg(&sn_xtask_manifest)
            .args([
                "--",
                "bench",
                "verify",
                "--self-test",
                "--check-tasks",
                "crates/srx-sn/bench/llm/tasks.yaml",
            ]);
        let verify_out = run_sn_command_bounded(&mut verify_cmd, SN_RUN_TIMEOUT)
            .map_err(|e| format!("Failed running sn-xtask bench verify: {e}"))?;
        if !verify_out.status.success() {
            return Err(format!(
                "sn-xtask bench verify failed ({}): {}",
                verify_out.status,
                String::from_utf8_lossy(&verify_out.stderr)
            ));
        }
    }

    println!(
        "OK: validated {task_count} G2 benchmark tasks in {BENCH_MANIFEST}, G15 stdlib index ({} B <= {MAX_STDLIB_INDEX_TOKENS} tokens), G2 llguidance EBNF ({} B), graph JSON ({} B), 12-file RP2350 budget (<= 256 KiB SRAM), and clean fix-plan JSON.",
        idx_out.stdout.len(),
        ebnf_out.stdout.len(),
        graph_out.stdout.len()
    );
    Ok(())
}

fn validate_bench_manifest(yaml: &str) -> Result<usize, String> {
    let mut schema_version: Option<u64> = None;
    let mut min_runs: Option<u64> = None;
    let mut stdlib_max: Option<u64> = None;
    let mut turn_max: Option<u64> = None;
    let mut llg_max: Option<u64> = None;
    let mut top_arms = BTreeSet::new();
    let mut task_ids = BTreeSet::new();
    let mut task_count = 0usize;
    let mut section = "";

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            if let Some(rest) = trimmed.strip_prefix("schema_version:") {
                schema_version = parse_u64_field(rest, "schema_version").ok();
                section = "";
            } else if let Some(rest) = trimmed.strip_prefix("min_runs:") {
                min_runs = parse_u64_field(rest, "min_runs").ok();
                section = "";
            } else if let Some(rest) = trimmed.strip_prefix("stdlib_index_max_tokens:") {
                stdlib_max = parse_u64_field(rest, "stdlib_index_max_tokens").ok();
                section = "";
            } else if let Some(rest) = trimmed.strip_prefix("turn_prompt_max_tokens:") {
                turn_max = parse_u64_field(rest, "turn_prompt_max_tokens").ok();
                section = "";
            } else if let Some(rest) = trimmed.strip_prefix("llguidance_p95_max_ms:") {
                llg_max = parse_u64_field(rest, "llguidance_p95_max_ms").ok();
                section = "";
            } else if trimmed == "arms:" {
                section = "arms";
            } else if trimmed == "tasks:" {
                section = "tasks";
            } else {
                section = "";
            }
            continue;
        }

        match section {
            "arms" => {
                if let Some(rest) = trimmed.strip_prefix('-') {
                    top_arms.insert(unquote(rest));
                }
            }
            "tasks" => {
                if let Some(rest) = trimmed.strip_prefix("- id:") {
                    let id = unquote(rest);
                    if id.is_empty() || !task_ids.insert(id.clone()) {
                        return Err(format!(
                            "Duplicate or empty task id '{id}' in {BENCH_MANIFEST}."
                        ));
                    }
                    task_count += 1;
                } else if let Some(rest) = trimmed.strip_prefix("prompt_budget_tokens:") {
                    let budget = parse_u64_field(rest, "prompt_budget_tokens")?;
                    if budget > MAX_TURN_PROMPT_TOKENS {
                        return Err(format!(
                            "Task prompt_budget_tokens {budget} exceeds {MAX_TURN_PROMPT_TOKENS}."
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    if schema_version != Some(1) {
        return Err(format!("{BENCH_MANIFEST} must set schema_version: 1."));
    }
    let Some(runs) = min_runs else {
        return Err(format!("{BENCH_MANIFEST} missing min_runs."));
    };
    if runs < 3 {
        return Err(format!(
            "{BENCH_MANIFEST} min_runs must be >= 3 (got {runs})."
        ));
    }
    let Some(stdlib_tokens) = stdlib_max else {
        return Err(format!("{BENCH_MANIFEST} missing stdlib_index_max_tokens."));
    };
    if stdlib_tokens > MAX_STDLIB_INDEX_TOKENS {
        return Err(format!(
            "stdlib_index_max_tokens {stdlib_tokens} exceeds {MAX_STDLIB_INDEX_TOKENS}."
        ));
    }
    let Some(turn_tokens) = turn_max else {
        return Err(format!("{BENCH_MANIFEST} missing turn_prompt_max_tokens."));
    };
    if turn_tokens > MAX_TURN_PROMPT_TOKENS {
        return Err(format!(
            "turn_prompt_max_tokens {turn_tokens} exceeds {MAX_TURN_PROMPT_TOKENS}."
        ));
    }
    let Some(llg_ms) = llg_max else {
        return Err(format!("{BENCH_MANIFEST} missing llguidance_p95_max_ms."));
    };
    if llg_ms > MAX_LLGUIDANCE_P95_MS {
        return Err(format!(
            "llguidance_p95_max_ms {llg_ms} exceeds {MAX_LLGUIDANCE_P95_MS}."
        ));
    }
    for arm in REQUIRED_ARMS {
        if !top_arms.contains(arm) {
            return Err(format!("{BENCH_MANIFEST} missing required arm '{arm}'."));
        }
    }
    if !(MIN_BENCH_TASKS..=MAX_BENCH_TASKS).contains(&task_count) {
        return Err(format!(
            "{BENCH_MANIFEST} must define {MIN_BENCH_TASKS}..={MAX_BENCH_TASKS} tasks (got {task_count})."
        ));
    }
    Ok(task_count)
}

fn parse_u64_field(raw: &str, name: &str) -> Result<u64, String> {
    unquote(raw)
        .parse::<u64>()
        .map_err(|e| format!("Invalid integer for '{name}': {e}"))
}

fn parse_toolchain_pins(yaml: &str) -> Result<Vec<ToolchainPin>, String> {
    let mut pins = Vec::new();
    let mut target: Option<String> = None;
    let mut cc: Option<String> = None;
    let mut sha256: Option<String> = None;

    let flush = |pins: &mut Vec<ToolchainPin>,
                 target: &mut Option<String>,
                 cc: &mut Option<String>,
                 sha256: &mut Option<String>| {
        if let (Some(t), Some(c), Some(s)) = (target.take(), cc.take(), sha256.take()) {
            pins.push(ToolchainPin {
                target: t,
                cc: c,
                sha256: s,
            });
        }
    };

    for raw_line in yaml.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- target:") {
            flush(&mut pins, &mut target, &mut cc, &mut sha256);
            target = Some(unquote(rest));
        } else if let Some(rest) = line.strip_prefix("cc:") {
            cc = Some(unquote(rest));
        } else if let Some(rest) = line.strip_prefix("sha256:") {
            sha256 = Some(unquote(rest));
        }
    }
    flush(&mut pins, &mut target, &mut cc, &mut sha256);
    if pins.is_empty() {
        return Err(format!("No target entries found in {TOOLCHAIN_MANIFEST}."));
    }
    Ok(pins)
}

fn unquote(raw: &str) -> String {
    raw.trim().trim_matches('"').to_owned()
}

fn verify_toolchain_manifest(repo_root: &Path) -> Result<(), String> {
    let path = repo_root.join(TOOLCHAIN_MANIFEST);
    let content = read_regular_utf8_nofollow_capped(&path, MAX_SN_FILE_BYTES)
        .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
    let pins = parse_toolchain_pins(&content)?;
    for pin in pins {
        if pin.sha256 == "unpinned-host-dev" {
            continue;
        }
        let cc_path = resolve_in_path(&pin.cc).ok_or_else(|| {
            format!(
                "Pinned compiler '{}' for '{}' not found on PATH.",
                pin.cc, pin.target
            )
        })?;
        let actual = sha256_file(&cc_path)
            .map_err(|e| format!("Failed hashing '{}': {e}", cc_path.display()))?;
        if actual != pin.sha256 {
            return Err(format!(
                "SHA-256 mismatch for '{}' ({}): expected {}, got {actual}.",
                pin.cc, pin.target, pin.sha256
            ));
        }
    }
    Ok(())
}

fn resolve_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !exe_suffix.is_empty() && !bin.ends_with(exe_suffix) {
            let with_ext = dir.join(format!("{bin}{exe_suffix}"));
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_c11_toolchain_manifest_and_verifies_sha256() -> Result<(), String> {
        let sample = "\
schema_version: 1
targets:
  - target: \"aarch64-apple-darwin\"
    cc: \"clang\"
    sha256: \"unpinned-host-dev\"
  - target: \"thumbv8m.main-none-eabi\"
    cc: \"arm-none-eabi-gcc\"
    sha256: \"deadbeef\"
";
        let pins = parse_toolchain_pins(sample)?;
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0].target, "aarch64-apple-darwin");
        assert_eq!(pins[0].cc, "clang");
        assert_eq!(pins[1].sha256, "deadbeef");

        let tmp = std::env::temp_dir().join("srx-xtask-sn-sha-test.bin");
        fs::write(&tmp, b"abc").map_err(|e| e.to_string())?;
        let hex = sha256_file(&tmp).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&tmp);
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[test]
    fn validates_g2_bench_manifest_and_rejects_bad_inputs() -> Result<(), String> {
        let mut valid = String::from(
            "\
schema_version: 1
min_runs: 3
stdlib_index_max_tokens: 2000
turn_prompt_max_tokens: 4000
llguidance_p95_max_ms: 50
arms:
  - \"raw_rust\"
  - \"constrained_rust\"
  - \"shulini_minimal\"
tasks:
",
        );
        for idx in 1..=30 {
            valid.push_str(&format!(
                "  - id: \"T-{idx:02}\"\n    prompt_budget_tokens: 2000\n"
            ));
        }
        assert_eq!(validate_bench_manifest(&valid)?, 30);

        let too_few = valid.replace("  - id: \"T-30\"\n    prompt_budget_tokens: 2000\n", "");
        assert!(validate_bench_manifest(&too_few).is_err());

        let missing_arm = valid.replace("  - \"shulini_minimal\"\n", "");
        assert!(validate_bench_manifest(&missing_arm).is_err());

        let bad_stdlib = valid.replace(
            "stdlib_index_max_tokens: 2000",
            "stdlib_index_max_tokens: 2500",
        );
        assert!(validate_bench_manifest(&bad_stdlib).is_err());
        Ok(())
    }

    #[test]
    fn c11_toolchain_builds_msvc_and_posix_flags_cleanly() {
        let inc = Path::new("abi");
        let src = Path::new("lexer.c");
        let obj_msvc = Path::new("lexer.obj");
        let obj_posix = Path::new("lexer.o");
        let bin_msvc = Path::new("out.exe");
        let bin_posix = Path::new("out");

        let msvc = C11Toolchain::from_bin("cl".to_owned());
        assert!(msvc.is_msvc);
        assert_eq!(msvc.obj_ext(), "obj");
        assert!(C11Toolchain::from_bin("C:\\VC\\CL.EXE".to_owned()).is_msvc);

        let msvc_obj_args: Vec<String> = msvc
            .build_compile_obj_args(inc, src, obj_msvc, true, true, SanMode::Ubsan, true)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        for expected in [
            "/std:c11",
            "/W4",
            "/WX",
            "/permissive-",
            "/fp:strict",
            "/O2",
            "/Brepro",
            "/experimental:deterministic",
            "/c",
            "/Iabi",
            "/Fo:lexer.obj",
        ] {
            assert!(
                msvc_obj_args.iter().any(|a| a == expected),
                "missing MSVC arg '{expected}' in {msvc_obj_args:?}"
            );
        }
        assert!(
            !msvc_obj_args.iter().any(|a| a.starts_with("-fsanitize=")),
            "MSVC must not receive POSIX sanitizer flag: {msvc_obj_args:?}"
        );

        let msvc_link_args: Vec<String> = msvc
            .build_compile_and_link_args(
                Some(inc),
                &["SRX_BLOOD_STANDALONE"],
                &[src],
                bin_msvc,
                false,
                false,
                SanMode::AsanUbsan,
            )
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(msvc_link_args.iter().any(|a| a == "/W3"));
        assert!(msvc_link_args.iter().any(|a| a == "/DSRX_BLOOD_STANDALONE"));
        assert!(msvc_link_args.iter().any(|a| a == "/Fe:out.exe"));
        assert!(!msvc_link_args.iter().any(|a| a.starts_with("-fsanitize=")));

        for cc_name in ["clang", "gcc"] {
            let posix = C11Toolchain::from_bin(cc_name.to_owned());
            assert!(!posix.is_msvc);
            assert_eq!(posix.obj_ext(), "o");

            let obj_args: Vec<String> = posix
                .build_compile_obj_args(inc, src, obj_posix, true, true, SanMode::None, true)
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            for expected in [
                "-std=c11",
                "-pedantic-errors",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-ffp-contract=off",
                "-O2",
                "-c",
                "-o",
            ] {
                assert!(
                    obj_args.iter().any(|a| a == expected),
                    "missing {cc_name} arg '{expected}' in {obj_args:?}"
                );
            }

            let link_args: Vec<String> = posix
                .build_compile_and_link_args(
                    Some(inc),
                    &["SRX_BLOOD_STANDALONE"],
                    &[src],
                    bin_posix,
                    false,
                    true,
                    SanMode::AsanUbsan,
                )
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            assert!(link_args.iter().any(|a| a == "-DSRX_BLOOD_STANDALONE"));
            if !cfg!(target_os = "windows") {
                assert!(
                    link_args
                        .iter()
                        .any(|a| a == "-fsanitize=address,undefined")
                );
            }
        }
    }

    #[test]
    fn gate_status_strings_match_tri_state_contract() {
        assert_eq!(GateStatus::Measured.as_str(), "Measured");
        assert_eq!(
            GateStatus::BlockedMissingPrereq.as_str(),
            "Blocked_MissingPrereq"
        );
        assert_eq!(GateStatus::Failed.as_str(), "Failed");
    }

    #[test]
    fn probe_and_bench_flag_parsers_accept_strict_flags_and_reject_unknown() -> Result<(), String> {
        let probe_default = parse_probe_flags(&[])?;
        assert!(!probe_default.require_hardware && !probe_default.help);

        let probe_strict = parse_probe_flags(&["--require-hardware".to_owned()])?;
        assert!(probe_strict.require_hardware && !probe_strict.help);

        let probe_help = parse_probe_flags(&["--help".to_owned()])?;
        assert!(probe_help.help);

        let probe_bad = parse_probe_flags(&["--bogus".to_owned()]);
        assert!(
            probe_bad
                .err()
                .is_some_and(|e| e.contains("Unknown sn probe flag '--bogus'"))
        );

        let bench_default = parse_bench_flags(&[])?;
        assert!(!bench_default.require_models && !bench_default.help);

        let bench_strict = parse_bench_flags(&["--require-models".to_owned()])?;
        assert!(bench_strict.require_models && !bench_strict.help);

        let bench_help = parse_bench_flags(&["-h".to_owned()])?;
        assert!(bench_help.help);

        let bench_bad = parse_bench_flags(&["--bogus".to_owned()]);
        assert!(
            bench_bad
                .err()
                .is_some_and(|e| e.contains("Unknown sn bench flag '--bogus'"))
        );
        Ok(())
    }

    #[test]
    fn evaluate_gate_status_enforces_tri_state_and_strict_mode() {
        let (status_fail, res_fail) = evaluate_gate_status("probe", false, &[], false);
        assert_eq!(status_fail, GateStatus::Failed);
        assert!(res_fail.is_err());

        let (status_ok, res_ok) = evaluate_gate_status("probe", true, &[], true);
        assert_eq!(status_ok, GateStatus::Measured);
        assert!(res_ok.is_ok());

        let missing = vec!["/dev/dri/card0 absent".to_owned()];
        let (status_soft, res_soft) = evaluate_gate_status("probe", true, &missing, false);
        assert_eq!(status_soft, GateStatus::BlockedMissingPrereq);
        assert!(res_soft.is_ok());

        let (status_strict, res_strict) = evaluate_gate_status("probe", true, &missing, true);
        assert_eq!(status_strict, GateStatus::BlockedMissingPrereq);
        assert!(res_strict.err().is_some_and(
            |e| e.contains("Blocked_MissingPrereq") && e.contains("/dev/dri/card0 absent")
        ));
    }

    #[test]
    fn trinity_messaging_parity_passes_on_match_and_fails_on_drift() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!(
            "srx-trinity-parity-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let matching_narrative = "trinity:\n  sharbh_share_pct: 90\n  sharbh: \"S\"\n  shulni: \"L\"\n  prangri: \"P\"\n  wings:\n    - id: \"sharbh\"\n      sharbh: \"NESTED_SHOULD_IGNORE\"\n";
        let matching_legacy = "trinity:\n  sharbh: \"S\"\n  shulni: \"L\"\n  prangri: \"P\"\n";
        let drifted = "trinity:\n  sharbh: \"S\"\n  shulni: \"DIFFERENT\"\n  prangri: \"P\"\n";
        fs::create_dir_all(base.join("brand")).map_err(|e| e.to_string())?;
        fs::create_dir_all(base.join("shulni/brand")).map_err(|e| e.to_string())?;
        fs::create_dir_all(base.join("prangri/brand")).map_err(|e| e.to_string())?;
        fs::write(base.join("brand/narrative.yaml"), matching_narrative)
            .map_err(|e| e.to_string())?;
        fs::write(base.join("shulni/Cargo.toml"), "[workspace]\n").map_err(|e| e.to_string())?;
        fs::write(base.join("shulni/brand/narrative.yaml"), matching_narrative)
            .map_err(|e| e.to_string())?;
        fs::write(base.join("prangri/Cargo.toml"), "[workspace]\n").map_err(|e| e.to_string())?;
        // Legacy messaging.yaml fallback for un-updated submodule.
        fs::write(base.join("prangri/brand/messaging.yaml"), matching_legacy)
            .map_err(|e| e.to_string())?;
        assert!(verify_trinity_messaging_parity(&base).is_ok());

        // Drift in narrative.yaml fails.
        fs::write(base.join("shulni/brand/narrative.yaml"), drifted).map_err(|e| e.to_string())?;
        let err = verify_trinity_messaging_parity(&base)
            .err()
            .unwrap_or_default();
        assert!(err.contains("Trinity messaging drift"), "unexpected: {err}");

        // Restore shulni and test drift in legacy messaging.yaml fallback.
        fs::write(base.join("shulni/brand/narrative.yaml"), matching_narrative)
            .map_err(|e| e.to_string())?;
        fs::write(base.join("prangri/brand/messaging.yaml"), drifted).map_err(|e| e.to_string())?;
        let err = verify_trinity_messaging_parity(&base)
            .err()
            .unwrap_or_default();
        assert!(err.contains("Trinity messaging drift"), "unexpected: {err}");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn bench_model_prereq_reports_missing_url_and_unwired_runner() {
        let none_missing = check_bench_model_prereq(None);
        assert_eq!(none_missing.len(), 1);
        assert!(none_missing[0].contains("SRX_BENCH_MODEL_URL"));

        let blank_missing = check_bench_model_prereq(Some("   "));
        assert_eq!(blank_missing.len(), 1);
        assert!(blank_missing[0].contains("SRX_BENCH_MODEL_URL"));

        let non_loopback = check_bench_model_prereq(Some("https://api.example.com/v1"));
        assert_eq!(non_loopback.len(), 1);
        assert!(non_loopback[0].contains("must target local loopback"));

        let loopback_ok = check_bench_model_prereq(Some(" http://127.0.0.1:8080 "));
        assert!(loopback_ok.is_empty());
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"sn"), 2);
        assert_eq!(exact, b"sn");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"sn-overflow"), 2);
        assert_eq!(capped, b"sn");
        assert!(trunc_over);
    }

    #[test]
    fn bridge_abi_and_ade_rollback_parsers_validate_required_entries() -> Result<(), String> {
        let valid_abi = "\
SRX_ABI_VERSION=1
ropey_buffer::BufferEditOp size=16 align=4
ropey_buffer::ViewportSlice size=16 align=4
treesitter_parse::SyntaxSpan size=16 align=4
cedar_policy::PolicyRequest size=16 align=4
storage_doc::TxBatchHeader size=16 align=8
";
        assert_eq!(verify_bridge_abi_output(valid_abi)?, 5);
        assert!(verify_bridge_abi_output("ropey_buffer::BufferEditOp size=16 align=4\n").is_err());
        assert!(
            verify_bridge_abi_output(
                "SRX_ABI_VERSION=1\nropey_buffer::BufferEditOp size=16 align=4\n"
            )
            .is_err()
        );

        let valid_ade = "\
srxd\tsrxd\ttrack_a\tSRX_BACKEND_SRXD
srx_pty\tsrx-pty\ttrack_a\tSRX_BACKEND_SRX_PTY
srx_editor\tsrx-editor\ttrack_b\tSRX_BACKEND_SRX_EDITOR
srx_kit\tsrx-kit\ttrack_b\tSRX_BACKEND_SRX_KIT
srx_agent\tsrx-agent\ttrack_a\tSRX_BACKEND_SRX_AGENT
srx_vcs\tsrx-vcs\ttrack_b\tSRX_BACKEND_SRX_VCS
srx_lint\tsrx-lint\ttrack_b\tSRX_BACKEND_SRX_LINT
";
        verify_ade_rollback_list(valid_ade)?;
        let missing_srxd = valid_ade.replacen("srxd\tsrxd\ttrack_a\tSRX_BACKEND_SRXD\n", "", 1);
        assert!(verify_ade_rollback_list(&missing_srxd).is_err());
        Ok(())
    }

    #[test]
    fn parse_g2_timeout_defaults_and_enforces_bounds() -> Result<(), String> {
        assert_eq!(
            parse_g2_timeout(None)?,
            Duration::from_secs(SN_G2_DEFAULT_TIMEOUT_SECS)
        );
        assert_eq!(
            parse_g2_timeout(Some("   "))?,
            Duration::from_secs(SN_G2_DEFAULT_TIMEOUT_SECS)
        );
        assert_eq!(parse_g2_timeout(Some("3600"))?, Duration::from_secs(3600));
        assert!(parse_g2_timeout(Some("10")).is_err());
        assert!(parse_g2_timeout(Some("99999")).is_err());
        assert!(parse_g2_timeout(Some("abc")).is_err());
        Ok(())
    }

    #[test]
    fn resolve_repo_output_path_joins_relative_and_preserves_absolute() {
        let root = Path::new("/tmp/sharbh-root");
        assert_eq!(
            resolve_repo_output_path(root, "m4-g2.json"),
            PathBuf::from("/tmp/sharbh-root/m4-g2.json")
        );
        assert_eq!(
            resolve_repo_output_path(root, "/var/tmp/m4-g2.json"),
            PathBuf::from("/var/tmp/m4-g2.json")
        );
    }

    #[test]
    fn build_g2_runner_args_handles_minimal_full_and_invalid_seeds() -> Result<(), String> {
        let root = Path::new("/tmp/sharbh-root");
        let minimal = build_g2_runner_args(
            root,
            "http://127.0.0.1:11434",
            None,
            None,
            None,
            None,
            false,
            None,
        )?;
        assert_eq!(minimal, vec!["g2", "--endpoint", "http://127.0.0.1:11434"]);

        let full = build_g2_runner_args(
            root,
            "http://127.0.0.1:11434",
            Some("qwen2.5-coder:14b"),
            Some("llama-server"),
            Some("constrained_rust,shulni_with_guide_pull"),
            Some("3"),
            true,
            Some("m4-g2-results.json"),
        )?;
        assert_eq!(
            full,
            vec![
                "g2",
                "--endpoint",
                "http://127.0.0.1:11434",
                "--model",
                "qwen2.5-coder:14b",
                "--backend",
                "llama-server",
                "--arms",
                "constrained_rust,shulni_with_guide_pull",
                "--seeds",
                "3",
                "--grammar-sn",
                "--out-json",
                "/tmp/sharbh-root/m4-g2-results.json",
            ]
        );

        let abs = build_g2_runner_args(
            root,
            "http://127.0.0.1:11434",
            None,
            None,
            None,
            None,
            false,
            Some("/var/tmp/g2.json"),
        )?;
        assert_eq!(
            abs,
            vec![
                "g2",
                "--endpoint",
                "http://127.0.0.1:11434",
                "--out-json",
                "/var/tmp/g2.json",
            ]
        );

        assert!(
            build_g2_runner_args(
                root,
                "http://127.0.0.1:11434",
                None,
                None,
                None,
                Some("0"),
                false,
                None,
            )
            .is_err()
        );
        assert!(
            build_g2_runner_args(
                root,
                "http://127.0.0.1:11434",
                None,
                None,
                None,
                Some("abc"),
                false,
                None,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn parse_pkg_config_flags_accepts_lib_flags_and_rejects_bad_input() -> Result<(), String> {
        let parsed =
            parse_pkg_config_flags("-I/usr/include/libdrm -L/usr/lib -ldrm -Wl,-rpath=/usr/lib")?;
        assert_eq!(
            parsed,
            vec![
                OsString::from("-I/usr/include/libdrm"),
                OsString::from("-L/usr/lib"),
                OsString::from("-ldrm"),
                OsString::from("-Wl,-rpath=/usr/lib"),
            ]
        );
        assert!(parse_pkg_config_flags("   ").is_err());
        assert!(parse_pkg_config_flags("--bad-flag -ldrm").is_err());
        Ok(())
    }

    #[test]
    fn build_sbc_drm_compile_args_includes_strict_c11_and_drm_flags() {
        let args = build_sbc_drm_compile_args(
            Path::new("prangri/probes/sbc/main.c"),
            Path::new("target/sbc_drm_probe"),
            &[
                OsString::from("-I/usr/include/libdrm"),
                OsString::from("-ldrm"),
            ],
        );
        assert!(args.contains(&OsString::from("-std=c11")));
        assert!(args.contains(&OsString::from("-pedantic-errors")));
        assert!(args.contains(&OsString::from("-Werror")));
        assert!(args.contains(&OsString::from("-DSRX_SBC_STANDALONE")));
        assert!(args.contains(&OsString::from("-DSRX_SBC_HAS_DRM")));
        assert!(args.contains(&OsString::from("-I/usr/include/libdrm")));
        assert!(args.contains(&OsString::from("-ldrm")));
        assert_eq!(args.last(), Some(&OsString::from("target/sbc_drm_probe")));
    }

    #[test]
    fn verify_sbc_outputs_check_required_markers() -> Result<(), String> {
        verify_sbc_drm_probe_output(
            "sbc probe ok: c8+rgb565 paths verified, drm_dev=/dev/dri/card0, has_c8=1, has_gamma_lut=1, selected_fmt=1, vm_rss_kib=2048, idle_timers=0",
        )?;
        assert!(
            verify_sbc_drm_probe_output("sbc probe ok: c8+rgb565 paths verified, idle_timers=0")
                .is_err()
        );
        verify_sbc_json_passed("{\"mode\":\"headless-sbc-g14\",\"passed\":true}", "g14")?;
        assert!(
            verify_sbc_json_passed("{\"mode\":\"headless-sbc-g14\",\"passed\":false}", "g14")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn read_regular_bytes_nofollow_capped_enforces_size_limit() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-sn-cap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = dir.join("sample.txt");
        write_atomic_nofollow(&file, b"0123456789")?;
        assert_eq!(
            read_regular_bytes_nofollow_capped(&file, 10)?,
            b"0123456789"
        );
        let err = read_regular_bytes_nofollow_capped(&file, 4)
            .err()
            .unwrap_or_default();
        assert!(err.contains("exceeds 4 B cap"), "unexpected: {err}");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_helpers_reject_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("srx-sn-sym-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let real = dir.join("real.txt");
        let link = dir.join("link.txt");
        fs::write(&real, "original").map_err(|e| e.to_string())?;
        symlink(&real, &link).map_err(|e| e.to_string())?;

        let read_err = read_regular_utf8_nofollow_capped(&link, MAX_SN_FILE_BYTES)
            .err()
            .unwrap_or_default();
        assert!(read_err.contains("symlink"), "unexpected: {read_err}");

        let write_err = write_atomic_nofollow(&link, b"tampered")
            .err()
            .unwrap_or_default();
        assert!(write_err.contains("symlink"), "unexpected: {write_err}");
        let after = fs::read_to_string(&real).map_err(|e| e.to_string())?;
        assert_eq!(after, "original");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
