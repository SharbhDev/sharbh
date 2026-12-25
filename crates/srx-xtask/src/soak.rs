//! Zero-dependency pure-Rust multi-surface soak and RSS leak-slope harness (`t-v10-soak-rss-harness`).

use crate::bench::{JsonVal, parse_json};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ONE_MIB_KIB: f64 = 1024.0;
const DEFAULT_SOAK_72H_DURATION_SECS: u64 = 72 * 3_600;
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const JSON_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_JSON_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_SUBPROCESS_STDERR_BYTES: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_STATUS_BYTES: u64 = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

static NEXT_SOAK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Soak output directory '{}' must be a non-symlink directory.",
                    parent.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Create soak output dir {}: {e}", parent.display()))?;
        }
        Err(err) => return Err(format!("Stat soak output dir {}: {err}", parent.display())),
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
        .ok_or_else(|| format!("Invalid soak report path: {}", path.display()))?;
    let seq = NEXT_SOAK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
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
        .map_err(|e| format!("Create soak temp file {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Write soak report {}: {err}", path.display()));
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
        return Err(format!("Install soak report {}: {err}", path.display()));
    }
    Ok(())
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
    let stdout_handle = thread::spawn(move || drain_bounded_stream(stdout_pipe, max_stdout));
    let stderr_handle = thread::spawn(move || drain_bounded_stream(stderr_pipe, max_stderr));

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
                thread::sleep(POLL_INTERVAL);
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

/// Execution profile for `cargo xtask bench soak`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoakMode {
    Smoke,
    Soak72h,
}

impl SoakMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "smoke" => Ok(Self::Smoke),
            "soak-72h" | "72h" | "soak72h" => Ok(Self::Soak72h),
            other => Err(format!("Unknown --mode '{other}'. Use smoke or soak-72h.")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Soak72h => "soak-72h",
        }
    }
}

/// Fail-closed stability budgets enforced by [`evaluate_soak_samples`].
#[derive(Clone, Debug, PartialEq)]
pub struct SoakBudget {
    pub max_rss_slope_kib_per_cycle: f64,
    pub max_fd_slope_per_cycle: f64,
    pub max_peak_rss_mib: f64,
    pub min_samples: usize,
}

impl SoakBudget {
    pub const fn for_mode(mode: SoakMode) -> Self {
        match mode {
            SoakMode::Smoke => Self {
                max_rss_slope_kib_per_cycle: 512.0,
                max_fd_slope_per_cycle: 1.0,
                max_peak_rss_mib: 250.0,
                min_samples: 2,
            },
            // <= 5.0 MiB per 1,000 cycles matches design/roadmap.md §5.3 / v1.0.0 gate.
            SoakMode::Soak72h => Self {
                max_rss_slope_kib_per_cycle: 5.12,
                max_fd_slope_per_cycle: 0.05,
                max_peak_rss_mib: 250.0,
                min_samples: 2,
            },
        }
    }
}

/// Parsed CLI configuration for `cargo xtask bench soak`.
#[derive(Clone, Debug, PartialEq)]
pub struct SoakConfig {
    pub mode: SoakMode,
    pub cycles: u32,
    pub duration_secs: u64,
    pub ops_per_cycle: u32,
    pub sample_interval_secs: u64,
    pub skip_build: bool,
    pub as_json: bool,
    pub out_path: Option<PathBuf>,
    pub budget: SoakBudget,
    /// Build and run optimized `release` binaries (default), which are closer to shipped `dist` builds than
    /// debug binaries. `--profile debug` keeps the old debug build for local diagnosis.
    pub release: bool,
}

impl SoakConfig {
    pub fn default_for_mode(mode: SoakMode) -> Self {
        let (cycles, duration_secs, ops_per_cycle, sample_interval_secs) = match mode {
            SoakMode::Smoke => (6, 0, 4, 0),
            SoakMode::Soak72h => (1_000, DEFAULT_SOAK_72H_DURATION_SECS, 16, 60),
        };
        Self {
            mode,
            cycles,
            duration_secs,
            ops_per_cycle,
            sample_interval_secs,
            skip_build: false,
            as_json: false,
            out_path: None,
            budget: SoakBudget::for_mode(mode),
            release: true,
        }
    }
}

/// One measured cycle across `srxd`, `srx-pty`, `srx-agent`, and `srx-collab`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoakCycleSample {
    pub cycle: u32,
    pub elapsed_secs: u64,
    pub rss_kib: u64,
    pub open_fds: Option<u64>,
    pub audit_chain_rows: u64,
    pub audit_chain_ok: bool,
    pub daemon_ops: u64,
    pub pty_ops: u64,
    pub agent_ops: u64,
    pub collab_ops: u64,
    /// RSS (KiB) of the long-lived `srx-pty`, `srx-agent`, and `srx-collab` processes, in [`SOAK_SURFACES`] order.
    pub surface_rss_kib: [u64; 3],
    /// Open file descriptors of the same processes, when the probe works on this platform.
    pub surface_open_fds: [Option<u64>; 3],
}

/// Long-lived surface processes that the soak samples next to `srxd`, in sample order.
pub const SOAK_SURFACES: [&str; 3] = ["srx-pty", "srx-agent", "srx-collab"];

/// RSS and FD trend of one surface process across the soak.
#[derive(Clone, Debug, PartialEq)]
pub struct SurfaceSummary {
    pub name: &'static str,
    pub rss_slope_kib_per_cycle: f64,
    pub peak_rss_mib: f64,
    pub fd_slope_per_cycle: Option<f64>,
    pub max_open_fds: Option<u64>,
}

/// Evaluated summary report emitted by [`evaluate_soak_samples`] and [`run_soak`].
#[derive(Clone, Debug, PartialEq)]
pub struct SoakReport {
    pub mode: SoakMode,
    pub samples: usize,
    pub rss_slope_kib_per_cycle: f64,
    pub rss_slope_mib_per_1000_cycles: f64,
    pub fd_slope_per_cycle: Option<f64>,
    pub peak_rss_mib: f64,
    pub max_open_fds: Option<u64>,
    pub final_audit_rows: u64,
    pub all_audit_chains_valid: bool,
    pub daemon_ops: u64,
    pub pty_ops: u64,
    pub agent_ops: u64,
    pub collab_ops: u64,
    pub passed: bool,
    pub failures: Vec<String>,
    /// Build profile of the measured binaries (`release` or `debug`); `None` for offline evaluation.
    pub profile: Option<&'static str>,
    /// Per-surface trends for `srx-pty`, `srx-agent`, and `srx-collab`.
    pub surfaces: Vec<SurfaceSummary>,
}

/// Entrypoint for `cargo xtask bench soak [flags...]`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        println!(
            "Usage:\n  cargo xtask bench soak [--mode <smoke|soak-72h>] [--cycles <u32>] [--duration-secs <u64>] [--ops-per-cycle <u32>] [--sample-interval-secs <u64>] [--max-rss-slope-kib <f64>] [--max-fd-slope <f64>] [--max-peak-rss-mib <f64>] [--profile <release|debug>] [--skip-build] [--json] [--out <path>]"
        );
        return Ok(());
    }
    let cfg = parse_soak_args(args)?;
    let report = run_soak(repo_root, &cfg)?;
    let json = format_soak_report_json(&report);
    if let Some(ref out_path) = cfg.out_path {
        write_atomic_nofollow(out_path, format!("{json}\n").as_bytes())?;
    }
    if cfg.as_json {
        println!("{json}");
    } else {
        println!(
            "soak mode={} profile={} passed={} samples={} rss_slope_kib_per_cycle={:.3} peak_rss_mib={:.2} final_audit_rows={} ops(d={},p={},a={},c={})",
            report.mode.as_str(),
            report.profile.unwrap_or("unknown"),
            report.passed,
            report.samples,
            report.rss_slope_kib_per_cycle,
            report.peak_rss_mib,
            report.final_audit_rows,
            report.daemon_ops,
            report.pty_ops,
            report.agent_ops,
            report.collab_ops,
        );
    }
    if report.passed {
        Ok(())
    } else {
        Err(format!(
            "Soak harness failed: {}",
            report.failures.join("; ")
        ))
    }
}

/// Parses CLI arguments into a validated [`SoakConfig`].
pub fn parse_soak_args(args: &[String]) -> Result<SoakConfig, String> {
    let mut mode = SoakMode::Smoke;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--mode" {
            let raw = next_val(args, &mut i, "--mode")?;
            mode = SoakMode::parse(raw)?;
        } else if let Some(raw) = args[i].strip_prefix("--mode=") {
            mode = SoakMode::parse(raw)?;
        }
        i += 1;
    }

    let mut cfg = SoakConfig::default_for_mode(mode);
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--mode" {
            let _ = next_val(args, &mut i, "--mode")?;
        } else if arg.starts_with("--mode=") {
            // Already applied above.
        } else if arg == "--cycles" {
            cfg.cycles = parse_u32(next_val(args, &mut i, "--cycles")?, "--cycles")?;
        } else if let Some(v) = arg.strip_prefix("--cycles=") {
            cfg.cycles = parse_u32(v, "--cycles")?;
        } else if arg == "--duration-secs" {
            cfg.duration_secs = parse_u64(
                next_val(args, &mut i, "--duration-secs")?,
                "--duration-secs",
            )?;
        } else if let Some(v) = arg.strip_prefix("--duration-secs=") {
            cfg.duration_secs = parse_u64(v, "--duration-secs")?;
        } else if arg == "--ops-per-cycle" {
            cfg.ops_per_cycle = parse_u32(
                next_val(args, &mut i, "--ops-per-cycle")?,
                "--ops-per-cycle",
            )?;
        } else if let Some(v) = arg.strip_prefix("--ops-per-cycle=") {
            cfg.ops_per_cycle = parse_u32(v, "--ops-per-cycle")?;
        } else if arg == "--sample-interval-secs" {
            cfg.sample_interval_secs = parse_u64(
                next_val(args, &mut i, "--sample-interval-secs")?,
                "--sample-interval-secs",
            )?;
        } else if let Some(v) = arg.strip_prefix("--sample-interval-secs=") {
            cfg.sample_interval_secs = parse_u64(v, "--sample-interval-secs")?;
        } else if arg == "--max-rss-slope-kib" {
            cfg.budget.max_rss_slope_kib_per_cycle = parse_non_neg_f64(
                next_val(args, &mut i, "--max-rss-slope-kib")?,
                "--max-rss-slope-kib",
            )?;
        } else if let Some(v) = arg.strip_prefix("--max-rss-slope-kib=") {
            cfg.budget.max_rss_slope_kib_per_cycle = parse_non_neg_f64(v, "--max-rss-slope-kib")?;
        } else if arg == "--max-fd-slope" {
            cfg.budget.max_fd_slope_per_cycle =
                parse_non_neg_f64(next_val(args, &mut i, "--max-fd-slope")?, "--max-fd-slope")?;
        } else if let Some(v) = arg.strip_prefix("--max-fd-slope=") {
            cfg.budget.max_fd_slope_per_cycle = parse_non_neg_f64(v, "--max-fd-slope")?;
        } else if arg == "--max-peak-rss-mib" {
            cfg.budget.max_peak_rss_mib = parse_non_neg_f64(
                next_val(args, &mut i, "--max-peak-rss-mib")?,
                "--max-peak-rss-mib",
            )?;
        } else if let Some(v) = arg.strip_prefix("--max-peak-rss-mib=") {
            cfg.budget.max_peak_rss_mib = parse_non_neg_f64(v, "--max-peak-rss-mib")?;
        } else if arg == "--profile" {
            cfg.release = parse_profile(next_val(args, &mut i, "--profile")?)?;
        } else if let Some(v) = arg.strip_prefix("--profile=") {
            cfg.release = parse_profile(v)?;
        } else if arg == "--skip-build" {
            cfg.skip_build = true;
        } else if arg == "--json" {
            cfg.as_json = true;
        } else if arg == "--out" {
            cfg.out_path = Some(PathBuf::from(next_val(args, &mut i, "--out")?));
        } else if let Some(v) = arg.strip_prefix("--out=") {
            cfg.out_path = Some(PathBuf::from(v));
        } else {
            return Err(format!("Unknown soak flag '{arg}'."));
        }
        i += 1;
    }

    if cfg.cycles < 2 || cfg.cycles > 100_000 {
        return Err("--cycles must be in 2..=100000.".to_owned());
    }
    if cfg.ops_per_cycle == 0 || cfg.ops_per_cycle > 10_000 {
        return Err("--ops-per-cycle must be in 1..=10000.".to_owned());
    }
    Ok(cfg)
}

fn parse_profile(raw: &str) -> Result<bool, String> {
    match raw {
        "release" => Ok(true),
        "debug" => Ok(false),
        other => Err(format!(
            "Unknown --profile '{other}'. Use release or debug."
        )),
    }
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    let next = args
        .get(*i + 1)
        .ok_or_else(|| format!("Missing value for {flag}."))?;
    *i += 1;
    Ok(next.as_str())
}

fn parse_u32(raw: &str, flag: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|_| format!("Invalid {flag} integer '{raw}'."))
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("Invalid {flag} integer '{raw}'."))
}

fn parse_non_neg_f64(raw: &str, flag: &str) -> Result<f64, String> {
    let val = raw
        .parse::<f64>()
        .map_err(|_| format!("Invalid {flag} number '{raw}'."))?;
    if !val.is_finite() || val < 0.0 {
        return Err(format!("{flag} must be a finite non-negative number."));
    }
    Ok(val)
}

/// Computes the ordinary-least-squares linear regression slope for `(x, y)` pairs.
pub fn compute_linear_slope(points: &[(f64, f64)]) -> f64 {
    if points.len() < 2 {
        return 0.0;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().map(|(x, _)| *x).sum::<f64>() / n;
    let mean_y = points.iter().map(|(_, y)| *y).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for (x, y) in points {
        let dx = *x - mean_x;
        num += dx * (*y - mean_y);
        den += dx * dx;
    }
    if den.abs() <= f64::EPSILON {
        0.0
    } else {
        num / den
    }
}

/// Evaluates soak cycle samples against `budget` and fails closed on any regression.
pub fn evaluate_soak_samples(
    mode: SoakMode,
    samples: &[SoakCycleSample],
    budget: &SoakBudget,
) -> SoakReport {
    let mut failures = Vec::new();
    let min_samples = budget.min_samples.max(2);
    if samples.len() < min_samples {
        failures.push(format!(
            "insufficient samples: got {}, need >= {min_samples}",
            samples.len()
        ));
    }

    let rss_points: Vec<(f64, f64)> = samples
        .iter()
        .map(|s| (f64::from(s.cycle), s.rss_kib as f64))
        .collect();
    let rss_slope_kib_per_cycle = compute_linear_slope(&rss_points);
    let rss_slope_mib_per_1000_cycles = (rss_slope_kib_per_cycle * 1_000.0) / ONE_MIB_KIB;

    let fd_points: Vec<(f64, f64)> = samples
        .iter()
        .filter_map(|s| s.open_fds.map(|fd| (f64::from(s.cycle), fd as f64)))
        .collect();
    let fd_slope_per_cycle = (fd_points.len() >= 2).then(|| compute_linear_slope(&fd_points));

    let peak_rss_kib = samples.iter().map(|s| s.rss_kib).max().unwrap_or(0);
    let peak_rss_mib = (peak_rss_kib as f64) / ONE_MIB_KIB;
    let max_open_fds = samples.iter().filter_map(|s| s.open_fds).max();

    let mut all_audit_chains_valid = true;
    let mut prev_audit_rows = 0u64;
    let mut audit_regressed = false;
    let mut daemon_ops = 0u64;
    let mut pty_ops = 0u64;
    let mut agent_ops = 0u64;
    let mut collab_ops = 0u64;

    for sample in samples {
        if !sample.audit_chain_ok {
            all_audit_chains_valid = false;
        }
        if sample.audit_chain_rows < prev_audit_rows {
            audit_regressed = true;
        }
        prev_audit_rows = sample.audit_chain_rows;
        daemon_ops = daemon_ops.saturating_add(sample.daemon_ops);
        pty_ops = pty_ops.saturating_add(sample.pty_ops);
        agent_ops = agent_ops.saturating_add(sample.agent_ops);
        collab_ops = collab_ops.saturating_add(sample.collab_ops);
    }

    if !rss_slope_kib_per_cycle.is_finite()
        || rss_slope_kib_per_cycle > budget.max_rss_slope_kib_per_cycle
    {
        failures.push(format!(
            "rss_slope_kib_per_cycle {rss_slope_kib_per_cycle:.3} > {:.3}",
            budget.max_rss_slope_kib_per_cycle
        ));
    }
    if let Some(fd_slope) = fd_slope_per_cycle
        && (!fd_slope.is_finite() || fd_slope > budget.max_fd_slope_per_cycle)
    {
        failures.push(format!(
            "fd_slope_per_cycle {fd_slope:.3} > {:.3}",
            budget.max_fd_slope_per_cycle
        ));
    }
    if peak_rss_mib > budget.max_peak_rss_mib {
        failures.push(format!(
            "peak_rss_mib {peak_rss_mib:.2} > {:.2}",
            budget.max_peak_rss_mib
        ));
    }
    if !all_audit_chains_valid {
        failures.push("srx-audit.db hash-chain check failed".to_owned());
    }
    if audit_regressed {
        failures.push("audit_chain_rows decreased between soak cycles".to_owned());
    }
    if prev_audit_rows == 0 {
        failures.push("audit_chain_rows remained 0".to_owned());
    }
    if daemon_ops == 0 {
        failures.push("srxd produced 0 ops".to_owned());
    }
    if pty_ops == 0 {
        failures.push("srx-pty produced 0 ops".to_owned());
    }
    if agent_ops == 0 {
        failures.push("srx-agent produced 0 ops".to_owned());
    }
    if collab_ops == 0 {
        failures.push("srx-collab produced 0 ops".to_owned());
    }

    let mut surfaces = Vec::with_capacity(SOAK_SURFACES.len());
    for (idx, name) in SOAK_SURFACES.iter().copied().enumerate() {
        if samples.iter().any(|s| s.surface_rss_kib[idx] == 0) {
            failures.push(format!("{name} RSS was not sampled in every cycle"));
        }
        let points: Vec<(f64, f64)> = samples
            .iter()
            .map(|s| (f64::from(s.cycle), s.surface_rss_kib[idx] as f64))
            .collect();
        let slope = compute_linear_slope(&points);
        let peak_mib = samples
            .iter()
            .map(|s| s.surface_rss_kib[idx])
            .max()
            .unwrap_or(0) as f64
            / ONE_MIB_KIB;
        let fd_pts: Vec<(f64, f64)> = samples
            .iter()
            .filter_map(|s| s.surface_open_fds[idx].map(|fd| (f64::from(s.cycle), fd as f64)))
            .collect();
        let fd_slope = (fd_pts.len() >= 2).then(|| compute_linear_slope(&fd_pts));
        if !slope.is_finite() || slope > budget.max_rss_slope_kib_per_cycle {
            failures.push(format!(
                "{name} rss_slope_kib_per_cycle {slope:.3} > {:.3}",
                budget.max_rss_slope_kib_per_cycle
            ));
        }
        if let Some(fs) = fd_slope
            && (!fs.is_finite() || fs > budget.max_fd_slope_per_cycle)
        {
            failures.push(format!(
                "{name} fd_slope_per_cycle {fs:.3} > {:.3}",
                budget.max_fd_slope_per_cycle
            ));
        }
        if peak_mib > budget.max_peak_rss_mib {
            failures.push(format!(
                "{name} peak_rss_mib {peak_mib:.2} > {:.2}",
                budget.max_peak_rss_mib
            ));
        }
        surfaces.push(SurfaceSummary {
            name,
            rss_slope_kib_per_cycle: slope,
            peak_rss_mib: peak_mib,
            fd_slope_per_cycle: fd_slope,
            max_open_fds: samples.iter().filter_map(|s| s.surface_open_fds[idx]).max(),
        });
    }

    let passed = failures.is_empty();
    SoakReport {
        mode,
        samples: samples.len(),
        rss_slope_kib_per_cycle,
        rss_slope_mib_per_1000_cycles,
        fd_slope_per_cycle,
        peak_rss_mib,
        max_open_fds,
        final_audit_rows: prev_audit_rows,
        all_audit_chains_valid,
        daemon_ops,
        pty_ops,
        agent_ops,
        collab_ops,
        passed,
        failures,
        profile: None,
        surfaces,
    }
}

/// Parses Linux `/proc/<pid>/status` content and extracts `VmRSS` in KiB.
pub fn parse_proc_status_vmrss_kib(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Parses `lsof -a -p <pid> -F f` output and counts open file descriptor entries.
pub fn parse_lsof_fd_count(text: &str) -> u64 {
    text.lines()
        .filter(|line| {
            let Some(rest) = line.strip_prefix('f') else {
                return false;
            };
            !rest.is_empty()
        })
        .count() as u64
}

/// Probes resident memory (KiB) for `pid` on Linux or macOS/Unix.
pub fn probe_process_rss_kib(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let file = fs::File::open(format!("/proc/{pid}/status")).ok()?;
        let mut buf = Vec::new();
        file.take(MAX_PROC_STATUS_BYTES)
            .read_to_end(&mut buf)
            .ok()?;
        let text = String::from_utf8(buf).ok()?;
        parse_proc_status_vmrss_kib(&text)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut cmd = Command::new("ps");
        cmd.args(["-o", "rss=", "-p", &pid.to_string()]);
        let out = run_command_bounded(
            &mut cmd,
            Duration::from_secs(5),
            64 * 1024,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .ok()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
    }
}

/// Probes open file descriptor count for `pid` on Linux or macOS/Unix.
pub fn probe_process_open_fds(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let entries = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        Some(entries.count() as u64)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut cmd = Command::new("lsof");
        cmd.args(["-a", "-p", &pid.to_string(), "-F", "f"]);
        let out = run_command_bounded(
            &mut cmd,
            Duration::from_secs(5),
            256 * 1024,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Some(parse_lsof_fd_count(&text))
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
    }
}

/// Fails closed on a missing RSS sample. A failed probe must not enter the slope and peak as 0 KiB:
/// one such sample hides a leak in a short run, and about 2% of samples hide one in a 1,000-cycle run.
fn require_rss_sample(
    sample: Option<u64>,
    name: &str,
    cycle: u32,
    pid: u32,
) -> Result<u64, String> {
    sample.ok_or_else(|| format!("{name} RSS probe failed at cycle {cycle} (pid {pid})"))
}

/// Longest JSON reply line read from a surface process.
const MAX_SURFACE_REPLY_BYTES: u64 = 64 * 1024;

/// One long-lived surface process in soak-serve mode: one request line in, one JSON reply line out.
struct SurfaceProc {
    name: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    replies: mpsc::Receiver<String>,
}

impl SurfaceProc {
    fn spawn(name: &'static str, cmd: &mut Command) -> Result<Self, String> {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn {name} soak serve: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("{name} soak serve has no stdout"))?;
        // A bounded channel limits memory. If a surface floods stdout, its writes block on the full pipe.
        let (tx, replies) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = Vec::new();
                match (&mut reader)
                    .take(MAX_SURFACE_REPLY_BYTES)
                    .read_until(b'\n', &mut line)
                {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if tx
                            .send(String::from_utf8_lossy(&line).into_owned())
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });
        Ok(Self {
            name,
            child,
            stdin,
            replies,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Sends one request and returns the reply. Fails if the process exited or did not reply in time.
    fn request(&mut self, cycles: u32) -> Result<JsonVal, String> {
        let name = self.name;
        let sent = self
            .stdin
            .as_mut()
            .map(|w| writeln!(w, "{cycles}").and_then(|()| w.flush()));
        if !matches!(sent, Some(Ok(()))) {
            return Err(self.exit_error("did not accept a soak request"));
        }
        let line = match self.replies.recv_timeout(JSON_CMD_TIMEOUT) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // The reader thread stopped: the surface closed stdout. Wait briefly for its exit status.
                let _ = self.wait_exit(Duration::from_secs(1));
                return Err(self.exit_error("closed stdout before a soak reply"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(self.exit_error("did not reply to a soak request"));
            }
        };
        let reply = parse_json(line.trim()).map_err(|e| format!("Parse JSON from {name}: {e}"))?;
        // Each reply must report a pass and the requested cycle count.
        if json_get_bool(&reply, "passed") != Some(true)
            || json_get_u64(&reply, "cycles") != Some(u64::from(cycles))
        {
            return Err(format!(
                "{name} soak reply does not match the request ({cycles} cycles): {}",
                line.trim()
            ));
        }
        Ok(reply)
    }

    fn wait_exit(&mut self, limit: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            thread::sleep(Duration::from_millis(10));
        }
        None
    }

    fn exit_error(&mut self, what: &str) -> String {
        match self.child.try_wait() {
            Ok(Some(status)) => format!("{} exited early ({status}); {what}", self.name),
            _ => format!(
                "{} {what} (limit {} s)",
                self.name,
                JSON_CMD_TIMEOUT.as_secs()
            ),
        }
    }

    /// Closes `stdin` and waits for a clean exit.
    fn finish(mut self) -> Result<(), String> {
        drop(self.stdin.take());
        match self.wait_exit(REAP_TIMEOUT) {
            Some(status) if status.success() => Ok(()),
            Some(status) => Err(format!("{} exited with {status} at the end", self.name)),
            None => Err(format!("{} did not exit after stdin closed", self.name)),
        }
    }
}

impl Drop for SurfaceProc {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct DaemonChildGuard {
    child: Child,
    srx_bin: PathBuf,
    state_dir: PathBuf,
}

impl Drop for DaemonChildGuard {
    fn drop(&mut self) {
        let mut stop_cmd = Command::new(&self.srx_bin);
        stop_cmd
            .args(["daemon", "stop", "--state-dir"])
            .arg(&self.state_dir)
            .arg("--json");
        let _ = run_command_bounded(
            &mut stop_cmd,
            REAP_TIMEOUT,
            MAX_SUBPROCESS_STDERR_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        );
        let deadline = Instant::now() + REAP_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Resolves Cargo's target directory like `bench hooks`: `CARGO_TARGET_DIR` when set and non-empty
/// (relative values join `repo_root`), else `repo_root/target`.
fn soak_target_root(repo_root: &Path, cargo_target_dir: Option<std::ffi::OsString>) -> PathBuf {
    match cargo_target_dir.filter(|v| !v.is_empty()) {
        Some(td) => {
            let td = PathBuf::from(td);
            if td.is_absolute() {
                td
            } else {
                repo_root.join(td)
            }
        }
        None => repo_root.join("target"),
    }
}

fn target_bin(target_root: &Path, name: &str, is_example: bool, release: bool) -> PathBuf {
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let profile_dir = target_root.join(if release { "release" } else { "debug" });
    if is_example {
        profile_dir.join("examples").join(exe)
    } else {
        profile_dir.join(exe)
    }
}

fn build_soak_binaries(repo_root: &Path, release: bool) -> Result<(), String> {
    let cargo = crate::dispatch::resolved_cargo_program();
    let profile_args: &[&str] = if release { &["--release"] } else { &[] };
    let status = Command::new(&cargo)
        .current_dir(repo_root)
        .args([
            "build",
            "-p",
            "srxd",
            "-p",
            "srx",
            "-p",
            "srx-pty",
            "-p",
            "srx-agent",
        ])
        .args(profile_args)
        .status()
        .map_err(|e| format!("Failed to invoke cargo build for soak binaries: {e}"))?;
    if !status.success() {
        return Err("cargo build for soak binaries failed.".to_owned());
    }
    let status2 = Command::new(&cargo)
        .current_dir(repo_root)
        .args(["build", "-p", "srx-collab", "--example", "collab_soak"])
        .args(profile_args)
        .status()
        .map_err(|e| format!("Failed to invoke cargo build for collab_soak example: {e}"))?;
    if !status2.success() {
        return Err("cargo build for collab_soak example failed.".to_owned());
    }
    Ok(())
}

fn json_get_u64(val: &JsonVal, key: &str) -> Option<u64> {
    let JsonVal::Obj(map) = val else {
        return None;
    };
    match map.get(key)? {
        JsonVal::Num(n) if *n >= 0.0 && n.is_finite() => Some(*n as u64),
        _ => None,
    }
}

fn json_get_bool(val: &JsonVal, key: &str) -> Option<bool> {
    let JsonVal::Obj(map) = val else {
        return None;
    };
    match map.get(key)? {
        JsonVal::Bool(b) => Some(*b),
        _ => None,
    }
}

fn json_get_obj<'a>(val: &'a JsonVal, key: &str) -> Option<&'a JsonVal> {
    let JsonVal::Obj(map) = val else {
        return None;
    };
    map.get(key)
}

fn run_json_cmd(cmd: &mut Command, label: &str) -> Result<JsonVal, String> {
    let out = run_command_bounded(
        cmd,
        JSON_CMD_TIMEOUT,
        MAX_JSON_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run {label}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "{label} failed (exit {:?}): {} {}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    if out.stdout_truncated {
        return Err(format!(
            "{label} output exceeded {MAX_JSON_STDOUT_BYTES} bytes"
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_json(stdout.trim()).map_err(|e| format!("Parse JSON from {label}: {e} (raw={stdout})"))
}

/// Runs the live multi-surface soak harness across `srxd`, `srx-pty`, `srx-agent`, and `srx-collab`.
pub fn run_soak(repo_root: &Path, cfg: &SoakConfig) -> Result<SoakReport, String> {
    if cfg!(not(unix)) {
        return Err("soak RSS and FD probes are not supported on this platform; run the soak on Linux or macOS.".to_owned());
    }
    if !cfg.skip_build {
        build_soak_binaries(repo_root, cfg.release)?;
    }
    let target_root = soak_target_root(repo_root, std::env::var_os("CARGO_TARGET_DIR"));
    let srxd_bin = target_bin(&target_root, "srxd", false, cfg.release);
    let srx_bin = target_bin(&target_root, "srx", false, cfg.release);
    let pty_bin = target_bin(&target_root, "srx-pty", false, cfg.release);
    let agent_bin = target_bin(&target_root, "srx-agent", false, cfg.release);
    let collab_bin = target_bin(&target_root, "collab_soak", true, cfg.release);
    for bin in [&srxd_bin, &srx_bin, &pty_bin, &agent_bin, &collab_bin] {
        if !bin.is_file() {
            return Err(format!(
                "Missing soak binary: {} (expected a {} build; use --skip-build only after a matching build).",
                bin.display(),
                if cfg.release { "release" } else { "debug" }
            ));
        }
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("sx-soak-{}-{nanos}", std::process::id()));
    let _tmp_guard = TempDirGuard(root.clone());
    let state_dir = root.join("s");
    let work_dir = root.join("w");
    let collab_dir = root.join("c");
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("mkdir state_dir: {e}"))?;
    std::fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work_dir: {e}"))?;
    std::fs::create_dir_all(&collab_dir).map_err(|e| format!("mkdir collab_dir: {e}"))?;

    let child = Command::new(&srxd_bin)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--workspace"])
        .arg(&work_dir)
        .args(["--egress", "airgap"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn srxd: {e}"))?;
    let daemon_pid = child.id();
    let _daemon_guard = DaemonChildGuard {
        child,
        srx_bin: srx_bin.clone(),
        state_dir: state_dir.clone(),
    };

    let deadline = Instant::now() + READY_TIMEOUT;
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(val) = run_json_cmd(
            Command::new(&srx_bin)
                .args(["daemon", "status", "--state-dir"])
                .arg(&state_dir)
                .arg("--json"),
            "srx daemon status",
        ) && json_get_bool(&val, "running") == Some(true)
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        return Err("srxd did not become ready within timeout.".to_owned());
    }

    // Long-lived surface processes: each serves one request per cycle until the soak ends, so a leak
    // across requests shows in its RSS and FD trend.
    let mut surfaces = [
        SurfaceProc::spawn("srx-pty", Command::new(&pty_bin).arg("--soak-serve"))?,
        SurfaceProc::spawn(
            "srx-agent",
            Command::new(&agent_bin).args(["soak", "--serve"]),
        )?,
        SurfaceProc::spawn(
            "srx-collab",
            Command::new(&collab_bin)
                .arg("--serve")
                .arg("--dir")
                .arg(&collab_dir),
        )?,
    ];

    let started = Instant::now();
    let mut samples = Vec::new();
    let mut cycle = 0u32;
    loop {
        if cycle >= cfg.cycles
            && (cfg.duration_secs == 0 || started.elapsed().as_secs() >= cfg.duration_secs)
        {
            break;
        }

        // 1. srxd plan mutation (bounded single task toggled across cycles).
        if cycle == 0 {
            let _ = run_json_cmd(
                Command::new(&srx_bin)
                    .args([
                        "plan",
                        "create",
                        "t-soak-live",
                        "Soak",
                        "task",
                        "--state-dir",
                    ])
                    .arg(&state_dir)
                    .arg("--json"),
                "srx plan create",
            )?;
        } else {
            let status_str = if cycle % 2 == 1 {
                "in_progress"
            } else {
                "done"
            };
            let _ = run_json_cmd(
                Command::new(&srx_bin)
                    .args(["plan", "status", "t-soak-live", status_str, "--state-dir"])
                    .arg(&state_dir)
                    .arg("--json"),
                "srx plan status",
            )?;
        }
        let audit_val = run_json_cmd(
            Command::new(&srx_bin)
                .args(["audit", "verify", "--state-dir"])
                .arg(&state_dir)
                .arg("--json"),
            "srx audit verify",
        )?;
        let audit_chain_ok = json_get_bool(&audit_val, "ok").unwrap_or(false);
        let status_val = run_json_cmd(
            Command::new(&srx_bin)
                .args(["daemon", "status", "--state-dir"])
                .arg(&state_dir)
                .arg("--json"),
            "srx daemon status",
        )?;
        let audit_chain_rows = json_get_obj(&status_val, "status")
            .and_then(|s| json_get_u64(s, "audit_rows"))
            .or_else(|| json_get_u64(&audit_val, "verified"))
            .unwrap_or(0);

        // 2-4. srx-pty VT/OSC, srx-agent prompt/compaction/policy/secret-scrub, and srx-collab
        // CRDT/COB/SQLite/audit-chain soak requests to the long-lived processes.
        let mut surface_ops = [0u64; 3];
        let mut surface_rss_kib = [0u64; 3];
        let mut surface_open_fds = [None; 3];
        for (idx, surface) in surfaces.iter_mut().enumerate() {
            let reply = surface.request(cfg.ops_per_cycle)?;
            surface_ops[idx] = json_get_u64(&reply, "ops").unwrap_or(0);
            let pid = surface.pid();
            surface_rss_kib[idx] =
                require_rss_sample(probe_process_rss_kib(pid), surface.name, cycle, pid)?;
            surface_open_fds[idx] = probe_process_open_fds(pid);
        }
        let [pty_ops, agent_ops, collab_ops] = surface_ops;

        let rss_kib =
            require_rss_sample(probe_process_rss_kib(daemon_pid), "srxd", cycle, daemon_pid)?;
        let open_fds = probe_process_open_fds(daemon_pid);

        samples.push(SoakCycleSample {
            cycle,
            elapsed_secs: started.elapsed().as_secs(),
            rss_kib,
            open_fds,
            audit_chain_rows,
            audit_chain_ok,
            daemon_ops: 3,
            pty_ops,
            agent_ops,
            collab_ops,
            surface_rss_kib,
            surface_open_fds,
        });

        cycle = cycle.saturating_add(1);
        if cfg.sample_interval_secs > 0
            && (cycle < cfg.cycles || started.elapsed().as_secs() < cfg.duration_secs)
        {
            thread::sleep(Duration::from_secs(cfg.sample_interval_secs));
        }
    }

    for surface in surfaces {
        surface.finish()?;
    }

    let mut report = evaluate_soak_samples(cfg.mode, &samples, &cfg.budget);
    report.profile = Some(if cfg.release { "release" } else { "debug" });
    Ok(report)
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Formats a [`SoakReport`] as compact JSON parseable by `crate::bench::parse_json`.
pub fn format_soak_report_json(r: &SoakReport) -> String {
    let fd_slope = match r.fd_slope_per_cycle {
        Some(v) => format!("{v:.4}"),
        None => "null".to_owned(),
    };
    let max_fds = match r.max_open_fds {
        Some(v) => v.to_string(),
        None => "null".to_owned(),
    };
    let failures: Vec<String> = r.failures.iter().map(|f| json_escape(f)).collect();
    let opt_f64 = |v: Option<f64>| v.map_or_else(|| "null".to_owned(), |x| format!("{x:.4}"));
    let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |x| x.to_string());
    let surfaces: Vec<String> = r
        .surfaces
        .iter()
        .map(|s| {
            format!(
                "{{\"name\":{},\"rss_slope_kib_per_cycle\":{:.4},\"peak_rss_mib\":{:.2},\"fd_slope_per_cycle\":{},\"max_open_fds\":{}}}",
                json_escape(s.name),
                s.rss_slope_kib_per_cycle,
                s.peak_rss_mib,
                opt_f64(s.fd_slope_per_cycle),
                opt_u64(s.max_open_fds)
            )
        })
        .collect();
    format!(
        "{{\"schema\":\"sharbh.soak/v1\",\"mode\":{},\"samples\":{},\"rss_slope_kib_per_cycle\":{:.4},\"rss_slope_mib_per_1000_cycles\":{:.4},\"fd_slope_per_cycle\":{fd_slope},\"peak_rss_mib\":{:.2},\"max_open_fds\":{max_fds},\"final_audit_rows\":{},\"all_audit_chains_valid\":{},\"daemon_ops\":{},\"pty_ops\":{},\"agent_ops\":{},\"collab_ops\":{},\"passed\":{},\"failures\":[{}],\"profile\":{},\"surfaces\":[{}]}}",
        json_escape(r.mode.as_str()),
        r.samples,
        r.rss_slope_kib_per_cycle,
        r.rss_slope_mib_per_1000_cycles,
        r.peak_rss_mib,
        r.final_audit_rows,
        r.all_audit_chains_valid,
        r.daemon_ops,
        r.pty_ops,
        r.agent_ops,
        r.collab_ops,
        r.passed,
        failures.join(","),
        r.profile.map_or_else(|| "null".to_owned(), json_escape),
        surfaces.join(","),
    )
}

#[cfg(test)]
mod profile_and_probe_tests {
    use super::{require_rss_sample, soak_target_root, target_bin};
    use std::path::Path;

    #[test]
    fn failed_rss_probe_stops_the_soak() {
        assert_eq!(require_rss_sample(Some(42_168), "srxd", 3, 77), Ok(42_168));
        let Err(err) = require_rss_sample(None, "srx-pty", 3, 77) else {
            panic!("a failed probe must stop the soak");
        };
        assert!(
            err.contains("srx-pty") && err.contains("cycle 3") && err.contains("pid 77"),
            "{err}"
        );
    }

    #[test]
    fn target_root_honors_cargo_target_dir() {
        let root = Path::new("/r");
        assert_eq!(soak_target_root(root, None), root.join("target"));
        assert_eq!(soak_target_root(root, Some("".into())), root.join("target"));
        assert_eq!(
            soak_target_root(root, Some("/abs/t".into())),
            Path::new("/abs/t")
        );
        assert_eq!(
            soak_target_root(root, Some("rel/t".into())),
            root.join("rel/t")
        );
    }

    #[test]
    fn target_bin_follows_the_profile() {
        let root = Path::new("/r/target");
        let exe = |n: &str| {
            if cfg!(windows) {
                format!("{n}.exe")
            } else {
                n.to_owned()
            }
        };
        assert_eq!(
            target_bin(root, "srxd", false, true),
            root.join("release").join(exe("srxd"))
        );
        assert_eq!(
            target_bin(root, "srxd", false, false),
            root.join("debug").join(exe("srxd"))
        );
        assert_eq!(
            target_bin(root, "collab_soak", true, true),
            root.join("release/examples").join(exe("collab_soak"))
        );
    }
}

#[cfg(test)]
mod bounded_subprocess_tests {
    use super::{drain_bounded_stream, write_atomic_nofollow};
    use std::fs;

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"{}"), 2);
        assert_eq!(exact, b"{}");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"{\"ok\":true}"), 4);
        assert_eq!(capped, b"{\"ok");
        assert!(trunc_over);
    }

    #[test]
    fn write_atomic_nofollow_writes_report_and_rejects_symlinks() {
        let base = std::env::temp_dir().join(format!("srx-soak-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let report = base.join("nested/report.json");
        write_atomic_nofollow(&report, b"{\"passed\":true}\n")
            .unwrap_or_else(|e| panic!("write failed: {e}"));
        let got = fs::read_to_string(&report).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(got, "{\"passed\":true}\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sentinel = base.join("sentinel.json");
            fs::write(&sentinel, "original").unwrap_or_else(|e| panic!("write sentinel: {e}"));
            let link = base.join("nested/link.json");
            symlink(&sentinel, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            let err = write_atomic_nofollow(&link, b"tampered")
                .err()
                .unwrap_or_else(|| panic!("expected symlink rejection"));
            assert!(err.contains("symlink"));
            let after = fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read: {e}"));
            assert_eq!(after, "original");
        }
        let _ = fs::remove_dir_all(&base);
    }
}
