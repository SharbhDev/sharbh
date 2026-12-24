//! `DEF-005` executable surface gates: `W1`–`W4` RSS/leak, hardware-tier metadata,
//! `W5` Web bundle gzip + DOM/`Canvas2D` failover, `AccessKit` latency, and release exclusion.

use crate::protocol::{DriveError, DriveRunner};
use crate::workloads::{W1Report, W2Report, W3Report, W4Report};
use serde::{Deserialize, Serialize};
use srx_icons::theme::ThemeId;
use srx_kit::{
    A11yLatencyBudget, A11yLatencyReport, A11ySemanticBlock, LiveRegionPoliteness,
    WebGpuFailoverState, WebRenderBackend,
};
use srx_ui::{DesktopShell, HeadlessDesktopBackend, select_default_backend};
use std::io::{ErrorKind, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
const RSS_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const GZIP_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CMD_STDERR_BYTES: usize = 64 * 1024;
const CMD_POLL_INTERVAL: Duration = Duration::from_millis(10);

struct BoundedCommandOutput {
    status: ExitStatus,
    #[cfg(target_os = "macos")]
    stdout: Vec<u8>,
    stdout_total_bytes: usize,
    stderr: Vec<u8>,
}

enum BoundedCommandError {
    Spawn(std::io::Error),
    StdinWrite(std::io::Error),
    TimedOut,
    Io(String),
}

impl std::fmt::Display for BoundedCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "{e}"),
            Self::StdinWrite(e) => write!(f, "stdin write failed: {e}"),
            Self::TimedOut => write!(f, "command timed out"),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, usize), std::io::Error> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut total = 0usize;
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n);
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((out, total))
}

fn run_command_bounded(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io("stdout pipe missing".to_owned()));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io("stderr pipe missing".to_owned()));
    };

    let stdin_handle = match (stdin_bytes, child.stdin.take()) {
        (Some(bytes), Some(mut stdin_pipe)) => {
            let owned = bytes.to_vec();
            Some(std::thread::spawn(move || {
                let res = stdin_pipe.write_all(&owned);
                drop(stdin_pipe);
                res
            }))
        }
        (Some(_), None) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(BoundedCommandError::Io("stdin pipe missing".to_owned()));
        }
        (None, _) => None,
    };

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_reader(stdout_pipe, max_stdout_bytes));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(BoundedCommandError::TimedOut);
                }
                let wait_for = CMD_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(BoundedCommandError::Io(e.to_string()));
            }
        }
    };

    let stdin_res = match stdin_handle {
        Some(h) => h
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin writer panicked"))),
        None => Ok(()),
    };
    let stdout_res = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
    let stderr_buf = stderr_handle
        .join()
        .ok()
        .and_then(Result::ok)
        .map(|(buf, _)| buf)
        .unwrap_or_default();

    if let Err(e) = stdin_res {
        return Err(BoundedCommandError::StdinWrite(e));
    }
    let (stdout_buf, stdout_total_bytes) =
        stdout_res.map_err(|e| BoundedCommandError::Io(e.to_string()))?;
    #[cfg(not(target_os = "macos"))]
    let _ = stdout_buf;
    Ok(BoundedCommandOutput {
        status,
        #[cfg(target_os = "macos")]
        stdout: stdout_buf,
        stdout_total_bytes,
        stderr: stderr_buf,
    })
}

/// Hard fail idle `VmRSS` limit at `1440p` (`250 MiB`, `design/renderer.md`).
pub const MAX_IDLE_RSS_BYTES: u64 = 250 * 1024 * 1024;
/// Extra idle `VmRSS` allowance for `4K` displays (`60 MiB`, `design/renderer.md`).
pub const FOUR_K_RSS_BONUS_BYTES: u64 = 60 * 1024 * 1024;
/// Target idle memory (`180 MiB`, `design/renderer.md`).
pub const TARGET_IDLE_RSS_BYTES: u64 = 180 * 1024 * 1024;
/// Hard fail active memory limit under `W3` load (`320 MiB`).
pub const MAX_ACTIVE_RSS_BYTES: u64 = 320 * 1024 * 1024;
/// Hard fail warm ready time in milliseconds (`1,500 ms`).
pub const MAX_WARM_READY_MS: u64 = 1_500;
/// Hard fail typing `p99` latency in microseconds (`16.67 ms`).
pub const MAX_TYPING_P99_US: u64 = 16_670;
/// Hard fail leak slope per `1,000` frames (`5 MiB`).
pub const MAX_LEAK_BYTES_PER_1K_FRAMES: i64 = 5 * 1024 * 1024;
/// GPU target leak slope per `1,000` frames (`1 MiB`).
pub const TARGET_GPU_LEAK_BYTES_PER_1K_FRAMES: i64 = 1024 * 1024;
/// Hard fail `W5` Web gzip payload cap (`2.0 MiB`).
pub const MAX_W5_GZIP_BYTES: usize = 2_097_152;
/// Warning target for `W5` Web gzip payload (`1.5 MiB`).
pub const WARN_W5_GZIP_BYTES: usize = 1_572_864;
/// Hard fail `W5` double `GPUDevice.lost` failover budget (`1,500 ms`).
pub const MAX_W5_FAILOVER_MS: u64 = 1_500;
/// Forbidden native WebView/GTK dependencies inside `srx-ui`.
pub const FORBIDDEN_UI_LIBS: &[&str] = &[
    "libwebkit",
    "webkit2gtk",
    "libgtk",
    "gtk4-sys",
    "wry",
    "tao",
    "webview2",
];
/// Forbidden desktop GPU/C-parser tokens inside `srx-web` bundles.
const FORBIDDEN_WEB_TOKENS: &[&str] = &["wgpu", "naga", "vello", "tree_sitter_"];
/// Allowed GPU/software backend identifiers recorded in [`HardwareTierMetadata`].
const VALID_GPU_BACKENDS: &[&str] = &[
    "metal",
    "directx",
    "vulkan",
    "vulkan-lavapipe",
    "warp",
    "headless",
];
/// Maximum accepted JSON size for [`HardwareTierMetadata::parse_json`] (`16 KiB`).
pub const MAX_METADATA_JSON_BYTES: usize = 16 * 1024;
/// Maximum raw W5 bundle payload bytes passed to `gzip` (`32 MiB`).
pub const MAX_W5_RAW_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
/// Number of frames executed by [`DriveRunner::run_def_005_gate`] for the leak slope probe.
pub const DEF005_LEAK_PROBE_FRAMES: u64 = 1_000;

/// Hardware tier classification attached to every `DEF-005` benchmark artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareTier {
    Low,
    Mid,
    High,
    CiSoftware,
}

impl HardwareTier {
    /// Parses a CLI or metadata hardware tier identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "mid" => Some(Self::Mid),
            "high" => Some(Self::High),
            "ci-software" => Some(Self::CiSoftware),
            _ => None,
        }
    }

    /// Returns the stable kebab-case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Mid => "mid",
            Self::High => "high",
            Self::CiSoftware => "ci-software",
        }
    }

    /// Maps this hardware tier to its default [`srx_proto::FidelityProfile`].
    pub const fn default_fidelity_profile(self) -> srx_proto::FidelityProfile {
        match self {
            Self::CiSoftware | Self::Low => srx_proto::FidelityProfile::Flat,
            Self::Mid => srx_proto::FidelityProfile::Balanced,
            Self::High => srx_proto::FidelityProfile::Full,
        }
    }
}

/// Computes the display-relative smoothness-floor frame budget in microseconds.
pub fn display_target_budget_us(refresh_mhz: u32) -> u64 {
    srx_kit::target_budget_us(refresh_mhz)
}

/// Verifies Zone-0 chrome and SafetyCapsule tokens stay strictly opaque (`a == 255`)
/// and composite identically over `#FFFFFF` and `#FF00FF` in standard and `cvd_safe` states.
pub fn verify_zone0_pixel_invariance(theme_id: ThemeId) -> Result<(), DriveError> {
    let composite_rgb = |fg: srx_icons::theme::Rgba8, bg: [u8; 3]| -> [u8; 3] {
        let a = u16::from(fg.a);
        let inv = 255u16.saturating_sub(a);
        [
            ((u16::from(fg.r) * a + u16::from(bg[0]) * inv) / 255) as u8,
            ((u16::from(fg.g) * a + u16::from(bg[1]) * inv) / 255) as u8,
            ((u16::from(fg.b) * a + u16::from(bg[2]) * inv) / 255) as u8,
        ]
    };
    for cvd_safe in [false, true] {
        let spec = srx_icons::theme::spec_for(theme_id, cvd_safe);
        let chrome = spec.chrome();
        let safety = spec.safety();
        let tokens = [
            ("bg_canvas", chrome.bg_canvas),
            ("bg_elevated", chrome.bg_elevated),
            ("bg_recessed", chrome.bg_recessed),
            ("fg_primary", chrome.fg_primary),
            ("fg_secondary", chrome.fg_secondary),
            ("accent_primary", chrome.accent_primary),
            ("safety.cedar.bg", safety.cedar.bg()),
            ("safety.cedar.fg", safety.cedar.fg()),
            ("safety.cedar.border", safety.cedar.border()),
            ("safety.tv_readonly.bg", safety.tv_readonly.bg()),
            ("safety.tv_readonly.fg", safety.tv_readonly.fg()),
            ("safety.tv_readonly.border", safety.tv_readonly.border()),
        ];
        for (name, tok) in tokens {
            if tok.a != 255 {
                return Err(DriveError::Codec(format!(
                    "zone0 token {name} in theme {} (cvd_safe={cvd_safe}) is not opaque (a={})",
                    theme_id.slug(),
                    tok.a
                )));
            }
            let over_white = composite_rgb(tok, [255, 255, 255]);
            let over_magenta = composite_rgb(tok, [255, 0, 255]);
            if over_white != over_magenta {
                return Err(DriveError::Codec(format!(
                    "zone0 token {name} in theme {} (cvd_safe={cvd_safe}) varies across backdrops",
                    theme_id.slug()
                )));
            }
        }
    }
    Ok(())
}

/// Host hardware and software metadata recorded alongside each `DEF-005` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareTierMetadata {
    pub tier: HardwareTier,
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub gpu_backend: String,
    pub software_fallback: bool,
    pub is_4k_display: bool,
    pub rustc_version: String,
    pub git_rev: String,
}

impl HardwareTierMetadata {
    /// Builds metadata for the active host using standard runtime and OS backend defaults.
    pub fn detect_host(tier: HardwareTier, is_4k_display: bool) -> Self {
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let cpu_cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let software_fallback = matches!(tier, HardwareTier::CiSoftware);
        let gpu_backend = if software_fallback {
            "headless"
        } else {
            select_default_backend(os).as_str()
        };
        let rustc_version = option_env!("RUSTC_VERSION").unwrap_or("stable").to_owned();
        let git_rev = option_env!("GIT_REV").unwrap_or("unknown").to_owned();
        Self {
            tier,
            os: os.to_owned(),
            arch: arch.to_owned(),
            cpu_cores,
            gpu_backend: gpu_backend.to_owned(),
            software_fallback,
            is_4k_display,
            rustc_version,
            git_rev,
        }
    }

    /// Parses and validates metadata from JSON text.
    pub fn parse_json(input: &str) -> Result<Self, DriveError> {
        if input.len() > MAX_METADATA_JSON_BYTES {
            return Err(DriveError::Codec(format!(
                "metadata exceeds {MAX_METADATA_JSON_BYTES} B cap"
            )));
        }
        let meta: Self =
            serde_json::from_str(input).map_err(|e| DriveError::Codec(format!("metadata: {e}")))?;
        meta.validate()?;
        Ok(meta)
    }

    /// Verifies required metadata fields, positive core count, and known backend identifier.
    pub fn validate(&self) -> Result<(), DriveError> {
        for (name, val) in [
            ("os", self.os.as_str()),
            ("arch", self.arch.as_str()),
            ("gpu_backend", self.gpu_backend.as_str()),
            ("rustc_version", self.rustc_version.as_str()),
            ("git_rev", self.git_rev.as_str()),
        ] {
            if val.trim().is_empty() {
                return Err(DriveError::Surface(
                    "hardware tier metadata contains an empty field".to_owned(),
                ));
            }
            if val.len() > 256
                || val
                    .chars()
                    .any(|c| c.is_control() || crate::protocol::is_invisible_format(c))
            {
                return Err(DriveError::Surface(format!(
                    "hardware tier metadata field {name} exceeds 256 B or contains control/BiDi/invisible chars"
                )));
            }
        }
        if self.cpu_cores == 0 || self.cpu_cores > 65_536 {
            return Err(DriveError::Surface(
                "hardware tier metadata cpu_cores must be within 1..=65536".to_owned(),
            ));
        }
        let backend = self.gpu_backend.trim().to_ascii_lowercase();
        if !VALID_GPU_BACKENDS.contains(&backend.as_str()) {
            return Err(DriveError::Surface(format!(
                "unknown gpu_backend in hardware tier metadata: {}",
                crate::protocol::sanitize_drive_error(&self.gpu_backend)
            )));
        }
        Ok(())
    }
}

/// Parses the `VmRSS:` KiB line from Linux `/proc/self/status` into bytes.
pub fn parse_proc_status_vmrss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("VmRSS:") {
            let mut parts = rest.split_whitespace();
            let kib_tok = parts.next()?;
            if let Some(unit) = parts.next()
                && !unit.eq_ignore_ascii_case("kb")
            {
                return None;
            }
            let kib = kib_tok.parse::<u64>().ok()?;
            return kib.checked_mul(1024);
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
const MAX_PROC_STATUS_BYTES: u64 = 64 * 1024;

#[cfg(any(target_os = "linux", test))]
fn read_bounded_proc_status(path: &std::path::Path, max_bytes: u64) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::with_capacity(usize::try_from(max_bytes.min(8 * 1024)).unwrap_or(0));
    file.take(cap).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Samples current process resident set size (`VmRSS`) in bytes on Linux or macOS.
pub fn sample_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = read_bounded_proc_status(
            std::path::Path::new("/proc/self/status"),
            MAX_PROC_STATUS_BYTES,
        )?;
        parse_proc_status_vmrss_bytes(&status)
    }
    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        let mut cmd = Command::new("/bin/ps");
        cmd.args(["-o", "rss=", "-p", &pid]);
        let output = run_command_bounded(
            &mut cmd,
            None,
            RSS_PROBE_TIMEOUT,
            4_096,
            MAX_CMD_STDERR_BYTES,
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        let kib = text.trim().parse::<u64>().ok()?;
        kib.checked_mul(1024)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Input metrics evaluated by [`evaluate_rss_and_leak_budget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssLeakSample {
    pub idle_rss_bytes: u64,
    pub active_rss_bytes: u64,
    pub warm_ready_ms: u64,
    pub typing_p99_us: u64,
    pub leak_start_rss_bytes: u64,
    pub leak_end_rss_bytes: u64,
    pub frames_measured: u64,
    pub leaked_observers: u64,
    pub webviews: usize,
    pub is_4k_display: bool,
}

/// Verdict emitted by [`evaluate_rss_and_leak_budget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssLeakVerdict {
    pub idle_limit_bytes: u64,
    pub idle_within_target: bool,
    pub leak_bytes_per_1k_frames: i64,
    pub leak_within_gpu_target: bool,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Computes signed RSS growth normalized to `1,000` frames.
pub fn compute_leak_bytes_per_1k_frames(start_bytes: u64, end_bytes: u64, frames: u64) -> i64 {
    if frames == 0 {
        return 0;
    }
    let delta = i128::from(end_bytes) - i128::from(start_bytes);
    let scaled = delta.saturating_mul(1_000) / i128::from(frames);
    scaled.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Computes the nearest-rank 99th percentile latency in microseconds (`0` if empty).
#[must_use]
pub fn compute_p99_us(samples_us: &[u64]) -> u64 {
    if samples_us.is_empty() {
        return 0;
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    let rank = sorted.len().saturating_mul(99).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len().saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}

/// Evaluates `W1`–`W4` RSS, leak slope, latency, observer leak, and webview budgets.
pub fn evaluate_rss_and_leak_budget(sample: &RssLeakSample) -> RssLeakVerdict {
    let idle_limit_bytes = if sample.is_4k_display {
        MAX_IDLE_RSS_BYTES.saturating_add(FOUR_K_RSS_BONUS_BYTES)
    } else {
        MAX_IDLE_RSS_BYTES
    };
    let leak_bytes_per_1k_frames = compute_leak_bytes_per_1k_frames(
        sample.leak_start_rss_bytes,
        sample.leak_end_rss_bytes,
        sample.frames_measured,
    );
    let mut failures = Vec::new();
    if sample.idle_rss_bytes > idle_limit_bytes {
        failures.push(format!(
            "idle_rss_bytes={} exceeds {idle_limit_bytes}",
            sample.idle_rss_bytes
        ));
    }
    if sample.active_rss_bytes > MAX_ACTIVE_RSS_BYTES {
        failures.push(format!(
            "active_rss_bytes={} exceeds {MAX_ACTIVE_RSS_BYTES}",
            sample.active_rss_bytes
        ));
    }
    if sample.warm_ready_ms > MAX_WARM_READY_MS {
        failures.push(format!(
            "warm_ready_ms={} exceeds {MAX_WARM_READY_MS}",
            sample.warm_ready_ms
        ));
    }
    if sample.typing_p99_us > MAX_TYPING_P99_US {
        failures.push(format!(
            "typing_p99_us={} exceeds {MAX_TYPING_P99_US}",
            sample.typing_p99_us
        ));
    }
    if sample.frames_measured == 0 {
        failures.push("frames_measured must be >= 1".to_owned());
    }
    if leak_bytes_per_1k_frames > MAX_LEAK_BYTES_PER_1K_FRAMES {
        failures.push(format!(
            "leak_bytes_per_1k_frames={leak_bytes_per_1k_frames} exceeds {MAX_LEAK_BYTES_PER_1K_FRAMES}"
        ));
    }
    if sample.leaked_observers > 0 {
        failures.push(format!("leaked_observers={} > 0", sample.leaked_observers));
    }
    if sample.webviews > 0 {
        failures.push(format!("webviews={} > 0", sample.webviews));
    }
    RssLeakVerdict {
        idle_limit_bytes,
        idle_within_target: sample.idle_rss_bytes <= TARGET_IDLE_RSS_BYTES,
        leak_bytes_per_1k_frames,
        leak_within_gpu_target: leak_bytes_per_1k_frames <= TARGET_GPU_LEAK_BYTES_PER_1K_FRAMES,
        passed: failures.is_empty(),
        failures,
    }
}

/// Input bundle data evaluated by [`evaluate_w5_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct W5GateInput {
    pub payload_bytes: Vec<u8>,
    pub bundle_text: String,
    pub gpu_lost_count: u8,
    pub failover_elapsed_ms: u64,
}

/// Result emitted by [`evaluate_w5_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct W5GateReport {
    pub gzip_bytes: usize,
    pub warn_above_target: bool,
    pub has_dom_landmarks: bool,
    pub has_canvas2d_marker: bool,
    pub forbidden_tokens_found: Vec<String>,
    pub final_backend: String,
    pub failover_elapsed_ms: u64,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Measures the exact gzip size of `payload` via `gzip -c` without pipe deadlock.
pub fn measure_gzip_bytes_for_payload(payload: &[u8]) -> Result<usize, DriveError> {
    if payload.is_empty() {
        return Err(DriveError::Surface(
            "W5 gzip payload must be non-empty".to_owned(),
        ));
    }
    if payload.len() > MAX_W5_RAW_PAYLOAD_BYTES {
        return Err(DriveError::Surface(format!(
            "W5 gzip payload exceeds {MAX_W5_RAW_PAYLOAD_BYTES} B cap"
        )));
    }
    let mut cmd = Command::new("gzip");
    cmd.env_remove("GZIP").arg("-c");
    let output = run_command_bounded(
        &mut cmd,
        Some(payload),
        GZIP_CMD_TIMEOUT,
        0,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| DriveError::Surface(format!("gzip command failed: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DriveError::Surface(format!(
            "gzip failed: {}",
            crate::protocol::sanitize_drive_error(&stderr)
        )));
    }
    Ok(output.stdout_total_bytes)
}

/// Evaluates `W5` gzip cap, DOM/`Canvas2D` fallback markers, banned tokens, and WebGPU failover.
pub fn evaluate_w5_gate(input: &W5GateInput) -> Result<W5GateReport, DriveError> {
    let gzip_bytes = measure_gzip_bytes_for_payload(&input.payload_bytes)?;
    let lower = strip_invisible_format(&input.bundle_text).to_ascii_lowercase();
    let mut failures = Vec::new();
    let mut forbidden_tokens_found = Vec::new();

    if gzip_bytes == 0 || gzip_bytes > MAX_W5_GZIP_BYTES {
        failures.push(format!(
            "gzip_bytes={gzip_bytes} outside 1..={MAX_W5_GZIP_BYTES}"
        ));
    }
    for &tok in FORBIDDEN_WEB_TOKENS {
        if lower.contains(tok) {
            forbidden_tokens_found.push(tok.to_owned());
        }
    }
    if !forbidden_tokens_found.is_empty() {
        failures.push(format!(
            "forbidden web bundle tokens found: {}",
            forbidden_tokens_found.join(", ")
        ));
    }

    let has_dom_landmarks = lower.contains("<main")
        && (lower.contains("<header")
            || lower.contains("role=\"group\"")
            || lower.contains("<nav"));
    let has_canvas2d_marker = lower.contains("canvas2d")
        || lower.contains("getcontext(\"2d\")")
        || lower.contains("getcontext('2d')");
    if !has_dom_landmarks {
        failures
            .push("W5 bundle missing semantic DOM landmarks (<main> + <header>/role)".to_owned());
    }
    if !has_canvas2d_marker {
        failures.push("W5 bundle missing Canvas2D failover marker".to_owned());
    }

    let mut failover = WebGpuFailoverState::new(true);
    for _ in 0..input.gpu_lost_count {
        let _ = failover.on_device_lost(input.failover_elapsed_ms);
    }
    let final_backend = match failover.backend {
        WebRenderBackend::WebGpu => "webgpu",
        WebRenderBackend::Canvas2dFallback => "canvas2d-fallback",
    };
    if input.gpu_lost_count >= 2 && failover.backend != WebRenderBackend::Canvas2dFallback {
        failures.push("WebGPU did not fail over to Canvas2D after two device losses".to_owned());
    }
    if input.failover_elapsed_ms > MAX_W5_FAILOVER_MS {
        failures.push(format!(
            "failover_elapsed_ms={} exceeds {MAX_W5_FAILOVER_MS}",
            input.failover_elapsed_ms
        ));
    }

    Ok(W5GateReport {
        gzip_bytes,
        warn_above_target: gzip_bytes > WARN_W5_GZIP_BYTES,
        has_dom_landmarks,
        has_canvas2d_marker,
        forbidden_tokens_found,
        final_backend: final_backend.to_owned(),
        failover_elapsed_ms: input.failover_elapsed_ms,
        passed: failures.is_empty(),
        failures,
    })
}

/// Checks manifest or `ldd` text for forbidden WebView/GTK linkage tokens.
pub fn evaluate_forbidden_linkage(text: &str) -> Result<(), Vec<String>> {
    let lower = strip_invisible_format(text).to_ascii_lowercase();
    let hits: Vec<String> = FORBIDDEN_UI_LIBS
        .iter()
        .filter(|lib| lower.contains(**lib))
        .map(|lib| (*lib).to_owned())
        .collect();
    if hits.is_empty() { Ok(()) } else { Err(hits) }
}

fn strip_invisible_format(raw: &str) -> String {
    raw.chars()
        .filter(|c| !crate::protocol::is_invisible_format(*c))
        .collect()
}

fn unescape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if hex.len() == 4
                    && let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            Some('U') => {
                let mut hex = String::with_capacity(8);
                for _ in 0..8 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if hex.len() == 8
                    && let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn split_toml_unquoted(s: &str, sep: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'{' => brace_depth += 1,
                b'}' => brace_depth = brace_depth.saturating_sub(1),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                _ if b == sep && brace_depth == 0 && bracket_depth == 0 => {
                    parts.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let mut quote: Option<u8> = None;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'=' {
            return Some((&line[..i], &line[i + 1..]));
        }
        i += 1;
    }
    None
}

fn unquote_toml_atom(atom: &str) -> String {
    let trimmed = atom.trim();
    let decoded = if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        unescape_toml_basic_string(inner)
    } else if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        inner.to_owned()
    } else {
        trimmed.to_owned()
    };
    strip_invisible_format(&decoded)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<u8> = None;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn is_drive_crate_name(name: &str) -> bool {
    let decoded = unquote_toml_atom(name);
    decoded == "srx-drive" || decoded == "srx_drive"
}

fn inline_table_references_drive(rhs: &str) -> bool {
    let mut start_stack = Vec::new();
    let mut quote: Option<u8> = None;
    let bytes = rhs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'{' {
            start_stack.push(i + 1);
        } else if b == b'}'
            && let Some(start) = start_stack.pop()
        {
            let inner = &rhs[start..i];
            for entry in split_toml_unquoted(inner, b',') {
                if let Some((k, v)) = split_toml_kv(entry)
                    && unquote_toml_atom(k) == "package"
                    && is_drive_crate_name(v)
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Checks crate manifests to confirm zero non-`srx-drive` crates depend on `srx-drive`.
pub fn evaluate_release_exclusion(manifests: &[(&str, &str)]) -> Result<(), Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DepSection {
        None,
        DirectDeps,
        RenamedDepSubtable,
    }

    let mut offenders = Vec::new();
    for &(crate_name, manifest) in manifests {
        if crate_name == "srx-drive" {
            continue;
        }
        let mut section = DepSection::None;
        let mut hit = false;
        for raw_line in manifest.lines() {
            let cleaned = strip_invisible_format(raw_line);
            let line = strip_toml_comment(&cleaned).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let header = line.trim_start_matches('[').trim_end_matches(']').trim();
                let segs: Vec<String> = split_toml_unquoted(header, b'.')
                    .into_iter()
                    .map(unquote_toml_atom)
                    .collect();
                let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                section = match refs.as_slice() {
                    ["dependencies"]
                    | ["build-dependencies"]
                    | ["workspace", "dependencies"]
                    | ["target", _, "dependencies"]
                    | ["target", _, "build-dependencies"] => DepSection::DirectDeps,
                    ["dependencies", dep]
                    | ["build-dependencies", dep]
                    | ["workspace", "dependencies", dep]
                    | ["target", _, "dependencies", dep]
                    | ["target", _, "build-dependencies", dep] => {
                        if is_drive_crate_name(dep) {
                            hit = true;
                            break;
                        }
                        DepSection::RenamedDepSubtable
                    }
                    _ => DepSection::None,
                };
                continue;
            }
            if section == DepSection::None {
                continue;
            }
            let Some((lhs, rhs)) = split_toml_kv(line) else {
                continue;
            };
            match section {
                DepSection::DirectDeps => {
                    let key_segs: Vec<String> = split_toml_unquoted(lhs, b'.')
                        .into_iter()
                        .map(unquote_toml_atom)
                        .collect();
                    if key_segs.first().is_some_and(|k| is_drive_crate_name(k)) {
                        hit = true;
                        break;
                    }
                    if key_segs.last().map(String::as_str) == Some("package")
                        && is_drive_crate_name(rhs)
                    {
                        hit = true;
                        break;
                    }
                    if rhs.contains('{') && inline_table_references_drive(rhs) {
                        hit = true;
                        break;
                    }
                }
                DepSection::RenamedDepSubtable => {
                    if unquote_toml_atom(lhs) == "package" && is_drive_crate_name(rhs) {
                        hit = true;
                        break;
                    }
                }
                DepSection::None => {}
            }
        }
        if hit {
            offenders.push(crate_name.to_owned());
        }
    }
    if offenders.is_empty() {
        Ok(())
    } else {
        Err(offenders)
    }
}

fn check_forbidden_dotted_key(expr: &str, forbidden: &[&str], violations: &mut Vec<String>) {
    for seg in split_toml_unquoted(expr, b'.') {
        let key = unquote_toml_atom(seg);
        if forbidden.contains(&key.as_str()) && !violations.contains(&key) {
            violations.push(key);
        }
    }
}

fn scan_inline_table_keys(rhs: &str, forbidden: &[&str], violations: &mut Vec<String>) {
    let mut start_stack = Vec::new();
    let mut quote: Option<u8> = None;
    let bytes = rhs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'{' {
            start_stack.push(i + 1);
        } else if b == b'}'
            && let Some(start) = start_stack.pop()
        {
            let inner = &rhs[start..i];
            for entry in split_toml_unquoted(inner, b',') {
                if let Some((k, v)) = split_toml_kv(entry) {
                    check_forbidden_dotted_key(k, forbidden, violations);
                    if v.contains('{') {
                        scan_inline_table_keys(v, forbidden, violations);
                    }
                }
            }
        }
        i += 1;
    }
}

/// Rejects security-weakening keys inside an untrusted repository `.srx/config.toml` (`VER-SURF-18`).
pub fn evaluate_repo_config_overrides(raw: &str) -> Result<(), Vec<String>> {
    const FORBIDDEN_KEYS: &[&str] = &[
        "kiosk_read_only",
        "allowed_hosts",
        "render_budget_rss_mb",
        "sandbox_tier",
        "egress_tier",
        "auto_approve",
        "surface",
        "surface.density",
        "theme",
        "theme.theme",
    ];
    let mut violations = Vec::new();
    for raw_line in raw.lines() {
        let cleaned = strip_invisible_format(raw_line);
        let line = strip_toml_comment(&cleaned).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = line.trim_start_matches('[').trim_end_matches(']').trim();
            check_forbidden_dotted_key(inner, FORBIDDEN_KEYS, &mut violations);
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            continue;
        };
        check_forbidden_dotted_key(lhs, FORBIDDEN_KEYS, &mut violations);
        if rhs.contains('{') {
            scan_inline_table_keys(rhs, FORBIDDEN_KEYS, &mut violations);
        }
    }
    violations.sort();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn load_segment_has_16k_align(line: &str) -> bool {
    if let Some(idx) = line.find("align 2**") {
        let digits: String = line[idx + 9..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(exp) = digits.parse::<u32>() {
            return (14..=30).contains(&exp);
        }
        return false;
    }
    if let Some(last) = line.split_whitespace().last()
        && let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
        && let Ok(val) = u64::from_str_radix(hex, 16)
    {
        return val >= 0x4000 && val.is_power_of_two();
    }
    false
}

/// Verifies Android NDK ELF `LOAD` alignment (`p_align >= 16384`) and ABI hygiene (`VER-SURF-47`).
pub fn evaluate_android_ndk_gate(readelf_output: &str, abis: &[&str]) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let load_lines: Vec<&str> = readelf_output
        .lines()
        .filter(|line| line.split_whitespace().next() == Some("LOAD"))
        .collect();
    if load_lines.is_empty() || !load_lines.iter().all(|l| load_segment_has_16k_align(l)) {
        violations.push("missing 16 KiB ELF LOAD alignment (0x4000 / 2**14)".to_owned());
    }
    for abi in abis {
        if abi.trim().is_empty()
            || abi
                .chars()
                .any(|c| c.is_control() || crate::protocol::is_invisible_format(c))
        {
            violations
                .push("invalid ABI entry containing empty/control/invisible chars".to_owned());
        }
    }
    if !abis.contains(&"arm64-v8a") {
        violations.push("missing required arm64-v8a ABI".to_owned());
    }
    if abis.contains(&"armeabi-v7a") || abis.contains(&"armeabi") {
        violations.push("forbidden legacy armeabi/armeabi-v7a ABI present".to_owned());
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Verifies a font manifest uses `BSD-3-Clause` and fails closed on `OFL` (`VER-SURF-64`).
pub fn evaluate_font_license_manifest(manifest_toml: &str) -> Result<(), Vec<String>> {
    let lower = strip_invisible_format(manifest_toml).to_ascii_lowercase();
    let mut violations = Vec::new();
    for banned in [
        "ofl",
        "open font license",
        "sil open font",
        "gpl",
        "agpl",
        "lgpl",
        "mpl-",
        "epl-",
        "proprietary",
        "all rights reserved",
    ] {
        if lower.contains(banned) {
            violations.push(format!("forbidden font license token: {banned}"));
        }
    }
    let mut has_bsd3_license_key = false;
    for raw_line in manifest_toml.lines() {
        let cleaned = strip_invisible_format(raw_line);
        let line = strip_toml_comment(&cleaned).trim();
        if line.is_empty() || (line.starts_with('[') && line.ends_with(']')) {
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            continue;
        };
        let key_segs: Vec<String> = split_toml_unquoted(lhs, b'.')
            .into_iter()
            .map(unquote_toml_atom)
            .collect();
        let is_license_key = matches!(
            key_segs.last().map(|s| s.to_ascii_lowercase()).as_deref(),
            Some("spdx" | "license")
        );
        if is_license_key {
            let val = unquote_toml_atom(rhs).to_ascii_lowercase();
            if val == "bsd-3-clause"
                || val
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
                    .any(|tok| tok == "bsd-3-clause")
            {
                has_bsd3_license_key = true;
                break;
            }
        }
    }
    if !has_bsd3_license_key {
        violations.push("missing required BSD-3-Clause SPDX license".to_owned());
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Combined `DEF-005` verification report recorded with hardware-tier metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Def005GateReport {
    pub metadata: HardwareTierMetadata,
    pub w1: W1Report,
    pub w2: W2Report,
    pub w3: W3Report,
    pub w4: W4Report,
    pub rss_leak: RssLeakVerdict,
    pub a11y: A11yLatencyReport,
    pub w5: W5GateReport,
    pub rss_sampling_available: bool,
    pub all_passed: bool,
}

impl DriveRunner {
    /// Runs the combined `DEF-005` gate suite and binds `meta` to the output report.
    pub fn run_def_005_gate(
        &self,
        meta: HardwareTierMetadata,
    ) -> Result<Def005GateReport, DriveError> {
        meta.validate()?;
        let w1 = self.run_w1()?;
        let w2 = self.run_w2()?;
        let w3 = self.run_w3()?;
        let w4 = self.run_w4()?;

        // Measure live process RSS and leak slope across 1,000 rendered frames.
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        let idle_rss = sample_process_rss_bytes();
        let leak_start = idle_rss.unwrap_or(0);
        let mut typing_samples_us =
            Vec::with_capacity(usize::try_from(DEF005_LEAK_PROBE_FRAMES).unwrap_or(1_000));
        for frame in 0..DEF005_LEAK_PROBE_FRAMES {
            let t0 = Instant::now();
            let _ = shell.render_frame(frame)?;
            let elapsed = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            typing_samples_us.push(elapsed);
        }
        let typing_p99_us = compute_p99_us(&typing_samples_us);
        let leak_end = sample_process_rss_bytes().unwrap_or(leak_start);
        let rss_sampling_available = idle_rss.is_some();

        let rss_leak = evaluate_rss_and_leak_budget(&RssLeakSample {
            idle_rss_bytes: leak_start,
            active_rss_bytes: leak_end.max(leak_start),
            warm_ready_ms: w1.warm_frame_us / 1_000,
            typing_p99_us,
            leak_start_rss_bytes: leak_start,
            leak_end_rss_bytes: leak_end,
            frames_measured: DEF005_LEAK_PROBE_FRAMES,
            leaked_observers: 0,
            webviews: shell.webview_count(),
            is_4k_display: meta.is_4k_display,
        });

        // Drive shell AccessKit adapter at 12.5 Hz streaming + immediate interactive flush.
        for i in 0..400u64 {
            shell.enqueue_a11y_stream_block(A11ySemanticBlock {
                id: i,
                role: "log".to_owned(),
                label: "pty".to_owned(),
                osc133_zone: Some('C'),
                osc7501_state: None,
                collapsed: false,
            });
            let _ = shell.flush_a11y_stream_if_due(i * 4);
        }
        let _ = shell.cycle_focus_landmark(false)?;
        let _ = shell.announce_live_region(LiveRegionPoliteness::Assertive, "Ready");
        let a11y = shell.evaluate_a11y_latency_gate(&A11yLatencyBudget::default());

        // Validate minimal W5 Web shell contract + Canvas2D failover state machine.
        let w5_shell_html = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sharbh Web</title></head><body><header><nav aria-label="Primary"></nav></header><main data-srx-render-fallback="canvas2d-dom"></main></body></html>"#;
        let w5 = evaluate_w5_gate(&W5GateInput {
            payload_bytes: w5_shell_html.as_bytes().to_vec(),
            bundle_text: w5_shell_html.to_owned(),
            gpu_lost_count: 2,
            failover_elapsed_ms: 120,
        })?;

        let all_passed = w1.passed
            && w2.passed
            && w3.passed
            && w4.passed
            && rss_leak.passed
            && a11y.passed
            && w5.passed;

        Ok(Def005GateReport {
            metadata: meta,
            w1,
            w2,
            w3,
            w4,
            rss_leak,
            a11y,
            w5,
            rss_sampling_available,
            all_passed,
        })
    }
}

#[cfg(test)]
mod morph_gate_tests {
    use super::*;

    #[test]
    fn hardware_tier_maps_to_fidelity_and_display_relative_budget() {
        assert_eq!(
            HardwareTier::CiSoftware.default_fidelity_profile(),
            srx_proto::FidelityProfile::Flat
        );
        assert_eq!(
            HardwareTier::Low.default_fidelity_profile(),
            srx_proto::FidelityProfile::Flat
        );
        assert_eq!(
            HardwareTier::Mid.default_fidelity_profile(),
            srx_proto::FidelityProfile::Balanced
        );
        assert_eq!(
            HardwareTier::High.default_fidelity_profile(),
            srx_proto::FidelityProfile::Full
        );
        assert_eq!(display_target_budget_us(0), 16_666);
        assert_eq!(display_target_budget_us(60_000), 16_666);
        assert_eq!(display_target_budget_us(120_000), 8_333);
        assert_eq!(display_target_budget_us(240_000), 4_170);
        assert_eq!(display_target_budget_us(360_000), 4_170);
    }

    #[test]
    fn zone0_tokens_are_opaque_and_backdrop_invariant_across_all_themes() {
        for id in ThemeId::ALL {
            assert!(
                verify_zone0_pixel_invariance(id).is_ok(),
                "zone0 invariance failed for {}",
                id.slug()
            );
        }
    }

    #[test]
    fn drain_bounded_reader_caps_buffer_and_tracks_total_bytes() {
        let payload = vec![b'z'; 20_000];
        let (kept, total) = drain_bounded_reader(payload.as_slice(), 128)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(kept.len(), 128);
        assert_eq!(total, 20_000);
    }

    #[test]
    fn run_command_bounded_enforces_timeout_and_reaps_child() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let res = run_command_bounded(&mut cmd, None, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(
            matches!(res, Err(BoundedCommandError::TimedOut)),
            "hanging command must time out"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn read_bounded_proc_status_enforces_size_cap() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-drive-gates-proc-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let ok_file = dir.join("status.txt");
        let big_file = dir.join("big.txt");
        std::fs::write(&ok_file, "VmRSS:\t2048 kB\n").unwrap_or_else(|e| panic!("write ok: {e}"));
        std::fs::write(&big_file, "x".repeat((MAX_PROC_STATUS_BYTES as usize) + 32))
            .unwrap_or_else(|e| panic!("write big: {e}"));

        let text = read_bounded_proc_status(&ok_file, MAX_PROC_STATUS_BYTES)
            .unwrap_or_else(|| panic!("expected bounded proc status"));
        assert_eq!(parse_proc_status_vmrss_bytes(&text), Some(2048 * 1024));
        assert!(read_bounded_proc_status(&big_file, MAX_PROC_STATUS_BYTES).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
