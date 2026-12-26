//! Safe pure-Rust host hardware, power, thermal, and remote-session probes (`#![forbid(unsafe_code)]`).
//!
//! Keeps `srx-sys` free of `wgpu` and unsafe FFI (`K-INV-15`). Unprobed OS APIs report
//! [`RawProbeStatus::Unsupported`] so callers fail closed.

#[cfg(target_os = "macos")]
const PROBE_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
#[cfg(target_os = "macos")]
const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
const PROBE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn drain_bounded_stdout<R: std::io::Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn run_cmd_stdout_bounded(
    bin: &str,
    args: &[&str],
    timeout: std::time::Duration,
    max_bytes: usize,
) -> Option<String> {
    let mut child = std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let reader = std::thread::spawn(move || drain_bounded_stdout(stdout_pipe, max_bytes));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                let wait_for = PROBE_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };
    let stdout = reader.join().ok()?;
    if !status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn run_macos_probe_stdout(bin: &str, args: &[&str]) -> Option<String> {
    run_cmd_stdout_bounded(bin, args, PROBE_CMD_TIMEOUT, MAX_PROBE_STDOUT_BYTES)
}

/// Per-signal probe availability status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawProbeStatus {
    Live,
    Degraded,
    Unsupported,
}

/// Host power delivery state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawPowerState {
    Ac,
    Battery,
    LowPower,
    Unknown,
}

/// Host thermal throttle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
    Unknown,
}

/// Host session locality classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawRemoteState {
    Local,
    Ssh,
    Rdp,
    VirtualDisplay,
    Unknown,
}

/// Host GPU adapter classification without unsafe FFI or GPU crate dependencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawGpuKind {
    Unknown,
    Hardware,
    Software,
    Virtual,
}

/// Pure-Rust snapshot of host hardware, power, thermal, accessibility, GPU, and environment probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawHostProbes {
    pub total_ram_bytes: Option<u64>,
    pub available_ram_bytes: Option<u64>,
    pub psi_some_avg10_bps: u16,
    pub cpu_cores: u32,
    pub memory_status: RawProbeStatus,
    pub power_state: RawPowerState,
    pub power_status: RawProbeStatus,
    pub thermal_state: RawThermalState,
    pub thermal_status: RawProbeStatus,
    pub remote_state: RawRemoteState,
    pub remote_status: RawProbeStatus,
    pub os_reduced_motion: bool,
    pub os_reduced_transparency: bool,
    pub accessibility_status: RawProbeStatus,
    pub gpu_kind: RawGpuKind,
    pub gpu_status: RawProbeStatus,
    pub term_dumb: bool,
    pub no_color: bool,
    pub has_display: bool,
}

/// Parses boolean output from macOS `defaults read` (`1`/`0`, `true`/`false`, `YES`/`NO`).
pub fn parse_macos_defaults_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Classifies a GPU probe from an optional adapter/chip brand string and forced-software env flag.
pub fn classify_gpu_probe(
    adapter_name: Option<&str>,
    force_software_env: bool,
) -> (RawGpuKind, RawProbeStatus) {
    if force_software_env {
        return (RawGpuKind::Software, RawProbeStatus::Live);
    }
    let Some(name) = adapter_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return (RawGpuKind::Unknown, RawProbeStatus::Unsupported);
    };
    if is_software_rasterizer_name(name) {
        (RawGpuKind::Software, RawProbeStatus::Live)
    } else if is_virtual_display_driver_name(name) {
        (RawGpuKind::Virtual, RawProbeStatus::Live)
    } else {
        (RawGpuKind::Hardware, RawProbeStatus::Live)
    }
}

/// Returns `true` when `name` matches a known software rasterizer adapter.
pub fn is_software_rasterizer_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "llvmpipe",
        "lavapipe",
        "lvp",
        "softpipe",
        "swiftshader",
        "microsoft basic render driver",
        "warp",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Returns `true` when `name` matches a known virtual streaming display driver.
pub fn is_virtual_display_driver_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "parsec virtual display",
        "iddsampledriver",
        "virtual display",
        "moonlight",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Classifies session locality from standard remote environment variables.
pub fn classify_remote_env(
    ssh_connection: Option<&str>,
    ssh_tty: Option<&str>,
    session_name: Option<&str>,
    display: Option<&str>,
    wayland_display: Option<&str>,
) -> RawRemoteState {
    if ssh_connection.is_some_and(|v| !v.is_empty()) || ssh_tty.is_some_and(|v| !v.is_empty()) {
        return RawRemoteState::Ssh;
    }
    if session_name.is_some_and(|v| v.to_ascii_uppercase().starts_with("RDP-")) {
        return RawRemoteState::Rdp;
    }
    let has_wayland = wayland_display.is_some_and(|v| !v.is_empty());
    if !has_wayland
        && let Some(disp) = display
        && !disp.is_empty()
        && !disp.starts_with(':')
        && !disp.starts_with('/')
    {
        return RawRemoteState::Ssh;
    }
    RawRemoteState::Local
}

/// Parses macOS `vm_stat` output into approximate available RAM bytes (`free + inactive + speculative + purgeable`).
pub fn parse_macos_vm_stat_available_bytes(raw: &str) -> Option<u64> {
    let page_size = raw.lines().find_map(|line| {
        let marker = "page size of ";
        let start = line.find(marker)? + marker.len();
        let rest = &line[start..];
        let end = rest.find(" bytes")?;
        rest[..end].trim().parse::<u64>().ok().filter(|&n| n > 0)
    })?;
    let mut pages = 0u64;
    let mut matched = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        let is_reclaimable = trimmed.starts_with("Pages free:")
            || trimmed.starts_with("Pages inactive:")
            || trimmed.starts_with("Pages speculative:")
            || trimmed.starts_with("Pages purgeable:");
        if !is_reclaimable {
            continue;
        }
        if let Some((_, val)) = trimmed.split_once(':')
            && let Ok(n) = val.trim().trim_end_matches('.').parse::<u64>()
        {
            pages = pages.saturating_add(n);
            matched = true;
        }
    }
    matched.then(|| pages.saturating_mul(page_size))
}

/// Parses macOS `pmset -g batt` and optional `pmset -g` output into power delivery state.
pub fn parse_macos_pmset_power(
    batt_out: &str,
    settings_out: Option<&str>,
) -> (RawPowerState, RawProbeStatus) {
    if let Some(settings) = settings_out
        && settings.lines().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("lowpowermode")
                && lower
                    .split_whitespace()
                    .last()
                    .is_some_and(|tok| tok == "1")
        })
    {
        return (RawPowerState::LowPower, RawProbeStatus::Live);
    }
    if batt_out.contains("'AC Power'") {
        (RawPowerState::Ac, RawProbeStatus::Live)
    } else if batt_out.contains("'Battery Power'") {
        (RawPowerState::Battery, RawProbeStatus::Live)
    } else {
        (RawPowerState::Unknown, RawProbeStatus::Unsupported)
    }
}

/// Parses macOS `pmset -g therm` output into thermal throttle state.
pub fn parse_macos_pmset_thermal(raw: &str) -> (RawThermalState, RawProbeStatus) {
    let pct = raw.lines().find_map(|line| {
        let idx = line.find("CPU_Speed_Limit")?;
        let (_, rhs) = line[idx..].split_once('=')?;
        let token = rhs.split_whitespace().next()?;
        token.parse::<u32>().ok()
    });
    match pct {
        Some(p) if p >= 100 => (RawThermalState::Nominal, RawProbeStatus::Live),
        Some(p) if p >= 80 => (RawThermalState::Fair, RawProbeStatus::Live),
        Some(p) if p >= 50 => (RawThermalState::Serious, RawProbeStatus::Live),
        Some(_) => (RawThermalState::Critical, RawProbeStatus::Live),
        None => (RawThermalState::Unknown, RawProbeStatus::Unsupported),
    }
}

/// Parses Linux `/proc/self/status` `VmRSS: <N> kB` into bytes.
pub fn parse_proc_status_vm_rss_bytes(status_text: &str) -> Option<u64> {
    status_text.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        let token = rest.split_whitespace().next()?;
        token.parse::<u64>().ok()?.checked_mul(1_024)
    })
}

/// Parses macOS `ps -o rss= -p <pid>` integer KiB output into bytes.
pub fn parse_ps_rss_kib_bytes(stdout: &str) -> Option<u64> {
    let token = stdout.split_whitespace().next()?;
    token.parse::<u64>().ok()?.checked_mul(1_024)
}

/// Parses Windows `tasklist /FI "PID eq <pid>" /FO CSV /NH` Mem Usage (KiB) into bytes.
pub fn parse_windows_tasklist_rss_bytes(stdout: &str) -> Option<u64> {
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && line.starts_with('"'))?;
    let mut fields: Vec<&str> = Vec::with_capacity(5);
    let mut rest = line;
    while !rest.is_empty() && fields.len() < 5 {
        let after_open = rest.strip_prefix('"')?;
        let close_idx = after_open.find('"')?;
        fields.push(&after_open[..close_idx]);
        let tail = &after_open[close_idx + 1..];
        rest = tail.strip_prefix(',').unwrap_or("");
    }
    let mem_field = *fields.get(4)?;
    let digits: String = mem_field.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(1_024)
}

/// Samples the resident set size (RSS) in bytes for `pid` without `unsafe`.
pub fn detect_pid_rss_bytes(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let path = format!("/proc/{pid}/status");
        let file = std::fs::File::open(path).ok()?;
        let mut buf = String::new();
        file.take(16_384).read_to_string(&mut buf).ok()?;
        parse_proc_status_vm_rss_bytes(&buf)
    }
    #[cfg(target_os = "macos")]
    {
        let pid_str = pid.to_string();
        let out = run_cmd_stdout_bounded(
            "/bin/ps",
            &["-o", "rss=", "-p", &pid_str],
            std::time::Duration::from_millis(500),
            256,
        )?;
        parse_ps_rss_kib_bytes(&out)
    }
    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let bin = format!(r"{sys_root}\System32\tasklist.exe");
        let filter = format!("PID eq {pid}");
        let out = run_cmd_stdout_bounded(
            &bin,
            &["/FI", &filter, "/FO", "CSV", "/NH"],
            std::time::Duration::from_millis(1_000),
            512,
        )?;
        parse_windows_tasklist_rss_bytes(&out)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Samples the current process resident set size (RSS) in bytes without `unsafe`.
pub fn detect_self_rss_bytes() -> Option<u64> {
    detect_pid_rss_bytes(std::process::id())
}

/// Parses Linux `/proc/self/smaps_rollup` `Pss: <N> kB` into KiB.
pub fn parse_proc_smaps_rollup_pss_kib(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("Pss:")?;
        let token = rest.split_whitespace().next()?;
        token.parse::<u64>().ok()
    })
}

/// Samples proportional set size (PSS) in KiB for `pid`, falling back to RSS KiB.
pub fn detect_pid_pss_kib(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let path = format!("/proc/{pid}/smaps_rollup");
        if let Ok(file) = std::fs::File::open(path) {
            let mut buf = String::new();
            if file.take(16_384).read_to_string(&mut buf).is_ok()
                && let Some(pss_kib) = parse_proc_smaps_rollup_pss_kib(&buf)
            {
                return Some(pss_kib);
            }
        }
        detect_pid_rss_bytes(pid).map(|b| b / 1_024)
    }
    #[cfg(not(target_os = "linux"))]
    {
        detect_pid_rss_bytes(pid).map(|b| b / 1_024)
    }
}

/// Samples the current process proportional set size (PSS) in KiB, falling back to RSS KiB.
pub fn detect_self_pss_kib() -> Option<u64> {
    detect_pid_pss_kib(std::process::id())
}

/// Samples available safe OS probes without `unsafe` or GPU crate dependencies.
/// Collects in-process host probes without spawning OS subprocesses for fast frame-0 startup.
pub fn detect_host_probes_fast() -> RawHostProbes {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let term_dumb = std::env::var("TERM").ok().as_deref() == Some("dumb");
    let no_color = std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
    let ssh_conn = std::env::var("SSH_CONNECTION").ok();
    let ssh_tty = std::env::var("SSH_TTY").ok();
    let session_name = std::env::var("SESSIONNAME").ok();
    let display = std::env::var("DISPLAY").ok();
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let remote_state = classify_remote_env(
        ssh_conn.as_deref(),
        ssh_tty.as_deref(),
        session_name.as_deref(),
        display.as_deref(),
        wayland_display.as_deref(),
    );
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let has_display = true;
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let has_display = display.as_deref().is_some_and(|v| !v.is_empty())
        || wayland_display.as_deref().is_some_and(|v| !v.is_empty());
    let gtk_no_anim = std::env::var("GTK_ENABLE_ANIMATIONS")
        .ok()
        .is_some_and(|v| v.trim() == "0");
    let force_sw = std::env::var("LIBGL_ALWAYS_SOFTWARE")
        .ok()
        .is_some_and(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"));
    let (gpu_kind, gpu_status) = if force_sw {
        (RawGpuKind::Software, RawProbeStatus::Live)
    } else {
        (RawGpuKind::Unknown, RawProbeStatus::Unsupported)
    };
    RawHostProbes {
        total_ram_bytes: None,
        available_ram_bytes: None,
        psi_some_avg10_bps: 0,
        cpu_cores,
        memory_status: RawProbeStatus::Unsupported,
        power_state: RawPowerState::Unknown,
        power_status: RawProbeStatus::Unsupported,
        thermal_state: RawThermalState::Unknown,
        thermal_status: RawProbeStatus::Unsupported,
        remote_state,
        remote_status: RawProbeStatus::Live,
        os_reduced_motion: gtk_no_anim,
        os_reduced_transparency: false,
        accessibility_status: if gtk_no_anim {
            RawProbeStatus::Live
        } else {
            RawProbeStatus::Degraded
        },
        gpu_kind,
        gpu_status,
        term_dumb,
        no_color,
        has_display,
    }
}

pub fn detect_host_probes() -> RawHostProbes {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let term_dumb = std::env::var("TERM").ok().as_deref() == Some("dumb");
    let no_color = std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
    let ssh_conn = std::env::var("SSH_CONNECTION").ok();
    let ssh_tty = std::env::var("SSH_TTY").ok();
    let session_name = std::env::var("SESSIONNAME").ok();
    let display = std::env::var("DISPLAY").ok();
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let remote_state = classify_remote_env(
        ssh_conn.as_deref(),
        ssh_tty.as_deref(),
        session_name.as_deref(),
        display.as_deref(),
        wayland_display.as_deref(),
    );

    #[cfg(target_os = "linux")]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        has_display,
    ) = {
        use crate::memory::MemoryPressureProbe;
        let (total, avail, psi, mem_status) = match crate::memory::SystemMemoryProbe.sample() {
            Ok(s) => (
                Some(s.total_bytes),
                Some(s.available_bytes),
                s.psi_some_avg10_bps,
                RawProbeStatus::Live,
            ),
            Err(_) => (None, None, 0, RawProbeStatus::Unsupported),
        };
        let (pwr, pwr_status) = probe_linux_power();
        let (therm, therm_status) = probe_linux_thermal();
        let gtk_no_anim = std::env::var("GTK_ENABLE_ANIMATIONS")
            .ok()
            .is_some_and(|v| v.trim() == "0");
        let force_sw = std::env::var("LIBGL_ALWAYS_SOFTWARE")
            .ok()
            .is_some_and(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"));
        let (gpu_kind, gpu_status) = if force_sw {
            (RawGpuKind::Software, RawProbeStatus::Live)
        } else if std::path::Path::new("/sys/class/drm/renderD128").exists() {
            (RawGpuKind::Hardware, RawProbeStatus::Live)
        } else {
            (RawGpuKind::Unknown, RawProbeStatus::Degraded)
        };
        let has_disp = display.as_deref().is_some_and(|v| !v.is_empty())
            || wayland_display.as_deref().is_some_and(|v| !v.is_empty());
        (
            total,
            avail,
            psi,
            mem_status,
            pwr,
            pwr_status,
            therm,
            therm_status,
            gtk_no_anim,
            false,
            if gtk_no_anim {
                RawProbeStatus::Live
            } else {
                RawProbeStatus::Degraded
            },
            gpu_kind,
            gpu_status,
            has_disp,
        )
    };

    #[cfg(target_os = "macos")]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        has_display,
    ) = {
        let total = run_macos_probe_stdout("/usr/sbin/sysctl", &["-n", "hw.memsize"])
            .and_then(|out| out.trim().parse::<u64>().ok());
        let avail = run_macos_probe_stdout("/usr/bin/vm_stat", &[])
            .and_then(|out| parse_macos_vm_stat_available_bytes(&out))
            .map(|a| match total {
                Some(t) => a.min(t),
                None => a,
            });
        let mem_status = match (total, avail) {
            (Some(_), Some(_)) => RawProbeStatus::Live,
            (Some(_), None) | (None, Some(_)) => RawProbeStatus::Degraded,
            (None, None) => RawProbeStatus::Unsupported,
        };
        let batt_out =
            run_macos_probe_stdout("/usr/bin/pmset", &["-g", "batt"]).unwrap_or_default();
        let settings_out = run_macos_probe_stdout("/usr/bin/pmset", &["-g"]);
        let (power_state, power_status) =
            parse_macos_pmset_power(&batt_out, settings_out.as_deref());
        let therm_out =
            run_macos_probe_stdout("/usr/bin/pmset", &["-g", "therm"]).unwrap_or_default();
        let (thermal_state, thermal_status) = parse_macos_pmset_thermal(&therm_out);
        let defaults_exists = std::path::Path::new("/usr/bin/defaults").exists();
        let reduced_motion = run_macos_probe_stdout(
            "/usr/bin/defaults",
            &["read", "com.apple.universalaccess", "reduceMotion"],
        )
        .and_then(|s| parse_macos_defaults_bool(&s))
        .unwrap_or(false);
        let reduced_transparency = run_macos_probe_stdout(
            "/usr/bin/defaults",
            &["read", "com.apple.universalaccess", "reduceTransparency"],
        )
        .and_then(|s| parse_macos_defaults_bool(&s))
        .unwrap_or(false);
        let a11y_status = if defaults_exists {
            RawProbeStatus::Live
        } else {
            RawProbeStatus::Degraded
        };
        let has_disp = !matches!(remote_state, RawRemoteState::Ssh);
        let chip_brand =
            run_macos_probe_stdout("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]);
        let (gpu_kind, gpu_status) = match chip_brand.as_deref() {
            Some(brand) if brand.contains("Apple") => (RawGpuKind::Hardware, RawProbeStatus::Live),
            Some(_) if has_disp => (RawGpuKind::Hardware, RawProbeStatus::Degraded),
            _ => classify_gpu_probe(chip_brand.as_deref(), false),
        };
        (
            total,
            avail,
            0,
            mem_status,
            power_state,
            power_status,
            thermal_state,
            thermal_status,
            reduced_motion,
            reduced_transparency,
            a11y_status,
            gpu_kind,
            gpu_status,
            has_disp,
        )
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        has_display,
    ) = (
        None,
        None,
        0,
        RawProbeStatus::Unsupported,
        RawPowerState::Unknown,
        RawProbeStatus::Unsupported,
        RawThermalState::Unknown,
        RawProbeStatus::Unsupported,
        false,
        false,
        RawProbeStatus::Unsupported,
        RawGpuKind::Unknown,
        RawProbeStatus::Unsupported,
        !matches!(remote_state, RawRemoteState::Ssh),
    );

    RawHostProbes {
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        cpu_cores,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        remote_state,
        remote_status: RawProbeStatus::Live,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        term_dumb,
        no_color,
        has_display,
    }
}

#[cfg(target_os = "linux")]
const MAX_SYSFS_DIR_ENTRIES: usize = 1_024;

#[cfg(target_os = "linux")]
fn probe_linux_power() -> (RawPowerState, RawProbeStatus) {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return (RawPowerState::Unknown, RawProbeStatus::Unsupported);
    };
    let mut saw_online = false;
    let mut any_ac = false;
    for entry in entries.flatten().take(MAX_SYSFS_DIR_ENTRIES) {
        let online_path = entry.path().join("online");
        if let Ok(raw) = crate::memory::read_bounded_proc_text(
            &online_path,
            crate::memory::MAX_SYSFS_STATE_BYTES,
        ) {
            saw_online = true;
            if raw.trim() == "1" {
                any_ac = true;
            }
        }
    }
    if !saw_online {
        (RawPowerState::Unknown, RawProbeStatus::Unsupported)
    } else if any_ac {
        (RawPowerState::Ac, RawProbeStatus::Live)
    } else {
        (RawPowerState::Battery, RawProbeStatus::Live)
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_thermal() -> (RawThermalState, RawProbeStatus) {
    let Ok(entries) = std::fs::read_dir("/sys/class/thermal") else {
        return (RawThermalState::Unknown, RawProbeStatus::Unsupported);
    };
    let mut max_mc: Option<i64> = None;
    for entry in entries.flatten().take(MAX_SYSFS_DIR_ENTRIES) {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("thermal_zone") {
            continue;
        }
        let temp_path = entry.path().join("temp");
        if let Ok(raw) =
            crate::memory::read_bounded_proc_text(&temp_path, crate::memory::MAX_SYSFS_STATE_BYTES)
            && let Ok(mc) = raw.trim().parse::<i64>()
        {
            max_mc = Some(max_mc.map_or(mc, |prev| prev.max(mc)));
        }
    }
    let Some(mc) = max_mc else {
        return (RawThermalState::Unknown, RawProbeStatus::Unsupported);
    };
    let state = if mc < 70_000 {
        RawThermalState::Nominal
    } else if mc < 85_000 {
        RawThermalState::Fair
    } else if mc < 95_000 {
        RawThermalState::Serious
    } else {
        RawThermalState::Critical
    };
    (state, RawProbeStatus::Live)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylists_match_software_rasterizers_and_vdd() {
        assert!(is_software_rasterizer_name(
            "llvmpipe (LLVM 18.1, 256 bits)"
        ));
        assert!(is_software_rasterizer_name("Microsoft Basic Render Driver"));
        assert!(is_software_rasterizer_name("SwiftShader Device"));
        assert!(!is_software_rasterizer_name("Apple M1 Max"));
        assert!(!is_software_rasterizer_name("NVIDIA GeForce RTX 4090"));

        assert!(is_virtual_display_driver_name(
            "Parsec Virtual Display Adapter"
        ));
        assert!(is_virtual_display_driver_name("IddSampleDriver"));
        assert!(!is_virtual_display_driver_name("Studio Display"));
    }

    #[test]
    fn classify_remote_env_detects_ssh_rdp_x11_and_local() {
        assert_eq!(
            classify_remote_env(
                Some("10.0.0.1 1234 10.0.0.2 22"),
                None,
                None,
                Some(":0"),
                None
            ),
            RawRemoteState::Ssh
        );
        assert_eq!(
            classify_remote_env(None, Some("/dev/pts/0"), None, None, None),
            RawRemoteState::Ssh
        );
        assert_eq!(
            classify_remote_env(None, None, Some("RDP-Tcp#0"), None, None),
            RawRemoteState::Rdp
        );
        assert_eq!(
            classify_remote_env(None, None, None, Some("10.0.0.5:0.0"), None),
            RawRemoteState::Ssh
        );
        assert_eq!(
            classify_remote_env(None, None, None, Some(":0"), None),
            RawRemoteState::Local
        );
        assert_eq!(
            classify_remote_env(None, None, None, Some("10.0.0.5:0.0"), Some("wayland-0")),
            RawRemoteState::Local
        );
    }

    #[test]
    fn detect_host_probes_returns_non_zero_cores_and_live_remote() {
        let probes = detect_host_probes();
        assert!(probes.cpu_cores >= 1);
        assert_eq!(probes.remote_status, RawProbeStatus::Live);
    }

    #[test]
    fn parse_macos_vm_stat_available_bytes_handles_apple_silicon_and_invalid_input() {
        let sample = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                     8908.
Pages active:                                 464332.
Pages inactive:                               460567.
Pages speculative:                              1981.
Pages purgeable:                                 240.
";
        let expected = (8908 + 460567 + 1981 + 240) * 16384;
        assert_eq!(parse_macos_vm_stat_available_bytes(sample), Some(expected));
        assert_eq!(parse_macos_vm_stat_available_bytes("no header here"), None);
        assert_eq!(
            parse_macos_vm_stat_available_bytes("(page size of 16384 bytes)\nPages wired: 10.\n"),
            None
        );
    }

    #[test]
    fn parse_macos_pmset_power_handles_ac_battery_low_power_and_unknown() {
        assert_eq!(
            parse_macos_pmset_power("Now drawing from 'AC Power'", None),
            (RawPowerState::Ac, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_power("Now drawing from 'Battery Power'", None),
            (RawPowerState::Battery, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_power(
                "Now drawing from 'AC Power'",
                Some(" lowpowermode         1\n")
            ),
            (RawPowerState::LowPower, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_power("", Some(" lowpowermode         0\n")),
            (RawPowerState::Unknown, RawProbeStatus::Unsupported)
        );
    }

    #[test]
    fn parse_macos_pmset_thermal_maps_limits_and_fails_closed() {
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 100"),
            (RawThermalState::Nominal, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 85"),
            (RawThermalState::Fair, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 60"),
            (RawThermalState::Serious, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 35"),
            (RawThermalState::Critical, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal(
                "Error:Failed to get thermal warning level with error code 0xe00002bc"
            ),
            (RawThermalState::Unknown, RawProbeStatus::Unsupported)
        );
    }

    #[test]
    fn drain_bounded_stdout_caps_oversized_probe_output() {
        let payload = vec![b'a'; 16_384];
        let kept = drain_bounded_stdout(payload.as_slice(), 128);
        assert_eq!(kept.len(), 128);
    }

    #[test]
    fn run_cmd_stdout_bounded_returns_none_on_timeout_and_reaps_child() {
        #[cfg(windows)]
        let (bin, args): (String, [&str; 3]) = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            (
                format!(r"{sys_root}\System32\ping.exe"),
                ["-n", "30", "127.0.0.1"],
            )
        };
        #[cfg(not(windows))]
        let (bin, args): (String, [&str; 1]) = ("sleep".to_owned(), ["30"]);

        let started = std::time::Instant::now();
        let out = run_cmd_stdout_bounded(&bin, &args, std::time::Duration::from_millis(120), 1_024);
        let elapsed = started.elapsed();
        assert!(out.is_none(), "hanging probe must return None on timeout");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "probe timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn parse_rss_helpers_and_live_self_rss_probe() {
        assert_eq!(
            parse_proc_status_vm_rss_bytes("Name:\tsrx\nVmRSS:\t   42176 kB\n"),
            Some(42_176 * 1_024)
        );
        assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tsrx\n"), None);
        assert_eq!(parse_ps_rss_kib_bytes("  18432 \n"), Some(18_432 * 1_024));
        assert_eq!(parse_ps_rss_kib_bytes("bad"), None);
        assert_eq!(
            parse_windows_tasklist_rss_bytes(
                "\"srx-ui.exe\",\"1234\",\"Console\",\"1\",\"12,340 K\"\r\n"
            ),
            Some(12_340 * 1_024)
        );
        assert_eq!(
            parse_windows_tasklist_rss_bytes("\"srx.exe\",\"42\",\"Console\",\"1\",\"8 192 KB\""),
            Some(8_192 * 1_024)
        );
        assert_eq!(
            parse_windows_tasklist_rss_bytes("\"srx.exe\",\"42\",\"Console\",\"1\",\"4.096 K\""),
            Some(4_096 * 1_024)
        );
        assert_eq!(
            parse_windows_tasklist_rss_bytes(
                "INFO: No tasks are running which match the specified criteria.\r\n"
            ),
            None
        );
        assert_eq!(parse_windows_tasklist_rss_bytes("\"only\",\"two\""), None);
        assert_eq!(
            parse_proc_smaps_rollup_pss_kib("Rss:\t50000 kB\nPss:\t   31240 kB\n"),
            Some(31_240)
        );
        assert_eq!(parse_proc_smaps_rollup_pss_kib("Rss:\t50000 kB\n"), None);
        assert_eq!(detect_pid_rss_bytes(0), None);
        assert_eq!(detect_pid_pss_kib(0), None);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            assert!(detect_pid_rss_bytes(std::process::id()).is_some_and(|b| b > 0));
            assert!(detect_pid_pss_kib(std::process::id()).is_some_and(|k| k > 0));
            assert!(detect_self_rss_bytes().is_some_and(|b| b > 0));
            assert!(detect_self_pss_kib().is_some_and(|k| k > 0));
        }
    }

    #[test]
    fn parse_defaults_bool_and_classify_gpu_probe() {
        assert_eq!(parse_macos_defaults_bool("1\n"), Some(true));
        assert_eq!(parse_macos_defaults_bool("YES"), Some(true));
        assert_eq!(parse_macos_defaults_bool("0"), Some(false));
        assert_eq!(parse_macos_defaults_bool("false "), Some(false));
        assert_eq!(parse_macos_defaults_bool("maybe"), None);

        assert_eq!(
            classify_gpu_probe(Some("Apple M3 Max"), true),
            (RawGpuKind::Software, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(Some("llvmpipe (LLVM 18)"), false),
            (RawGpuKind::Software, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(Some("Parsec Virtual Display"), false),
            (RawGpuKind::Virtual, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(Some("Apple M3 Max"), false),
            (RawGpuKind::Hardware, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(None, false),
            (RawGpuKind::Unknown, RawProbeStatus::Unsupported)
        );
    }
}
