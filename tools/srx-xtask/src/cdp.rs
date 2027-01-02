//! Pure-Rust headless Chromium Web CDP gate (`cargo xtask tdd cdp`).
//!
//! Locates a local Chromium/Chrome binary, builds `srxd`, and runs the
//! zero-mock `srx-web` `web_cdp_live_e2e` integration suite with optional
//! repeated flake-rate measurement.

use crate::tdd::{EXIT_PASS, EXIT_TDD_DEFECT, EXIT_TDD_INFRA, format_t1_report};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MAX_CDP_RUNS: u32 = 50;
pub const MAX_DEVTOOLS_PORT_FILE_BYTES: usize = 512;
pub const PROMOTION_FLAKE_BUDGET_PCT: f64 = 2.0;

const CHROME_CANDIDATE_NAMES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
];

const MACOS_CHROME_PATHS: &[&str] = &[
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdpGateMode {
    Off,
    Warn,
    Enforce,
}

impl CdpGateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Enforce => "enforce",
        }
    }
}

/// Parses `CDP_GATE_MODE`, defaulting safely to `Warn` when unset or unknown.
pub fn parse_gate_mode(raw: Option<&str>) -> CdpGateMode {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("off") => CdpGateMode::Off,
        Some("enforce") => CdpGateMode::Enforce,
        _ => CdpGateMode::Warn,
    }
}

/// Validates and parses Chromium's `DevToolsActivePort` contents (`<port>\n<ws_path>`).
pub fn parse_devtools_active_port(raw: &str) -> Result<(u16, String), String> {
    if raw.len() > MAX_DEVTOOLS_PORT_FILE_BYTES {
        return Err(format!(
            "DevToolsActivePort exceeds {MAX_DEVTOOLS_PORT_FILE_BYTES} bytes."
        ));
    }
    let mut lines = raw.lines();
    let port_raw = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "DevToolsActivePort missing port line.".to_owned())?;
    let ws_path = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "DevToolsActivePort missing WebSocket path line.".to_owned())?;

    let port = port_raw
        .parse::<u16>()
        .map_err(|_| format!("DevToolsActivePort invalid port '{port_raw}'."))?;
    if port == 0 {
        return Err("DevToolsActivePort port must be greater than 0.".to_owned());
    }
    if !ws_path.starts_with('/') {
        return Err("DevToolsActivePort WebSocket path must start with '/'.".to_owned());
    }
    if ws_path.chars().any(char::is_whitespace) || ws_path.chars().any(char::is_control) {
        return Err(
            "DevToolsActivePort WebSocket path contains invalid whitespace or control characters."
                .to_owned(),
        );
    }
    Ok((port, ws_path.to_owned()))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CdpFlakeSummary {
    pub runs: u32,
    pub passed: u32,
    pub failed: u32,
    pub infra_errors: u32,
}

impl CdpFlakeSummary {
    pub fn flake_rate_pct(&self) -> f64 {
        if self.runs == 0 {
            return 0.0;
        }
        (self.failed as f64) * 100.0 / (self.runs as f64)
    }

    pub fn within_promotion_budget(&self) -> bool {
        self.runs > 0
            && self.infra_errors == 0
            && self.flake_rate_pct() < PROMOTION_FLAKE_BUDGET_PCT
    }
}

fn resolve_chromium_bin(explicit: Option<&str>, path_var: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = PathBuf::from(raw);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(paths) = path_var {
        for dir in env::split_paths(paths) {
            for name in CHROME_CANDIDATE_NAMES {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    for mac_path in MACOS_CHROME_PATHS {
        let candidate = PathBuf::from(mac_path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Locates a usable Chromium or Google Chrome executable on this host.
pub fn find_chromium_bin() -> Option<PathBuf> {
    let explicit = env::var("SRX_CDP_CHROME_BIN").ok();
    let path_var = env::var("PATH").ok();
    resolve_chromium_bin(explicit.as_deref(), path_var.as_deref())
}

/// Reports the resolved Chromium binary and active `CDP_GATE_MODE` without spawning a browser.
pub fn check_cdp_env() -> Result<u8, String> {
    let mode = parse_gate_mode(env::var("CDP_GATE_MODE").ok().as_deref());
    if mode == CdpGateMode::Off {
        println!("CDP_GATE_MODE=off; Chromium check skipped.");
        return Ok(EXIT_PASS);
    }
    match find_chromium_bin() {
        Some(bin) => {
            println!(
                "OK: CDP_GATE_MODE={} chromium={}",
                mode.as_str(),
                bin.display()
            );
            Ok(EXIT_PASS)
        }
        None => {
            eprintln!(
                "{}",
                format_t1_report(
                    "T1:WEB-CDP",
                    "crates/srx-web/tests/web_cdp_live_e2e.rs",
                    "headless Chromium/Chrome binary is required for Web CDP live E2E",
                    "install Chromium or set SRX_CDP_CHROME_BIN=/path/to/chrome",
                    "cargo xtask tdd cdp --check-env"
                )
            );
            Ok(EXIT_TDD_INFRA)
        }
    }
}

/// Runs `srx-web --test web_cdp_live_e2e` once against a live `srxd` and headless Chromium.
pub fn run_cdp_gate(repo_root: &Path, offline: bool) -> Result<u8, String> {
    run_cdp_gate_with_runs(repo_root, offline, 1)
}

/// Builds `srxd` once and runs `srx-web --test web_cdp_live_e2e` `runs` times (`1..=50`).
pub fn run_cdp_gate_with_runs(repo_root: &Path, offline: bool, runs: u32) -> Result<u8, String> {
    if runs == 0 || runs > MAX_CDP_RUNS {
        return Err(format!(
            "Invalid --runs value {runs}; expected integer in 1..={MAX_CDP_RUNS}."
        ));
    }

    let mode = parse_gate_mode(env::var("CDP_GATE_MODE").ok().as_deref());
    if mode == CdpGateMode::Off {
        println!("SKIP: CDP_GATE_MODE=off");
        return Ok(EXIT_PASS);
    }

    let Some(chrome_bin) = find_chromium_bin() else {
        eprintln!(
            "{}",
            format_t1_report(
                "T1:WEB-CDP",
                "crates/srx-web/tests/web_cdp_live_e2e.rs",
                "headless Chromium/Chrome binary is required for Web CDP live E2E",
                "install Chromium or set SRX_CDP_CHROME_BIN=/path/to/chrome",
                "cargo xtask tdd cdp"
            )
        );
        return Ok(EXIT_TDD_INFRA);
    };

    let mut build_srxd = Command::new("cargo");
    build_srxd.current_dir(repo_root).args([
        "build",
        "-p",
        "srxd",
        "--bin",
        "srxd",
        "--no-default-features",
    ]);
    if offline {
        build_srxd.arg("--offline");
    }
    let build_status = build_srxd
        .status()
        .map_err(|e| format!("failed to invoke cargo build for srxd: {e}"))?;
    if !build_status.success() {
        return Err(format!(
            "cargo build -p srxd exited with status {:?}",
            build_status.code()
        ));
    }

    let in_ci = env::var("CI")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    let mut summary = CdpFlakeSummary {
        runs,
        ..CdpFlakeSummary::default()
    };

    for idx in 1..=runs {
        if runs > 1 {
            println!("CDP run {idx}/{runs} ({})", chrome_bin.display());
        }
        let mut test_cmd = Command::new("cargo");
        test_cmd.current_dir(repo_root).args([
            "test",
            "-p",
            "srx-web",
            "--test",
            "web_cdp_live_e2e",
        ]);
        if offline {
            test_cmd.arg("--offline");
        }
        test_cmd.args(["--", "--nocapture"]);
        test_cmd.env("SRX_CDP_CHROME_BIN", &chrome_bin);
        if in_ci || cfg!(target_os = "linux") {
            test_cmd.env("SRX_CDP_NO_SANDBOX", "1");
        }
        match test_cmd.status() {
            Ok(status) if status.success() => {
                summary.passed = summary.passed.saturating_add(1);
            }
            Ok(_) => {
                summary.failed = summary.failed.saturating_add(1);
            }
            Err(err) => {
                eprintln!("failed to invoke cargo test web_cdp_live_e2e: {err}");
                summary.infra_errors = summary.infra_errors.saturating_add(1);
            }
        }
    }

    println!(
        "CDP summary: runs={} passed={} failed={} infra={} flake_rate={:.2}% within_budget={} mode={}",
        summary.runs,
        summary.passed,
        summary.failed,
        summary.infra_errors,
        summary.flake_rate_pct(),
        summary.within_promotion_budget(),
        mode.as_str()
    );

    if summary.infra_errors > 0 {
        Ok(EXIT_TDD_INFRA)
    } else if summary.failed == 0 {
        println!("OK: Web CDP live E2E passed using {}", chrome_bin.display());
        Ok(EXIT_PASS)
    } else {
        eprintln!(
            "{}",
            format_t1_report(
                "T1:WEB-CDP",
                "crates/srx-web/tests/web_cdp_live_e2e.rs",
                "zero-mock headless Chromium Web CDP journeys must pass against live srxd",
                "inspect web_cdp_live_e2e failure output and fix srx-web HTML/form/CSP defect",
                "cargo xtask tdd cdp"
            )
        );
        Ok(EXIT_TDD_DEFECT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_chromium_path_wins_when_file_exists() {
        let exe = env::current_exe().ok();
        let exe_str = exe.as_ref().map(|p| p.to_string_lossy().into_owned());
        let found = resolve_chromium_bin(exe_str.as_deref(), None);
        assert_eq!(found, exe);
    }

    #[test]
    fn parse_gate_mode_defaults_safely_to_warn() {
        assert_eq!(parse_gate_mode(Some("off")), CdpGateMode::Off);
        assert_eq!(parse_gate_mode(Some(" OFF ")), CdpGateMode::Off);
        assert_eq!(parse_gate_mode(Some("warn")), CdpGateMode::Warn);
        assert_eq!(parse_gate_mode(Some("enforce")), CdpGateMode::Enforce);
        assert_eq!(parse_gate_mode(Some("ENFORCE")), CdpGateMode::Enforce);
        assert_eq!(parse_gate_mode(Some("unknown")), CdpGateMode::Warn);
        assert_eq!(parse_gate_mode(None), CdpGateMode::Warn);
    }

    #[test]
    fn parse_devtools_active_port_validates_format_and_bounds() {
        let ok = parse_devtools_active_port("9222\n/devtools/browser/abc-123\n");
        assert_eq!(ok, Ok((9222, "/devtools/browser/abc-123".to_owned())));
        assert!(parse_devtools_active_port("0\n/devtools/browser/abc\n").is_err());
        assert!(parse_devtools_active_port("9222\ndevtools/browser/abc\n").is_err());
        assert!(parse_devtools_active_port("9222\n/bad path\n").is_err());
        assert!(parse_devtools_active_port("9222\n").is_err());
        let oversize = format!("9222\n/{}", "a".repeat(MAX_DEVTOOLS_PORT_FILE_BYTES));
        assert!(parse_devtools_active_port(&oversize).is_err());
    }

    #[test]
    fn flake_summary_enforces_two_percent_budget() {
        let clean = CdpFlakeSummary {
            runs: 50,
            passed: 50,
            failed: 0,
            infra_errors: 0,
        };
        assert_eq!(clean.flake_rate_pct(), 0.0);
        assert!(clean.within_promotion_budget());

        let boundary = CdpFlakeSummary {
            runs: 50,
            passed: 49,
            failed: 1,
            infra_errors: 0,
        };
        assert!((boundary.flake_rate_pct() - 2.0).abs() < 0.01);
        assert!(!boundary.within_promotion_budget());

        let infra = CdpFlakeSummary {
            runs: 10,
            passed: 9,
            failed: 0,
            infra_errors: 1,
        };
        assert!(!infra.within_promotion_budget());
    }
}
