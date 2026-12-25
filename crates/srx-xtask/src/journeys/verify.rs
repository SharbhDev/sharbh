//! Bounded-timeout real-surface test runner and JSONL coverage receipt verifier.

use super::schema::{JourneysRepo, Maturity, SURFACES};
use super::yaml::{parse_json, read_regular_utf8_capped};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEFAULT_STEP_TIMEOUT_SECS: u64 = 600;
const MIN_STEP_TIMEOUT_SECS: u64 = 60;
const MAX_STEP_TIMEOUT_SECS: u64 = 1800;
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

fn clamp_step_timeout_secs(raw: Option<&str>) -> u64 {
    match raw.and_then(|s| s.trim().parse::<u64>().ok()) {
        Some(v) => v.clamp(MIN_STEP_TIMEOUT_SECS, MAX_STEP_TIMEOUT_SECS),
        None => DEFAULT_STEP_TIMEOUT_SECS,
    }
}

fn resolve_step_timeout() -> Duration {
    let raw = std::env::var("SRX_JOURNEYS_STEP_TIMEOUT_SECS").ok();
    Duration::from_secs(clamp_step_timeout_secs(raw.as_deref()))
}

struct SurfaceStep {
    surface: &'static str,
    label: &'static str,
    args: &'static [&'static str],
    receipt_files: &'static [&'static str],
}

const SURFACE_STEPS: &[SurfaceStep] = &[
    SurfaceStep {
        surface: "tui",
        label: "srx-tui journeys (ratatui TestBackend Full + Mini)",
        args: &["test", "-p", "srx-tui", "--test", "journeys_tui"],
        receipt_files: &["tui.jsonl"],
    },
    SurfaceStep {
        surface: "web",
        label: "srx-web journeys (SSR DOM + CSP + TvWallboardView)",
        args: &["test", "-p", "srx-web", "--test", "journeys_web"],
        receipt_files: &["web.jsonl", "tv_web.jsonl"],
    },
    SurfaceStep {
        surface: "mobile",
        label: "srx-mobile journeys (C-ABI + ViewModels + TvFocusController)",
        args: &["test", "-p", "srx-mobile", "--test", "journeys_mobile"],
        receipt_files: &["mobile.jsonl", "tv_mobile.jsonl"],
    },
    SurfaceStep {
        surface: "cli",
        label: "srx CLI journeys (live subprocess + AirgapLocal)",
        args: &["test", "-p", "srx", "--test", "journeys_cli"],
        receipt_files: &["cli.jsonl"],
    },
    SurfaceStep {
        surface: "desktop",
        label: "srx-ui journeys (gpui-headless VisualTestContext + TV kiosk)",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--features",
            "gpui-headless",
            "--test",
            "journeys_desktop",
        ],
        receipt_files: &["desktop.jsonl", "tv_gpui.jsonl"],
    },
];

pub fn run_verify(
    repo_root: &Path,
    repo: &JourneysRepo,
    selected_surfaces: &[String],
    skip_desktop_headless: bool,
) -> Result<(), String> {
    let scope: BTreeSet<&str> = if selected_surfaces.is_empty() {
        SURFACES.into_iter().collect()
    } else {
        let mut set = BTreeSet::new();
        for s in selected_surfaces {
            if s == "all" {
                set.extend(SURFACES);
            } else if SURFACES.contains(&s.as_str()) {
                set.insert(s.as_str());
            } else {
                return Err(format!("Unknown surface '{s}'."));
            }
        }
        set
    };

    let target_dir = repo_root.join("target");
    ensure_regular_dir_not_symlink(&target_dir)?;
    let cov_dir = target_dir.join("workflow-coverage");
    ensure_regular_dir_not_symlink(&cov_dir)?;
    fs::create_dir_all(&cov_dir)
        .map_err(|e| format!("Cannot create {}: {e}", cov_dir.display()))?;

    let mut run_steps = Vec::new();
    for step in SURFACE_STEPS {
        if step.surface == "desktop" && skip_desktop_headless {
            continue;
        }
        let wanted = scope.contains(step.surface)
            || (scope.contains("tv") && matches!(step.surface, "web" | "mobile" | "desktop"));
        if wanted {
            run_steps.push(step);
        }
    }

    for step in &run_steps {
        for rf in step.receipt_files {
            let path = cov_dir.join(rf);
            if let Ok(meta) = fs::symlink_metadata(&path)
                && (meta.file_type().is_symlink() || !meta.file_type().is_file())
            {
                return Err(format!(
                    "[WF:receipt:{}:{rf}] refusing to remove symlink or non-regular file {}.",
                    step.surface,
                    path.display()
                ));
            }
            let _ = fs::remove_file(&path);
        }
    }

    for step in &run_steps {
        println!("journeys verify: {} ...", step.label);
        run_cargo_bounded(repo_root, &cov_dir, step.args)?;
    }

    // Read all emitted receipts for the executed steps.
    let mut passed_receipts: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut errors = Vec::new();
    for step in &run_steps {
        for rf in step.receipt_files {
            let path = cov_dir.join(rf);
            if !path.is_file() {
                errors.push(format!(
                    "[WF:receipt:{}:{rf}] expected coverage receipt file not produced.",
                    step.surface
                ));
                continue;
            }
            let text = read_regular_utf8_capped(&path, 2 * 1024 * 1024)?;
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val = parse_json(trimmed)
                    .map_err(|e| format!("[WF:receipt:{rf}:{}] invalid JSONL: {e}", idx + 1))?;
                let jid = val
                    .get("journey_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let surf = val
                    .get("surface")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let rid = val
                    .get("receipt_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if let Err(err) = validate_receipt_record(&jid, &surf, &rid, status) {
                    errors.push(format!("[WF:receipt:{rf}:{}] {err}", idx + 1));
                } else {
                    passed_receipts.insert((jid, surf, rid));
                }
            }
        }
    }

    let mut checked = 0usize;
    for flow in repo.flows.values() {
        for (sname, binding) in &flow.surfaces {
            if !scope.contains(sname.as_str()) {
                continue;
            }
            if sname == "desktop" && skip_desktop_headless {
                continue;
            }
            // When desktop headless is skipped, TV GPUI receipts are also skipped.
            if sname == "tv"
                && skip_desktop_headless
                && binding
                    .test_ref
                    .as_ref()
                    .is_some_and(|t| t.krate == "srx-ui")
            {
                continue;
            }
            match binding.maturity {
                Maturity::Wired => {
                    let Some(tr) = &binding.test_ref else {
                        errors.push(format!(
                            "[WF:{}:{sname}:missing-test-ref] wired binding is missing required test_ref.",
                            flow.id
                        ));
                        continue;
                    };
                    checked += 1;
                    let key = (flow.id.clone(), sname.clone(), tr.receipt_id.clone());
                    if !passed_receipts.contains(&key) {
                        errors.push(format!(
                            "[WF:{}:{sname}:{}] missing passing receipt. Run: cargo test -p {} --test {}",
                            flow.id,
                            tr.receipt_id,
                            tr.krate,
                            tr.test_file.trim_end_matches(".rs")
                        ));
                    }
                }
                Maturity::Planned => {
                    let leaked = passed_receipts
                        .iter()
                        .any(|(j, s, _)| j == &flow.id && s == sname);
                    if leaked {
                        errors.push(format!(
                            "[WF:{}:{sname}:promote] planned entry emitted passing receipt; promote to 'wired'.",
                            flow.id
                        ));
                    }
                }
            }
        }
    }

    if !errors.is_empty() {
        return Err(format!(
            "Journeys verify failed ({} issue(s)):\n- {}",
            errors.len(),
            errors.join("\n- ")
        ));
    }
    println!(
        "OK: journeys verify passed ({checked} wired receipt(s) confirmed across {} step(s)).",
        run_steps.len()
    );
    Ok(())
}

fn run_cargo_bounded(repo_root: &Path, cov_dir: &Path, args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new("cargo");
    cmd.args(args)
        .current_dir(repo_root)
        .env("SRX_REPO_ROOT", repo_root)
        .env("SRX_WORKFLOW_COVERAGE_DIR", cov_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn cargo {}: {e}", args.join(" ")))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "cargo stdout pipe missing.".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "cargo stderr pipe missing.".to_owned())?;
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .take(MAX_CAPTURE_BYTES as u64)
            .read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .take(MAX_CAPTURE_BYTES as u64)
            .read_to_end(&mut buf);
        buf
    });

    let step_timeout = resolve_step_timeout();
    let deadline = Instant::now() + step_timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!(
                        "Command 'cargo {}' timed out after {}s.",
                        args.join(" "),
                        step_timeout.as_secs()
                    ));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Failed waiting on cargo: {e}"));
            }
        }
    };
    let stdout = out_handle
        .join()
        .map_err(|_| "stdout reader thread panicked.".to_owned())?;
    let stderr = err_handle
        .join()
        .map_err(|_| "stderr reader thread panicked.".to_owned())?;
    if !status.success() {
        let tail_out = tail_lines(&String::from_utf8_lossy(&stdout), 12);
        let tail_err = tail_lines(&String::from_utf8_lossy(&stderr), 12);
        return Err(format!(
            "Command 'cargo {}' failed ({status}):\n{tail_err}\n{tail_out}",
            args.join(" ")
        ));
    }
    Ok(())
}

fn tail_lines(s: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn ensure_regular_dir_not_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "Refusing symlink or non-directory path {}.",
            path.display()
        ));
    }
    Ok(())
}

fn validate_receipt_record(jid: &str, surf: &str, rid: &str, status: &str) -> Result<(), String> {
    if jid.trim().is_empty() || surf.trim().is_empty() || rid.trim().is_empty() {
        return Err("receipt missing non-empty journey_id, surface, or receipt_id.".to_owned());
    }
    if status != "pass" {
        return Err(format!(
            "[WF:{jid}:{surf}:{rid}] non-passing receipt status '{status}'."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_STEP_TIMEOUT_SECS, MAX_STEP_TIMEOUT_SECS, MIN_STEP_TIMEOUT_SECS,
        clamp_step_timeout_secs,
    };

    #[test]
    fn resolve_step_timeout_clamps_bounds() {
        assert_eq!(clamp_step_timeout_secs(None), DEFAULT_STEP_TIMEOUT_SECS);
        assert_eq!(clamp_step_timeout_secs(Some("")), DEFAULT_STEP_TIMEOUT_SECS);
        assert_eq!(
            clamp_step_timeout_secs(Some("invalid")),
            DEFAULT_STEP_TIMEOUT_SECS
        );
        assert_eq!(clamp_step_timeout_secs(Some("5")), MIN_STEP_TIMEOUT_SECS);
        assert_eq!(
            clamp_step_timeout_secs(Some("99999")),
            MAX_STEP_TIMEOUT_SECS
        );
        assert_eq!(clamp_step_timeout_secs(Some(" 420 ")), 420);
    }
}

#[cfg(test)]
mod verify_hardening_tests {
    use super::*;

    #[test]
    fn validate_receipt_record_rejects_empty_identifiers_and_non_pass() {
        assert!(validate_receipt_record("edit", "cli", "rcpt-1", "pass").is_ok());
        assert!(validate_receipt_record("", "cli", "rcpt-1", "pass").is_err());
        assert!(validate_receipt_record("edit", "  ", "rcpt-1", "pass").is_err());
        assert!(validate_receipt_record("edit", "cli", "", "pass").is_err());
        assert!(validate_receipt_record("edit", "cli", "rcpt-1", "fail").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_regular_dir_not_symlink_rejects_symlink_directory() -> Result<(), std::io::Error> {
        let base = std::env::temp_dir().join(format!("srx-journeys-verify-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real = base.join("real");
        let link = base.join("link");
        fs::create_dir_all(&real)?;
        std::os::unix::fs::symlink(&real, &link)?;
        assert!(ensure_regular_dir_not_symlink(&real).is_ok());
        assert!(ensure_regular_dir_not_symlink(&link).is_err());
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
