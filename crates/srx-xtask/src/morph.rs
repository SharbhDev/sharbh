//! Pure-Rust `cargo xtask morph <check|probe>` runner for `VER-SURF-72..=VER-SURF-77`.
//!
//! Runs deterministic adaptive-fidelity verification gates and captures the Phase-0
//! host probe baseline without external crate dependencies.

use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_PROBE_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROBE_STDERR_BYTES: usize = 256 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

struct BoundedProbeOutput {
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

fn run_probe_command_bounded(cmd: &mut Command) -> Result<BoundedProbeOutput, String> {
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
        std::thread::spawn(move || drain_bounded_stream(stdout_pipe, MAX_PROBE_STDOUT_BYTES));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_stream(stderr_pipe, MAX_PROBE_STDERR_BYTES));

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "probe timed out after {}s",
                        PROBE_TIMEOUT.as_secs()
                    ));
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
    Ok(BoundedProbeOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

const USAGE: &str = "Usage: cargo xtask morph <check [--skip-site] | probe [--json]>";

#[derive(Debug, Clone, PartialEq, Eq)]
enum MorphCmd {
    Check { skip_site: bool },
    Probe { json: bool },
    Help,
}

#[derive(Debug, Clone, Copy)]
struct GateStep {
    gate: &'static str,
    label: &'static str,
    args: &'static [&'static str],
}

const VER_SURF_GATES: &[GateStep] = &[
    GateStep {
        gate: "VER-SURF-72",
        label: "srx-kit morph unit and proptest suite",
        args: &["test", "-p", "srx-kit", "--lib", "morph"],
    },
    GateStep {
        gate: "VER-SURF-72",
        label: "srx-kit canonical golden conformance vectors",
        args: &[
            "test",
            "-p",
            "srx-kit",
            "--test",
            "kit",
            "morph_canonical_golden_vectors_match_checked_in_fixture",
        ],
    },
    GateStep {
        gate: "VER-SURF-73",
        label: "srx-kit adaptive frame pacer four tiers",
        args: &[
            "test",
            "-p",
            "srx-kit",
            "--test",
            "kit",
            "adaptive_frame_pacer_enforces_four_tiers_and_zero_hz_dormant",
        ],
    },
    GateStep {
        gate: "VER-SURF-73",
        label: "srx-drive hardware tier and display-relative budget",
        args: &["test", "-p", "srx-drive", "morph_gate_tests"],
    },
    GateStep {
        gate: "VER-SURF-73",
        label: "srx-verify display-relative ademark budget",
        args: &["test", "-p", "srx-verify", "morph_budget_tests"],
    },
    GateStep {
        gate: "VER-SURF-74",
        label: "srx-kernel pressure threshold classification",
        args: &[
            "test",
            "-p",
            "srx-kernel",
            "pressure_threshold_classification",
        ],
    },
    GateStep {
        gate: "VER-SURF-74",
        label: "srx-store UiEffects lease exemption and single_gpu_cap",
        args: &["test", "-p", "srx-store", "--test", "ui_effects_lease"],
    },
    GateStep {
        gate: "VER-SURF-74",
        label: "srxd monotonic UiPressurePush sequence caching",
        args: &[
            "test",
            "-p",
            "srxd",
            "--test",
            "daemon",
            "ui_pressure_publish_assigns_monotonic_seq_and_caches_last",
        ],
    },
    GateStep {
        gate: "VER-SURF-75",
        label: "srx-icons bounded finite linear-light scrim alpha",
        args: &[
            "test",
            "-p",
            "srx-icons",
            "all_themes_return_bounded_finite_scrim_alpha",
        ],
    },
    GateStep {
        gate: "VER-SURF-75",
        label: "srx-docgen linear-light scrim compositing regression",
        args: &[
            "test",
            "--manifest-path",
            "crates/srx-docgen/Cargo.toml",
            "--test",
            "brand_tokens",
            "linear_light_scrim_compositing_catches_gamma_srgb_overestimate",
        ],
    },
    GateStep {
        gate: "VER-SURF-75",
        label: "srx-drive 44-state Zone-0 and SafetyCapsule invariance",
        args: &[
            "test",
            "-p",
            "srx-drive",
            "zone0_tokens_are_opaque_and_backdrop_invariant_across_all_themes",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-kernel INV-SURF-02 surface config layers",
        args: &[
            "test",
            "-p",
            "srx-kernel",
            "--test",
            "kernel",
            "surface_config_layers_enforce_mdm_tighten_only_and_reject_repo_keys",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-sys host hardware probe helpers",
        args: &["test", "-p", "srx-sys", "hardware"],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx CLI adaptive fidelity flags and TERM=dumb routing",
        args: &["test", "-p", "srx", "--test", "morph_cli"],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-tui stepped morph slider and TOML writer",
        args: &[
            "test",
            "-p",
            "srx-tui",
            "--test",
            "tui",
            "tui_morph_slider_command_settings_render_and_toml_writer",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-ui DesktopShell morph slider, pressure, and a11y",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--test",
            "ui",
            "desktop_shell_morph_policy_slider_pressure_and_status_chip",
        ],
    },
    GateStep {
        gate: "VER-SURF-77",
        label: "srx-site zero-JS Layer A morph slider and /showcase/",
        args: &[
            "test",
            "--manifest-path",
            "crates/srx-site/Cargo.toml",
            "--test",
            "integration",
            "layer_a_morph_slider_renders_zero_js_on_website_and_gh_pages",
        ],
    },
];

/// Entry point for `cargo xtask morph <check|probe>`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match parse_args(args)? {
        MorphCmd::Help => {
            println!("{USAGE}");
            Ok(())
        }
        MorphCmd::Check { skip_site } => run_check(repo_root, skip_site),
        MorphCmd::Probe { json } => run_probe(repo_root, json),
    }
}

fn parse_args(args: &[String]) -> Result<MorphCmd, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(format!("Missing morph subcommand. {USAGE}"));
    };
    match sub {
        "help" | "-h" | "--help" => Ok(MorphCmd::Help),
        "check" => {
            let mut skip_site = false;
            for flag in &args[1..] {
                match flag.as_str() {
                    "--skip-site" => skip_site = true,
                    other => {
                        return Err(format!("Unknown morph check flag '{other}'. {USAGE}"));
                    }
                }
            }
            Ok(MorphCmd::Check { skip_site })
        }
        "probe" => {
            let mut json = false;
            for flag in &args[1..] {
                match flag.as_str() {
                    "--json" => json = true,
                    other => {
                        return Err(format!("Unknown morph probe flag '{other}'. {USAGE}"));
                    }
                }
            }
            Ok(MorphCmd::Probe { json })
        }
        other => Err(format!("Unknown morph subcommand '{other}'. {USAGE}")),
    }
}

fn run_check(repo_root: &Path, skip_site: bool) -> Result<(), String> {
    for step in VER_SURF_GATES {
        if skip_site && step.gate == "VER-SURF-77" {
            continue;
        }
        println!("[{}] {}", step.gate, step.label);
        let status = Command::new("cargo")
            .current_dir(repo_root)
            .args(step.args)
            .status()
            .map_err(|e| format!("Failed to spawn {} ({}): {e}", step.gate, step.label))?;
        if !status.success() {
            return Err(format!(
                "{} failed ({}) with exit status {status}.",
                step.gate, step.label
            ));
        }
    }
    if skip_site {
        println!("OK: VER-SURF-72..=VER-SURF-76 adaptive fidelity gates passed.");
    } else {
        println!("OK: VER-SURF-72..=VER-SURF-77 adaptive fidelity gates passed.");
    }
    Ok(())
}

fn run_probe(repo_root: &Path, json: bool) -> Result<(), String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root)
        .args(["run", "-q", "-p", "srx", "--", "doctor", "--json"]);
    let output = run_probe_command_bounded(&mut cmd)
        .map_err(|e| format!("Failed to run srx doctor --json: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "srx doctor --json failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    if output.stdout_truncated {
        return Err(format!(
            "srx doctor --json output exceeded {MAX_PROBE_STDOUT_BYTES} bytes."
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("srx doctor --json emitted invalid UTF-8: {e}"))?;
    if stdout.trim().is_empty() {
        return Err("srx doctor --json returned empty output.".to_owned());
    }
    if !stdout.contains("\"adaptive_fidelity\"") {
        return Err("srx doctor --json output missing \"adaptive_fidelity\" field.".to_owned());
    }
    if json {
        print!("{stdout}");
    } else {
        println!(
            "Phase-0 Adaptive Fidelity Probe (os={}, arch={})",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        if let Some(slice) = extract_json_object_field(&stdout, "adaptive_fidelity") {
            println!("adaptive_fidelity: {slice}");
        } else {
            println!("{stdout}");
        }
    }
    Ok(())
}

fn extract_json_object_field<'a>(doc: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let key_idx = doc.find(&needle)?;
    let rest = &doc[key_idx + needle.len()..];
    let colon_idx = rest.find(':')?;
    let val_start_rel = rest[colon_idx + 1..].find(|c: char| !c.is_ascii_whitespace())?;
    let val = &rest[colon_idx + 1 + val_start_rel..];
    if !val.starts_with('{') {
        let end = val.find([',', '}', '\n']).unwrap_or(val.len());
        return Some(val[..end].trim());
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (idx, ch) in val.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&val[..=idx]);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parse_args_supports_check_probe_help_and_rejects_unknowns() {
        assert_eq!(
            parse_args(&s(&["check"])),
            Ok(MorphCmd::Check { skip_site: false })
        );
        assert_eq!(
            parse_args(&s(&["check", "--skip-site"])),
            Ok(MorphCmd::Check { skip_site: true })
        );
        assert_eq!(
            parse_args(&s(&["probe"])),
            Ok(MorphCmd::Probe { json: false })
        );
        assert_eq!(
            parse_args(&s(&["probe", "--json"])),
            Ok(MorphCmd::Probe { json: true })
        );
        assert_eq!(parse_args(&s(&["help"])), Ok(MorphCmd::Help));
        assert_eq!(parse_args(&s(&["-h"])), Ok(MorphCmd::Help));
        assert_eq!(parse_args(&s(&["--help"])), Ok(MorphCmd::Help));

        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["bogus"])).is_err());
        assert!(parse_args(&s(&["check", "--bad"])).is_err());
        assert!(parse_args(&s(&["probe", "--bad"])).is_err());
    }

    #[test]
    fn ver_surf_gates_cover_72_through_77_with_non_empty_commands() {
        for expected in [
            "VER-SURF-72",
            "VER-SURF-73",
            "VER-SURF-74",
            "VER-SURF-75",
            "VER-SURF-76",
            "VER-SURF-77",
        ] {
            assert!(
                VER_SURF_GATES.iter().any(|g| g.gate == expected),
                "missing gate {expected}"
            );
        }
        for step in VER_SURF_GATES {
            assert!(!step.label.is_empty());
            assert!(!step.args.is_empty());
        }
    }

    #[test]
    fn extract_json_object_field_handles_nested_braces_and_strings() {
        let sample =
            r#"{"ok":true,"adaptive_fidelity":{"os":"macos","label":"a}b","nested":{"hz":120}}}"#;
        assert_eq!(
            extract_json_object_field(sample, "adaptive_fidelity"),
            Some(r#"{"os":"macos","label":"a}b","nested":{"hz":120}}"#)
        );
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"{}"), 2);
        assert_eq!(exact, b"{}");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"{\"hz\":120}"), 4);
        assert_eq!(capped, b"{\"hz");
        assert!(trunc_over);
    }
}
