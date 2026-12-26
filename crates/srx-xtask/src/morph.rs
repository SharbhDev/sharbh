//! Pure-Rust `cargo xtask morph <check|probe|bench>` runner for `VER-SURF-72..=VER-SURF-77`.
//!
//! Runs deterministic adaptive-fidelity verification gates and captures the Phase-0
//! host probe and headless benchmark baselines without external crate dependencies.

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

const USAGE: &str = "Usage: cargo xtask morph <check [--skip-site] | probe [--json] | bench [--frames <N>] [--json]>";
const DEFAULT_BENCH_FRAMES: u64 = 120;
const MAX_BENCH_FRAMES: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MorphCmd {
    Check { skip_site: bool },
    Probe { json: bool },
    Bench { frames: u64, json: bool },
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
        gate: "VER-SURF-72",
        label: "srx-kit 30 curated Prangri conformance vectors",
        args: &[
            "test",
            "-p",
            "srx-kit",
            "--test",
            "kit",
            "morph_28_curated_vectors_match_prangri_fixture",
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
        gate: "VER-SURF-74",
        label: "srx-proto Phase-B UiEffectsYield RPC roundtrip",
        args: &["test", "-p", "srx-proto", "ui_effects_yield"],
    },
    GateStep {
        gate: "VER-SURF-74",
        label: "srx-ui Phase-B UiEffectsYield reclaim and Flat ceiling",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--test",
            "ui",
            "desktop_shell_handles_ui_effects_yield_and_reclaims_offscreen_targets",
        ],
    },
    GateStep {
        gate: "VER-SURF-74",
        label: "srxd live CMD_UI_EFFECTS_YIELD monotonic ack and plane gate",
        args: &[
            "test",
            "-p",
            "srxd",
            "--test",
            "live_ipc",
            "live_ui_effects_yield_records_ack_and_rejects_worker_plane",
        ],
    },
    GateStep {
        gate: "VER-SURF-74",
        label: "srx-ui live CMD_UI_EFFECTS_YIELD ack over UDS",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--test",
            "live_desktop",
            "desktop_shell_reports_live_ui_effects_yield_ack_over_uds",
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
        label: "srx-tui border morphing across F0-F4 and ASCII clamp",
        args: &[
            "test",
            "-p",
            "srx-tui",
            "--lib",
            "tui_morph_border_types_scale_from_plain_to_rounded_and_double_and_render",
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
        gate: "VER-SURF-76",
        label: "srx-ui GPUI morph radii and opaque safety-floor tokens",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--features",
            "gpui-headless",
            "--lib",
            "morph_tokens_scale_radii_and_preserve_opaque_safety_floors",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-ui headless GPUI critical pressure yield reclaim",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--features",
            "gpui-headless",
            "--test",
            "gpui_headless_e2e",
            "live_critical_pressure_push_triggers_gpui_yield_reclaim_and_flat_render",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-kit user-global [surface] TOML reader and atomic writer",
        args: &[
            "test",
            "-p",
            "srx-kit",
            "--test",
            "kit",
            "user_surface_config_parses_updates_comments_and_refuses_symlinks",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-web wasm32-clean morph policy and GPU failover",
        args: &[
            "test",
            "-p",
            "srx-web",
            "--lib",
            "web_client_runtime_morph_policy_failover_and_tv_readonly",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-mobile battery, thermal, and TV kiosk morph posture",
        args: &[
            "test",
            "-p",
            "srx-mobile",
            "--lib",
            "mobile_morph_state_enforces_battery_thermal_and_tv_readonly",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-web zero-JS FX morph popover and TV omission",
        args: &[
            "test",
            "-p",
            "srx-web",
            "--lib",
            "workspace_shell_renders_zero_js_fx_morph_popover_and_tv_omits_it",
        ],
    },
    GateStep {
        gate: "VER-SURF-76",
        label: "srx-ui headless bench JSON percentiles and fidelity",
        args: &[
            "test",
            "-p",
            "srx-ui",
            "--test",
            "ui",
            "srx_ui_headless_bench_json_reports_percentiles_and_fidelity",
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

/// Entry point for `cargo xtask morph <check|probe|bench>`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match parse_args(args)? {
        MorphCmd::Help => {
            println!("{USAGE}");
            Ok(())
        }
        MorphCmd::Check { skip_site } => run_check(repo_root, skip_site),
        MorphCmd::Probe { json } => run_probe(repo_root, json),
        MorphCmd::Bench { frames, json } => run_bench(repo_root, frames, json),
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
        "bench" => {
            let mut frames = DEFAULT_BENCH_FRAMES;
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => json = true,
                    "--frames" => {
                        let Some(raw) = args.get(i + 1) else {
                            return Err(format!("Missing value for --frames. {USAGE}"));
                        };
                        let parsed = raw
                            .parse::<u64>()
                            .map_err(|_| format!("Invalid --frames value '{raw}'. {USAGE}"))?;
                        if parsed == 0 || parsed > MAX_BENCH_FRAMES {
                            return Err(format!(
                                "--frames must be between 1 and {MAX_BENCH_FRAMES}. {USAGE}"
                            ));
                        }
                        frames = parsed;
                        i += 1;
                    }
                    other => {
                        return Err(format!("Unknown morph bench flag '{other}'. {USAGE}"));
                    }
                }
                i += 1;
            }
            Ok(MorphCmd::Bench { frames, json })
        }
        other => Err(format!("Unknown morph subcommand '{other}'. {USAGE}")),
    }
}

const PRANGRI_FIXTURE_PAIRS: &[(&str, &str)] = &[
    (
        "crates/srx-kit/tests/fixtures/morph_golden_vectors.yaml",
        "prangri/crates/pn-core/tests/fixtures/morph_golden_vectors.yaml",
    ),
    (
        "crates/srx-kit/tests/fixtures/morph_vectors_v1.txt",
        "prangri/.srx/morph-vectors-v1.txt",
    ),
];

fn check_prangri_fixture_parity(repo_root: &Path) -> Result<(), String> {
    for (sharbh_rel, prangri_rel) in PRANGRI_FIXTURE_PAIRS {
        let prangri_path = repo_root.join(prangri_rel);
        if !prangri_path.is_file() {
            println!("NOTE: skipped parity check for missing '{prangri_rel}'.");
            continue;
        }
        let sharbh_path = repo_root.join(sharbh_rel);
        let sharbh_bytes = std::fs::read(&sharbh_path)
            .map_err(|e| format!("Failed reading '{sharbh_rel}': {e}"))?;
        let prangri_bytes = std::fs::read(&prangri_path)
            .map_err(|e| format!("Failed reading '{prangri_rel}': {e}"))?;
        if sharbh_bytes != prangri_bytes {
            return Err(format!(
                "Fixture byte parity mismatch: '{sharbh_rel}' ({} B) != '{prangri_rel}' ({} B).",
                sharbh_bytes.len(),
                prangri_bytes.len()
            ));
        }
    }
    Ok(())
}

fn run_check(repo_root: &Path, skip_site: bool) -> Result<(), String> {
    check_prangri_fixture_parity(repo_root)?;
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

fn run_bench(repo_root: &Path, frames: u64, json: bool) -> Result<(), String> {
    let mut probe_cmd = Command::new("cargo");
    probe_cmd
        .current_dir(repo_root)
        .args(["run", "-q", "-p", "srx", "--", "doctor", "--json"]);
    let probe_out = run_probe_command_bounded(&mut probe_cmd)
        .map_err(|e| format!("Failed to run srx doctor --json: {e}"))?;
    if probe_out.stdout_truncated {
        return Err("srx doctor --json output exceeded cap.".to_owned());
    }
    if !probe_out.status.success() {
        let stderr = String::from_utf8_lossy(&probe_out.stderr);
        return Err(format!(
            "srx doctor --json failed ({}): {}",
            probe_out.status,
            stderr.trim()
        ));
    }
    let host_json = String::from_utf8(probe_out.stdout)
        .map_err(|e| format!("srx doctor --json emitted invalid UTF-8: {e}"))?;
    let host_trimmed = host_json.trim();
    if !(host_trimmed.starts_with('{') && host_trimmed.ends_with('}')) {
        return Err("srx doctor --json did not return a JSON object.".to_owned());
    }

    let tiers = ["flat", "balanced", "layered", "optical"];
    let mut results: Vec<(&'static str, String)> = Vec::with_capacity(tiers.len());
    for tier in tiers {
        let mut bench_cmd = Command::new("cargo");
        bench_cmd.current_dir(repo_root).args([
            "run",
            "-q",
            "-p",
            "srx-ui",
            "--",
            "--headless-bench",
            "--frames",
            &frames.to_string(),
            "--fidelity-profile",
            tier,
            "--backdrop-mode",
            "auto",
            "--json",
        ]);
        let out = run_probe_command_bounded(&mut bench_cmd)
            .map_err(|e| format!("Failed to run srx-ui bench ({tier}): {e}"))?;
        if out.stdout_truncated {
            return Err(format!("srx-ui bench ({tier}) output exceeded cap."));
        }
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "srx-ui bench ({tier}) failed ({}): {}",
                out.status,
                stderr.trim()
            ));
        }
        let body = String::from_utf8(out.stdout)
            .map_err(|e| format!("srx-ui bench ({tier}) emitted invalid UTF-8: {e}"))?;
        let trimmed = body.trim();
        if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
            return Err(format!(
                "srx-ui bench ({tier}) did not return a JSON object."
            ));
        }
        results.push((tier, trimmed.to_owned()));
    }

    if json {
        let mut entries = Vec::with_capacity(results.len());
        for (tier, payload) in &results {
            entries.push(format!("\"{tier}\":{payload}"));
        }
        println!(
            "{{\"os\":\"{}\",\"arch\":\"{}\",\"frames\":{frames},\"host_probe\":{host_trimmed},\"tiers\":{{{}}}}}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            entries.join(",")
        );
    } else {
        println!(
            "Phase-0 Headless Morph Benchmark (os={}, arch={}, frames={frames})",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        println!("tier | elapsed_ms | p50_us | p95_us | p99_us | rss_mib | transitions");
        for (tier, payload) in &results {
            let elapsed = extract_json_object_field(payload, "elapsed_ms").unwrap_or("?");
            let p50 = extract_json_object_field(payload, "p50_us").unwrap_or("?");
            let p95 = extract_json_object_field(payload, "p95_us").unwrap_or("?");
            let p99 = extract_json_object_field(payload, "p99_us").unwrap_or("?");
            let rss_mib = extract_json_object_field(payload, "rss_bytes")
                .map(format_rss_mib)
                .unwrap_or_else(|| "?".to_owned());
            let transitions = extract_json_object_field(payload, "transitions").unwrap_or("?");
            println!(
                "{tier:<8} | {elapsed:>10} | {p50:>6} | {p95:>6} | {p99:>6} | {rss_mib:>7} | {transitions:>11}"
            );
        }
    }
    Ok(())
}

fn format_rss_mib(raw_bytes: &str) -> String {
    let Ok(bytes) = raw_bytes.trim().parse::<u64>() else {
        return "?".to_owned();
    };
    let whole = bytes / 1_048_576;
    let tenths = ((bytes % 1_048_576) * 10) / 1_048_576;
    format!("{whole}.{tenths}")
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
        assert_eq!(
            parse_args(&s(&["bench"])),
            Ok(MorphCmd::Bench {
                frames: DEFAULT_BENCH_FRAMES,
                json: false,
            })
        );
        assert_eq!(
            parse_args(&s(&["bench", "--frames", "60", "--json"])),
            Ok(MorphCmd::Bench {
                frames: 60,
                json: true,
            })
        );
        assert_eq!(parse_args(&s(&["help"])), Ok(MorphCmd::Help));
        assert_eq!(parse_args(&s(&["-h"])), Ok(MorphCmd::Help));
        assert_eq!(parse_args(&s(&["--help"])), Ok(MorphCmd::Help));

        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["bogus"])).is_err());
        assert!(parse_args(&s(&["check", "--bad"])).is_err());
        assert!(parse_args(&s(&["probe", "--bad"])).is_err());
        assert!(parse_args(&s(&["bench", "--frames"])).is_err());
        assert!(parse_args(&s(&["bench", "--frames", "0"])).is_err());
        assert!(parse_args(&s(&["bench", "--frames", "99999"])).is_err());
        assert!(parse_args(&s(&["bench", "--bad"])).is_err());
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

    #[test]
    fn format_rss_mib_formats_integer_tenths_cleanly() {
        assert_eq!(format_rss_mib("0"), "0.0");
        assert_eq!(format_rss_mib("1048576"), "1.0");
        assert_eq!(format_rss_mib("16252928"), "15.5");
        assert_eq!(format_rss_mib("null"), "?");
    }

    #[test]
    fn prangri_fixture_parity_skips_missing_and_detects_drift() {
        let base = std::env::temp_dir().join(format!(
            "srx-morph-parity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::create_dir_all(base.join("crates/srx-kit/tests/fixtures"));
        let _ = std::fs::write(
            base.join("crates/srx-kit/tests/fixtures/morph_golden_vectors.yaml"),
            b"yaml-v1\n",
        );
        let _ = std::fs::write(
            base.join("crates/srx-kit/tests/fixtures/morph_vectors_v1.txt"),
            b"txt-v1\n",
        );
        // Uninitialized submodule skips cleanly.
        assert!(check_prangri_fixture_parity(&base).is_ok());

        let _ = std::fs::create_dir_all(base.join("prangri/crates/pn-core/tests/fixtures"));
        let _ = std::fs::create_dir_all(base.join("prangri/.srx"));
        let _ = std::fs::write(
            base.join("prangri/crates/pn-core/tests/fixtures/morph_golden_vectors.yaml"),
            b"yaml-v1\n",
        );
        let _ = std::fs::write(base.join("prangri/.srx/morph-vectors-v1.txt"), b"txt-v1\n");
        assert!(check_prangri_fixture_parity(&base).is_ok());

        let _ = std::fs::write(
            base.join("prangri/.srx/morph-vectors-v1.txt"),
            b"txt-drifted\n",
        );
        assert!(check_prangri_fixture_parity(&base).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
