#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_drive::{
    DriveRunner, HardwareTier, HardwareTierMetadata, run_ver_plug_01_plugin_ecosystem,
};
use srx_icons::theme::ThemeId;
use srx_ui::{DesktopShell, HeadlessDesktopBackend};
use std::process::ExitCode;

const MAX_TERMINAL_TEXT_BYTES: usize = 16 * 1024;

fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TERMINAL_TEXT_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            c if srx_proto::is_invisible_format(c) => {}
            _ => {
                if !c.is_control() {
                    if out.len().saturating_add(c.len_utf8()) > MAX_TERMINAL_TEXT_BYTES {
                        break;
                    }
                    out.push(c);
                }
            }
        }
    }
    out
}

fn print_help() {
    println!("srx-drive - Sharbh dev/CI headless UI pixeldiff and swatch harness");
    println!("Usage:");
    println!("  srx-drive smoke");
    println!("  srx-drive swatches [--cvd-safe]");
    println!("  srx-drive bench [--frames <N>]");
    println!("  srx-drive def005 [--json] [--hardware-tier <low|mid|high|ci-software>] [--4k]");
    println!("  srx-drive cold-start [--bin-dir <path>] [--runs <N>] [--budget-ms <MS>] [--json]");
    println!(
        "  srx-drive ver-surf-gate [--bin-dir <path>] [--runs <N>] [--budget-ms <MS>] [--output <path>] [--json]"
    );
    println!("  srx-drive ver-plug-01 [--json]");
    println!(
        "  srx-drive workloads [--workload w1|w2|w3|w4|ver-plug-01|ver-surf-01|ver-surf-02|ver-surf-03|ver-surf-04|ver-surf-05|ver-surf-06|ver-surf-07|ver-surf-08|ver-surf-09|ver-surf-10|ver-surf-11|ver-surf-12|ver-surf-13|ver-surf-14|ver-surf-15|ver-surf-16|ver-surf-17|ver-surf-18|ver-surf-19|ver-surf-20|ver-surf-21|ver-surf-22|ver-surf-23|ver-surf-24|ver-surf-25|ver-surf-26|ver-surf-27|ver-surf-28|ver-surf-29|ver-surf-30|ver-surf-31|ver-surf-32|ver-surf-33|ver-surf-34|ver-surf-35|ver-surf-36|ver-surf-37|ver-surf-38|ver-surf-39|ver-surf-40|ver-surf-41|ver-surf-42|ver-surf-43|ver-surf-44|ver-surf-45|ver-surf-46|ver-surf-47|ver-surf-48|ver-surf-49|ver-surf-50|ver-surf-51|ver-surf-52|ver-surf-53|ver-surf-54|ver-surf-55|ver-surf-56|ver-surf-57|ver-surf-58|ver-surf-59|ver-surf-60|ver-surf-61|ver-surf-62|ver-surf-63|ver-surf-64|ver-surf-65|ver-surf-66|ver-surf-67|ver-surf-69|ver-surf-70|ver-surf-71|ver-surf-72|ver-surf-73|ver-surf-74|ver-surf-75|ver-surf-76|ver-surf-77|ver-surf-78|ver-surf-85|ver-surf-86|ver-surf-87|ver-surf-88|ver-surf-89|ver-surf-90|ver-surf-91|ver-surf-92|ver-surf-94|ver-surf-95|ver-surf-96|ver-surf-97|all] [--json]"
    );
    println!(
        "  srx-drive send --sock <path> <ping|render|morph|swatches|bench|workloads|telemetry>"
    );
    println!("  srx-drive serve --sock <path> [--requests <N>] [--kiosk-tv] [--theme <slug>]");
    println!("  srx-drive --version | --help");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return Ok(());
    };
    let runner = DriveRunner::new();

    match cmd {
        "--help" | "-h" => {
            if args.len() > 1 {
                return Err(format!("unexpected option for --help: {}", args[1]));
            }
            print_help();
            Ok(())
        }
        "--version" | "-V" => {
            if args.len() > 1 {
                return Err(format!("unexpected option for --version: {}", args[1]));
            }
            println!("srx-drive {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "smoke" => {
            if args.len() > 1 {
                return Err(format!("unexpected option for smoke: {}", args[1]));
            }
            let mut shell = DesktopShell::new(
                Box::new(HeadlessDesktopBackend::default()),
                false,
                ThemeId::SharbhDark,
            );
            let report = runner
                .run_morph_stability(&mut shell, 50)
                .map_err(|e| e.to_string())?;
            println!(
                "srx-drive smoke: cycles={} mode_diff_ratio={:.4} webviews={}",
                report.cycles, report.mode_diff_ratio, report.webviews
            );
            Ok(())
        }
        "swatches" => {
            let mut cvd_safe = false;
            for arg in &args[1..] {
                if arg == "--cvd-safe" {
                    cvd_safe = true;
                } else {
                    return Err(format!("unknown swatches option: {arg}"));
                }
            }
            let report = runner
                .run_swatch_audit_cvd(cvd_safe)
                .map_err(|e| e.to_string())?;
            println!(
                "srx-drive swatches: themes={} distinct={} cvd_safe={} list={}",
                report.theme_count,
                report.distinct_sheets,
                cvd_safe,
                report.slugs.join(",")
            );
            Ok(())
        }
        "bench" => {
            let frames: u64 = match args.len() {
                1 => 1000,
                3 if args[1] == "--frames" => args[2]
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --frames value: {}", args[2]))?,
                _ => return Err("usage: srx-drive bench [--frames <N>]".to_owned()),
            };
            let report = runner
                .run_bench(frames, ThemeId::SharbhDark)
                .map_err(|e| e.to_string())?;
            println!(
                "srx-drive bench: frames={} theme={} elapsed_ms={}",
                report.frames, report.theme_slug, report.elapsed_ms
            );
            Ok(())
        }
        "cold-start" => {
            let mut bin_dir: Option<std::path::PathBuf> = None;
            let mut runs: u32 = srx_drive::DEFAULT_COLD_START_RUNS;
            let mut budget_ms: u64 = srx_drive::SUBLIME_COLD_START_BUDGET_MS;
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => json = true,
                    "--bin-dir" => {
                        let Some(val) = args.get(i + 1) else {
                            return Err("missing value for --bin-dir".to_owned());
                        };
                        if val.is_empty() || val.chars().any(char::is_control) {
                            return Err("invalid --bin-dir value".to_owned());
                        }
                        bin_dir = Some(std::path::PathBuf::from(val));
                        i += 1;
                    }
                    "--runs" => {
                        let Some(val) = args.get(i + 1) else {
                            return Err("missing value for --runs".to_owned());
                        };
                        runs = val
                            .parse::<u32>()
                            .map_err(|_| format!("invalid --runs value: {val}"))?;
                        if runs == 0 || runs > 25 {
                            return Err(format!("--runs must be in 1..=25, got {runs}"));
                        }
                        i += 1;
                    }
                    "--budget-ms" => {
                        let Some(val) = args.get(i + 1) else {
                            return Err("missing value for --budget-ms".to_owned());
                        };
                        budget_ms = val
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --budget-ms value: {val}"))?;
                        if budget_ms == 0 || budget_ms > 60_000 {
                            return Err(format!(
                                "--budget-ms must be in 1..=60000, got {budget_ms}"
                            ));
                        }
                        i += 1;
                    }
                    other => return Err(format!("unknown cold-start option: {other}")),
                }
                i += 1;
            }
            let report = runner
                .run_ver_surf_71_strict(bin_dir.as_deref(), runs, budget_ms)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "srx-drive cold-start: srx_ui_ms={} srx_ms={} budget_ms={} warm_ms={} passed={}",
                    report.srx_ui_exec_ms.unwrap_or(report.cold_ms),
                    report.srx_exec_ms.unwrap_or(report.cold_ms),
                    budget_ms,
                    report.warm_ms,
                    report.passed
                );
            }
            if report.passed {
                Ok(())
            } else {
                Err("cold-start budget exceeded or binary exited non-zero".to_owned())
            }
        }
        "ver-surf-gate" => run_ver_surf_gate_cli(&runner, &args[1..]),
        "workloads" => {
            let mut target = "all";
            let mut json = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => json = true,
                    "--workload" => {
                        let Some(val) = args.get(i + 1) else {
                            return Err("missing value for --workload".to_owned());
                        };
                        target = val.as_str();
                        i += 1;
                    }
                    other => {
                        return Err(format!("unknown workloads option: {other}"));
                    }
                }
                i += 1;
            }
            match target {
                "w1" => {
                    let r = runner.run_w1().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive w1: cold_us={} warm_us={} idle_hz={} passed={}",
                            r.cold_first_frame_us, r.warm_frame_us, r.idle_tick_hz, r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload w1 failed".to_owned())
                    }
                }
                "w2" => {
                    let r = runner.run_w2().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive w2: keystrokes={} focused={} untouched={} violations={} passed={}",
                            r.keystrokes,
                            r.focused_paints,
                            r.untouched_paints,
                            r.budget_violations,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload w2 failed".to_owned())
                    }
                }
                "w3" => {
                    let r = runner.run_w3().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive w3: pty_lines={} diff_files={} a11y_batches={} focus_flushes={} passed={}",
                            r.pty_lines,
                            r.diff_files,
                            r.a11y_batches,
                            r.immediate_focus_flushes,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload w3 failed".to_owned())
                    }
                }
                "w4" => {
                    let r = runner.run_w4().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive w4: glyph_frames={} morph_cycles={} diff_ratio={:.4} webviews={} passed={}",
                            r.glyph_frames, r.morph_cycles, r.mode_diff_ratio, r.webviews, r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload w4 failed".to_owned())
                    }
                }
                "ver-surf-30" => {
                    let r = runner.run_ver_surf_30().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-30: frames={} tripped={} software={} bytes={} passed={}",
                            r.frames,
                            r.breaker_tripped,
                            r.software_fallback_active,
                            r.frame_bytes,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-30 failed".to_owned())
                    }
                }
                "ver-surf-33" => {
                    let r = runner.run_ver_surf_33().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-33: captures={} pruned={} bytes={}/{} leaks={} watchdog={} dormant_alerts={} passed={}",
                            r.captures_written,
                            r.pruned_files,
                            r.remaining_dir_bytes,
                            r.cap_bytes,
                            r.canary_leaks,
                            r.watchdog_sample_recorded,
                            r.dormant_alerts,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-33 failed".to_owned())
                    }
                }
                "ver-surf-34" => {
                    let r = runner.run_ver_surf_34().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-34: specs={} glyphs={} unique={} svg_bytes={} min_ratio_x100={} aa={} aaa_hc={} passed={}",
                            r.theme_specs_checked,
                            r.glyphs_checked,
                            r.unique_glyph_ids,
                            r.embedded_svg_bytes,
                            r.min_fg_canvas_contrast_x100,
                            r.wcag_aa_all_passed,
                            r.wcag_aaa_hc_passed,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-34 failed".to_owned())
                    }
                }
                "ver-surf-36" => {
                    let r = runner.run_ver_surf_36().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-36: preedit={} vim_normal={} zwj={} focus_flushes={} passed={}",
                            r.preedit_rev_unchanged,
                            r.vim_normal_ime_suspended,
                            r.zwj_single_step,
                            r.a11y_immediate_flushes,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-36 failed".to_owned())
                    }
                }
                "ver-surf-44" => {
                    let r = runner.run_ver_surf_44().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-44: reasons={} budget={} intact={} elapsed_us={} passed={}",
                            r.all_four_reasons_covered,
                            r.failover_within_budget,
                            r.auth_and_manifest_intact,
                            r.elapsed_us,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-44 failed".to_owned())
                    }
                }
                "ver-surf-49" => {
                    let r = runner.run_ver_surf_49().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-49: minutes={} max_shift_px={} stale={} denied={} scc={} hz={} passed={}",
                            r.simulated_minutes,
                            r.max_abs_oled_shift_px,
                            r.stale_escalated,
                            r.kiosk_mutating_denied,
                            r.dpad_single_scc,
                            r.kiosk_tick_hz,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-49 failed".to_owned())
                    }
                }
                "ver-surf-55" => {
                    let r = runner.run_ver_surf_55().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-55: lines={} scroll_us={} type_echo_us={} fuzzy_us={} candidates={} matches={} strict={} passed={}",
                            r.lines,
                            r.scroll_median_us,
                            r.type_echo_median_us,
                            r.fuzzy_median_us,
                            r.fuzzy_candidates,
                            r.fuzzy_matches,
                            r.strict_budgets_met,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-55 failed".to_owned())
                    }
                }
                "ver-surf-58" => {
                    let r = runner.run_ver_surf_58().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-58: homograph={} bidi={} smb_unc={} traversal={} ssrf={} safe={} passed={}",
                            r.homograph_warned,
                            r.bidi_warned,
                            r.smb_and_unc_blocked,
                            r.traversal_blocked,
                            r.preview_ssrf_blocked,
                            r.safe_links_allowed,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-58 failed".to_owned())
                    }
                }
                "ver-surf-60" => {
                    let r = runner.run_ver_surf_60().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-60: nodes={} cycles={} layout_us={} paint_us={} cache_ok={} sanitized={} passed={}",
                            r.nodes,
                            r.cycle_edges,
                            r.layout_us,
                            r.paint_us,
                            r.cache_hit_identical,
                            r.dangerous_directives_stripped,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-60 failed".to_owned())
                    }
                }
                "ver-surf-07" => {
                    let r = runner.run_ver_surf_07().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-07: non_ui_rejected={} oversize={} flood_killed={} occluded={} webviews_zero={} passed={}",
                            r.non_ui_scheme_rejected,
                            r.oversize_frame_rejected,
                            r.flood_terminated_mount,
                            r.approval_occludes_webview,
                            r.zero_webviews,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-07 failed".to_owned())
                    }
                }
                "ver-surf-62" => {
                    let r = runner.run_ver_surf_62().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-62: redacted={} digest={} canary_blocked={} kiosk_denied={} passed={}",
                            r.paths_redacted,
                            r.digest_confirmed,
                            r.canary_secret_blocked,
                            r.kiosk_submission_denied,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-62 failed".to_owned())
                    }
                }
                "ver-surf-19" => {
                    let r = runner.run_ver_surf_19().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-19: human_ok={} ttl_ms={} pause_ok={} restored={} expired_cleared={} expired_rejected={} passed={}",
                            r.last_turn_human_preserved,
                            r.toast_ttl_ms,
                            r.pause_held_countdown,
                            r.undo_restored_hunks,
                            r.cumulative_expired_cleared,
                            r.expired_restore_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-19 failed".to_owned())
                    }
                }
                "ver-surf-20" => {
                    let r = runner.run_ver_surf_20().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-20: lsp_first={} zeta2_first={} explicit={} ctrl_space={} passed={}",
                            r.lsp_first_ok,
                            r.zeta2_first_ok,
                            r.explicit_only_ok,
                            r.ctrl_space_reserved_all_modes,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-20 failed".to_owned())
                    }
                }
                "ver-surf-21" => {
                    let r = runner.run_ver_surf_21().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-21: segments={} bytes={} tokens={} exact={} tps_ok={} clamped={} passed={}",
                            r.segment_count,
                            r.total_bytes,
                            r.total_tokens,
                            r.exact_totals_match,
                            r.live_tps_ok,
                            r.invalid_tps_clamped,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-21 failed".to_owned())
                    }
                }
                "ver-surf-22" => {
                    let r = runner.run_ver_surf_22().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-22: dark_aa={} light_aa={} chunks={} no_overlap={} sanitized={} max_us={} budget={} passed={}",
                            r.dark_contrast_aa_ok,
                            r.light_contrast_aa_ok,
                            r.stream_chunks,
                            r.zero_node_overlaps,
                            r.sanitized_ok,
                            r.max_chunk_us,
                            r.frame_budget_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-22 failed".to_owned())
                    }
                }
                "ver-surf-23" => {
                    let r = runner.run_ver_surf_23().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-23: metrics={} cap={} bounded={} evicted={} zero_clamped={} source_ok={} passed={}",
                            r.metrics_checked,
                            r.max_samples_cap,
                            r.all_rings_bounded,
                            r.oldest_evicted_ok,
                            r.zero_cap_clamped_ok,
                            r.source_tag_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-23 failed".to_owned())
                    }
                }
                "ver-surf-27" => {
                    let r = runner.run_ver_surf_27().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-27: occluded_modal={} lifo={} toast_protected={} approval_protected={} approval_occludes={} passed={}",
                            r.webview_occluded_on_modal,
                            r.lifo_pop_order_ok,
                            r.undo_toast_esc_protected,
                            r.approval_card_esc_protected,
                            r.approval_card_occludes_webview,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-27 failed".to_owned())
                    }
                }
                "ver-surf-28" => {
                    let r = runner.run_ver_surf_28().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-28: init_wv={} mcp_ok={} after_wv={} dormant_hz={} wakes={} passed={}",
                            r.initial_webviews,
                            r.mcp_mounted_ok,
                            r.webviews_after_mcp,
                            r.dormant_tick_hz,
                            r.dormant_wakes,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-28 failed".to_owned())
                    }
                }
                "ver-surf-29" => {
                    let r = runner.run_ver_surf_29().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-29: roundtrip={} mode_0600={} corrupt_bak={} mismatch_bak={} passed={}",
                            r.roundtrip_ok,
                            r.mode_0600_ok,
                            r.corrupt_rotated_ok,
                            r.mismatch_rotated_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-29 failed".to_owned())
                    }
                }
                "ver-surf-31" => {
                    let r = runner.run_ver_surf_31().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-31: first_ok={} tripped={} sw={} telemetry={} sw_frame={} dirty_ok={} passed={}",
                            r.first_reset_recovered,
                            r.third_reset_tripped,
                            r.software_fallback_active,
                            r.telemetry_recorded,
                            r.software_frame_ok,
                            r.dirty_buffer_recovered,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-31 failed".to_owned())
                    }
                }
                "ver-surf-32" => {
                    let r = runner.run_ver_surf_32().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-32: n1={} n2_rejected={} major_rejected={} shm_rebind={} torn_rejected={} passed={}",
                            r.n1_skew_ok,
                            r.n2_rejected,
                            r.major_mismatch_rejected,
                            r.shm_rebind_ok,
                            r.torn_seqlock_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-32 failed".to_owned())
                    }
                }
                "ver-surf-37" => {
                    let r = runner.run_ver_surf_37().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-37: cycle={} shift_tab={} url_untrusted={} cards={} passed={}",
                            r.cycle_order_safe,
                            r.shift_tab_bound_all_modes,
                            r.untrusted_url_mention_distinct,
                            r.thread_card_kinds_count,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-37 failed".to_owned())
                    }
                }
                "ver-surf-38" => {
                    let r = runner.run_ver_surf_38().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-38: word={} line={} hunk={} stale_cancel={} rollback={} corrupt_rej={} passed={}",
                            r.word_accept_ok,
                            r.line_accept_ok,
                            r.hunk_accept_ok,
                            r.stale_rev_cancelled,
                            r.checkpoint_rollback_ok,
                            r.corrupt_checkpoint_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-38 failed".to_owned())
                    }
                }
                "ver-surf-39" => {
                    let r = runner.run_ver_surf_39().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-39: buckets={} nav_bf={} nav_trunc={} nav_cap={} cas_rej={} passed={}",
                            r.walkthrough_buckets_ok,
                            r.nav_back_forward_ok,
                            r.nav_branch_truncate_ok,
                            r.nav_bounded_cap_ok,
                            r.cas_stale_rev_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-39 failed".to_owned())
                    }
                }
                "ver-surf-65" => {
                    let r = runner.run_ver_surf_65().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-65: mdm_lock={} fallback={} alias={} cvd_preset={} capsules={} bytes={} budget={} passed={}",
                            r.mdm_lock_wins,
                            r.unknown_slug_fallback_ok,
                            r.deprecated_alias_flagged,
                            r.cvd_preset_enabled,
                            r.safety_capsules_count,
                            r.static_table_bytes,
                            r.static_budget_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-65 failed".to_owned())
                    }
                }
                "ver-surf-40" => {
                    let r = runner.run_ver_surf_40().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-40: collapsed={} osc={} scrubbed={} pill={} passed={}",
                            r.command_block_collapsed_ok,
                            r.osc_beacons_flushed_ok,
                            r.ask_agent_secret_scrubbed,
                            r.preview_pill_guard_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-40 failed".to_owned())
                    }
                }
                "ver-surf-41" => {
                    let r = runner.run_ver_surf_41().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-41: deep_link={} dwell_deny={} options={} preview={} passed={}",
                            r.deep_link_allow_ok,
                            r.deep_link_dwell_and_denylist_ok,
                            r.approval_options_count,
                            r.preview_markdown_and_cap_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-41 failed".to_owned())
                    }
                }
                "ver-surf-59" => {
                    let r = runner.run_ver_surf_59().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-59: paths={} paste={} bomb={} exif={} dormant={} passed={}",
                            r.sensitive_paths_blocked,
                            r.paste_escape_and_secret_blocked,
                            r.image_bomb_and_dim_blocked,
                            r.jpeg_exif_stripped,
                            r.dormant_tab_zero_hz,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-59 failed".to_owned())
                    }
                }
                "ver-surf-66" => {
                    let r = runner.run_ver_surf_66().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-66: fallback={} ansi={} static_ok={} distinct={} passed={}",
                            r.terminal_fallback_matrix_ok,
                            r.ansi_sgr_format_ok,
                            r.static_table_under_20kib,
                            r.swatch_dark_light_distinct,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-66 failed".to_owned())
                    }
                }
                "ver-surf-01" => {
                    let r = runner.run_ver_surf_01().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-01: fixtures={} roundtripped={} invalid_bnd={} oob={} zero_mismatch={} passed={}",
                            r.fixtures_checked,
                            r.offsets_roundtripped,
                            r.invalid_boundary_rejected,
                            r.out_of_bounds_rejected,
                            r.zero_mismatches,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-01 failed".to_owned())
                    }
                }
                "ver-surf-02" => {
                    let r = runner.run_ver_surf_02().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-02: stale={} overlap={} unchanged={} disjoint={} mc_norm={} passed={}",
                            r.stale_rev_rejected,
                            r.overlapping_batch_rejected,
                            r.bytes_unchanged_on_error,
                            r.disjoint_batch_ok,
                            r.multi_cursor_norm_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-02 failed".to_owned())
                    }
                }
                "ver-surf-03" => {
                    let r = runner.run_ver_surf_03().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-03: normal={} skipped={} keymaps={} elapsed_us={} passed={}",
                            r.normal_line_highlighted,
                            r.oversized_minified_skipped,
                            r.all_three_keymaps_ok,
                            r.elapsed_us,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-03 failed".to_owned())
                    }
                }
                "ver-surf-04" => {
                    let r = runner.run_ver_surf_04().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-04: goto={} hud={} jump={} leaders={} passed={}",
                            r.goto_forms_ok,
                            r.leader_hud_ok,
                            r.jump_labels_single_and_two_key_ok,
                            r.leader_keys_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-04 failed".to_owned())
                    }
                }
                "ver-surf-08" => {
                    let r = runner.run_ver_surf_08().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-08: nodes={} destructive={} empty_safe={} bad_mime={} passed={}",
                            r.structured_nodes_count,
                            r.destructive_action_preserved,
                            r.empty_fallback_safe,
                            r.invalid_mime_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-08 failed".to_owned())
                    }
                }
                "ver-surf-09" => {
                    let r = runner.run_ver_surf_09().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-09: ssh_tui={} non_tty_cli={} ascii={} explicit={} passed={}",
                            r.ssh_selects_tui,
                            r.non_tty_selects_cli,
                            r.no_color_and_dumb_force_ascii,
                            r.explicit_override_wins,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-09 failed".to_owned())
                    }
                }
                "ver-surf-16" => {
                    let r = runner.run_ver_surf_16().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-16: glyphs={} license={} bmp={} ascii={} a11y={} passed={}",
                            r.glyphs_audited,
                            r.all_licenses_valid,
                            r.all_bmp_unicode_valid,
                            r.all_ascii_valid,
                            r.all_a11y_labels_valid,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-16 failed".to_owned())
                    }
                }
                "ver-surf-26" => {
                    let r = runner.run_ver_surf_26().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-26: cycles={} alt={} preserved={} kiosk_locked={} passed={}",
                            r.morph_cycles,
                            r.mode_alternated_ok,
                            r.change_id_and_state_preserved,
                            r.kiosk_morph_blocked,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-26 failed".to_owned())
                    }
                }
                "ver-surf-50" => {
                    let r = runner.run_ver_surf_50().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-50: overscan={} oled={} scc={} scrub={} stale_ro={} passed={}",
                            r.overscan_1080p_and_4k_ok,
                            r.oled_shift_bounded,
                            r.tarjan_scc_ok,
                            r.secrets_and_ansi_scrubbed,
                            r.stale_and_readonly_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-50 failed".to_owned())
                    }
                }
                "ver-surf-05" => {
                    let r = runner.run_ver_surf_05().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-05: matrix={} cold_idle={} damage={} untouched={} violations={} passed={}",
                            r.os_backend_matrix_ok,
                            r.cold_start_and_idle_ok,
                            r.focused_only_damage_ok,
                            r.untouched_paints,
                            r.budget_violations,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-05 failed".to_owned())
                    }
                }
                "ver-surf-06" => {
                    let r = runner.run_ver_surf_06().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-06: lines={} batches={} interval_ms={} rate_ok={} osc133={} passed={}",
                            r.pty_lines,
                            r.a11y_batches,
                            r.min_interval_ms,
                            r.rate_within_10_to_15_hz,
                            r.osc133_flattened_clean,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-06 failed".to_owned())
                    }
                }
                "ver-surf-10" => {
                    let r = runner.run_ver_surf_10().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-10: ssrf_blocked={} localhost_ok={} pin_token={} passed={}",
                            r.metadata_ssrf_blocked,
                            r.localhost_preview_allowed,
                            r.pin_and_css_token_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-10 failed".to_owned())
                    }
                }
                "ver-surf-12" => {
                    let r = runner.run_ver_surf_12().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-12: w390={} w768={} w1440={} canvas2d={} icons={} passed={}",
                            r.compact_390_ok,
                            r.medium_768_ok,
                            r.expanded_1440_ok,
                            r.forced_canvas2d_ok,
                            r.icon_a11y_labels_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-12 failed".to_owned())
                    }
                }
                "ver-surf-15" => {
                    let r = runner.run_ver_surf_15().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-15: overscan={} visited={} cycle={} tv_ro={} passed={}",
                            r.overscan_1080p_and_4k_ok,
                            r.dpad_visited_tiles,
                            r.dpad_full_cycle_ok,
                            r.tv_mutation_denied,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-15 failed".to_owned())
                    }
                }
                "ver-surf-25" => {
                    let r = runner.run_ver_surf_25().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-25: roundtrip={} bounded={} deny_cdp={} passed={}",
                            r.postcard_roundtrip_ok,
                            r.bounded_summary_fields_ok,
                            r.unknown_cdp_field_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-25 failed".to_owned())
                    }
                }
                "ver-surf-48" => {
                    let r = runner.run_ver_surf_48().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-48: n4_14_12={} n4_10_12={} n5_rej={} major2_rej={} passed={}",
                            r.compat_n4_1_4_to_1_2_ok,
                            r.compat_n4_1_0_to_1_2_ok,
                            r.skew_n5_rejected,
                            r.major_2_0_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-48 failed".to_owned())
                    }
                }
                "ver-surf-17" => {
                    let r = runner.run_ver_surf_17().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-17: postcard={} json={} push_cap={} deny_unknown={} ttl={} passed={}",
                            r.all_postcard_roundtrips_ok,
                            r.all_json_roundtrips_ok,
                            r.push_box_cap_enforced,
                            r.unknown_fields_rejected,
                            r.ttl_constants_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-17 failed".to_owned())
                    }
                }
                "ver-surf-35" => {
                    let r = runner.run_ver_surf_35().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-35: linkage={} exclusion={} deep_link={} passed={}",
                            r.forbidden_linkage_enforced,
                            r.release_exclusion_enforced,
                            r.deep_link_guard_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-35 failed".to_owned())
                    }
                }
                "ver-surf-42" => {
                    let r = runner.run_ver_surf_42().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-42: gzip={}B valid={} under_warn={} bad_tok={} slow_fail={} no_fallback={} passed={}",
                            r.valid_bundle_gzip_bytes,
                            r.valid_bundle_passed,
                            r.under_warn_target,
                            r.forbidden_web_tokens_rejected,
                            r.slow_failover_rejected,
                            r.missing_fallback_markers_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-42 failed".to_owned())
                    }
                }
                "ver-surf-51" => {
                    let r = runner.run_ver_surf_51().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-51: host={} json={} invalid_rej={} rss_budget={} vmrss={} passed={}",
                            r.host_metadata_valid,
                            r.metadata_json_roundtrip_ok,
                            r.invalid_metadata_rejected,
                            r.rss_leak_budgets_enforced,
                            r.proc_vmrss_parser_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-51 failed".to_owned())
                    }
                }
                "ver-surf-52" => {
                    let r = runner.run_ver_surf_52().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-52: manifest={} tamper_field={} receipt={} tamper_digest={} passed={}",
                            r.manifest_roundtrip_ok,
                            r.tampered_manifest_field_rejected,
                            r.receipt_roundtrip_ok,
                            r.tampered_digest_detected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-52 failed".to_owned())
                    }
                }
                "ver-surf-53" => {
                    let r = runner.run_ver_surf_53().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-53: fail_closed={} localhost_ok={} stale_epoch={} passed={}",
                            r.preview_proxy_fail_closed_ok,
                            r.preview_localhost_allowed_ok,
                            r.stale_epoch_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-53 failed".to_owned())
                    }
                }
                "ver-surf-61" => {
                    let r = runner.run_ver_surf_61().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-61: compact={} plan_layout={} ro_dispatch={} ssh_tui={} passed={}",
                            r.compact_mobile_metrics_ok,
                            r.offline_plan_layout_ok,
                            r.readonly_dispatch_blocked,
                            r.ssh_tui_fallback_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-61 failed".to_owned())
                    }
                }
                "ver-surf-11" => {
                    let r = runner.run_ver_surf_11().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-11: no_storage={} no_cookie={} no_inline={} logout={} passed={}",
                            r.no_browser_storage_tokens,
                            r.no_set_cookie_headers,
                            r.no_inline_script_or_style,
                            r.logout_revokes_session,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-11 failed".to_owned())
                    }
                }
                "ver-surf-13" => {
                    let r = runner.run_ver_surf_13().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-13: expired={} replay={} bio={} revoked={} passed={}",
                            r.expired_ticket_rejected,
                            r.valid_ticket_replay_rejected,
                            r.biometric_required_enforced,
                            r.revoked_device_blocked,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-13 failed".to_owned())
                    }
                }
                "ver-surf-14" => {
                    let r = runner.run_ver_surf_14().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-14: stylus={} manifest={} passed={}",
                            r.stylus_dedup_and_drain_ok, r.transfer_manifest_roundtrip_ok, r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-14 failed".to_owned())
                    }
                }
                "ver-surf-24" => {
                    let r = runner.run_ver_surf_24().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-24: incomplete_rej={} complete_ok={} ed25519={} tamper_rej={} passed={}",
                            r.incomplete_card_rejected,
                            r.complete_card_accepted,
                            r.ed25519_receipt_verified,
                            r.tampered_receipt_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-24 failed".to_owned())
                    }
                }
                "ver-surf-43" => {
                    let r = runner.run_ver_surf_43().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-43: doc_hdrs={} worker_csp={} airgap={} remote_ref={} occlude={} passed={}",
                            r.document_headers_isolated,
                            r.worker_csp_pinned_relay,
                            r.airgap_and_bad_relays_blocked,
                            r.remote_bind_refused,
                            r.approval_occludes_iframe,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-43 failed".to_owned())
                    }
                }
                "ver-surf-45" => {
                    let r = runner.run_ver_surf_45().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-45: symbols={} version={} lifecycle={} bad_handle={} passed={}",
                            r.eight_c_abi_symbols_frozen,
                            r.abi_version_matches,
                            r.opaque_handle_lifecycle_ok,
                            r.invalid_handle_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-45 failed".to_owned())
                    }
                }
                "ver-surf-46" => {
                    let r = runner.run_ver_surf_46().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-46: suspend={} net_change={} bad_phase={} destroy={} passed={}",
                            r.background_and_suspend_ok,
                            r.network_change_ok,
                            r.invalid_phase_rejected,
                            r.clean_destroy_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-46 failed".to_owned())
                    }
                }
                "ver-surf-56" => {
                    let r = runner.run_ver_surf_56().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-56: echo={} secret={} replay={} offline_deny={} passed={}",
                            r.speculative_echo_reverted,
                            r.secret_draft_blocked,
                            r.idempotent_single_replay_ok,
                            r.offline_non_reversible_denied,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-56 failed".to_owned())
                    }
                }
                "ver-surf-67" => {
                    let r = runner.run_ver_surf_67().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-67: ttl={} replay_tamper={} sas={} slug={} cam={} ip_rl={} passed={}",
                            r.ttl_over_120s_rejected,
                            r.ticket_replay_and_tamper_rejected,
                            r.sas_mismatch_e04,
                            r.single_use_slug_ok,
                            r.camera_abort_e05,
                            r.ip_rate_limit_enforced,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-67 failed".to_owned())
                    }
                }
                "ver-surf-85" => {
                    #[cfg(feature = "index-workloads")]
                    {
                        let r = runner.run_ver_surf_85().map_err(|e| e.to_string())?;
                        if json {
                            println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                        } else {
                            println!(
                                "srx-drive ver-surf-85: bare_pages={} srx={} logseq={} thread_first={} passed={}",
                                r.bare_pages_not_vault,
                                r.srx_marker_detected,
                                r.logseq_marker_detected,
                                r.thread_first_default_intact,
                                r.passed
                            );
                        }
                        if r.passed {
                            Ok(())
                        } else {
                            Err("workload ver-surf-85 failed".to_owned())
                        }
                    }
                    #[cfg(not(feature = "index-workloads"))]
                    {
                        Err("workload 'ver-surf-85' requires --features index-workloads".to_owned())
                    }
                }
                "ver-surf-86" => {
                    let r = runner.run_ver_surf_86().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-86: readme={} plan={} sync={} fallback={} passed={}",
                            r.readme_prose_ok,
                            r.plan_task_prose_ok,
                            r.sync_markers_preserved,
                            r.oversized_raw_fallback,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-86 failed".to_owned())
                    }
                }
                "ver-surf-87" => {
                    #[cfg(feature = "index-workloads")]
                    {
                        let r = runner.run_ver_surf_87().map_err(|e| e.to_string())?;
                        if json {
                            println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                        } else {
                            println!(
                                "srx-drive ver-surf-87: flat={} sqli={} datalog={} view={} backlinks={} passed={}",
                                r.flat_query_ok,
                                r.sql_injection_blocked,
                                r.datalog_deferred,
                                r.view_lambda_forbidden,
                                r.backlinks_capped_100,
                                r.passed
                            );
                        }
                        if r.passed {
                            Ok(())
                        } else {
                            Err("workload ver-surf-87 failed".to_owned())
                        }
                    }
                    #[cfg(not(feature = "index-workloads"))]
                    {
                        Err("workload 'ver-surf-87' requires --features index-workloads".to_owned())
                    }
                }
                "ver-surf-88" => {
                    #[cfg(feature = "index-workloads")]
                    {
                        let r = runner.run_ver_surf_88().map_err(|e| e.to_string())?;
                        if json {
                            println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                        } else {
                            println!(
                                "srx-drive ver-surf-88: cas={} secret={} reindex={} passed={}",
                                r.blake3_cas_mismatch_detected,
                                r.secret_matcher_pauses_autosave,
                                r.single_file_reindex_ok,
                                r.passed
                            );
                        }
                        if r.passed {
                            Ok(())
                        } else {
                            Err("workload ver-surf-88 failed".to_owned())
                        }
                    }
                    #[cfg(not(feature = "index-workloads"))]
                    {
                        Err("workload 'ver-surf-88' requires --features index-workloads".to_owned())
                    }
                }
                "ver-surf-89" => {
                    let r = runner.run_ver_surf_89().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-89: embeds={} shift_tab={} tab={} passed={}",
                            r.static_embeds_zero_exec,
                            r.shift_tab_composer_guard,
                            r.outliner_tab_editor_indent,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-89 failed".to_owned())
                    }
                }
                "ver-surf-90" => {
                    let r = runner.run_ver_surf_90().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-90: regions6={} tv_unavail={} tui_render={} passed={}",
                            r.part_region_count_six,
                            r.tv_kiosk_block_stack_unavailable,
                            r.tui_renders_80x24_and_120x30,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-90 failed".to_owned())
                    }
                }
                "ver-surf-91" => {
                    let r = runner.run_ver_surf_91().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-91: ssr={} rej={} png={} wasm={} passed={}",
                            r.ssr_zero_js_and_zero_storage,
                            r.svg_and_traversal_rejected,
                            r.png_asset_accepted,
                            r.wasm_abi_v1_parse_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-91 failed".to_owned())
                    }
                }
                "ver-surf-92" => {
                    let r = runner.run_ver_surf_92().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-92: cabi={} postcard={} draft={} logseq={} passed={}",
                            r.c_abi_lifecycle_ok,
                            r.postcard_tail_discriminants_ok,
                            r.offline_draft_guards_ok,
                            r.logseq_importer_guards_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-92 failed".to_owned())
                    }
                }
                "ver-surf-94" => {
                    #[cfg(feature = "index-workloads")]
                    {
                        let r = runner.run_ver_surf_94().map_err(|e| e.to_string())?;
                        if json {
                            println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                        } else {
                            println!(
                                "srx-drive ver-surf-94: datalog={} view_forbidden={} org={} passed={}",
                                r.stratified_datalog_ok,
                                r.view_lambda_forbidden,
                                r.org_outliner_roundtrip_ok,
                                r.passed
                            );
                        }
                        if r.passed {
                            Ok(())
                        } else {
                            Err("workload ver-surf-94 failed".to_owned())
                        }
                    }
                    #[cfg(not(feature = "index-workloads"))]
                    {
                        Err("workload 'ver-surf-94' requires --features index-workloads".to_owned())
                    }
                }
                "ver-surf-95" => {
                    #[cfg(feature = "index-workloads")]
                    {
                        let r = runner.run_ver_surf_95().map_err(|e| e.to_string())?;
                        if json {
                            println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                        } else {
                            println!(
                                "srx-drive ver-surf-95: sm2={} layout={} web_zero_js={} passed={}",
                                r.sm2_bounds_and_isolation_ok,
                                r.force_layout_deterministic_ok,
                                r.web_srs_and_graph_zero_js_ok,
                                r.passed
                            );
                        }
                        if r.passed {
                            Ok(())
                        } else {
                            Err("workload ver-surf-95 failed".to_owned())
                        }
                    }
                    #[cfg(not(feature = "index-workloads"))]
                    {
                        Err("workload 'ver-surf-95' requires --features index-workloads".to_owned())
                    }
                }
                "ver-surf-96" => {
                    let r = runner.run_ver_surf_96().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-96: board={} edn={} pdf={} passed={}",
                            r.whiteboard_yaml_and_caps_ok,
                            r.edn_passive_strip_ok,
                            r.pdf_sidecar_and_paths_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-96 failed".to_owned())
                    }
                }
                "ver-surf-97" => {
                    let r = runner.run_ver_surf_97().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-97: embed={} wit={} mediate={} mobile={} passed={}",
                            r.live_embed_policy_ok,
                            r.wasi_outliner_world_ok,
                            r.plugin_patch_mediation_ok,
                            r.mobile_srs_tail_and_cabi_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-97 failed".to_owned())
                    }
                }
                "ver-surf-98" => {
                    let r = runner.run_ver_surf_98().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-98: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-98 failed".to_owned())
                    }
                }
                "ver-surf-99" => {
                    let r = runner.run_ver_surf_99().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-99: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-99 failed".to_owned())
                    }
                }
                "ver-surf-100" => {
                    let r = runner.run_ver_surf_100().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-100: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-100 failed".to_owned())
                    }
                }
                "ver-surf-101" => {
                    let r = runner.run_ver_surf_101().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-101: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-101 failed".to_owned())
                    }
                }
                "ver-surf-102" => {
                    let r = runner.run_ver_surf_102().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-102: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-102 failed".to_owned())
                    }
                }
                "ver-surf-103" => {
                    let r = runner.run_ver_surf_103().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-103: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-103 failed".to_owned())
                    }
                }
                "ver-surf-104" => {
                    let r = runner.run_ver_surf_104().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-104: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-104 failed".to_owned())
                    }
                }
                "ver-surf-105" => {
                    let r = runner.run_ver_surf_105().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!("srx-drive ver-surf-105: passed={}", r.passed);
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-105 failed".to_owned())
                    }
                }
                "ver-surf-18" => {
                    let r = runner.run_ver_surf_18().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-18: bad_rej={} safe_ok={} cedar={} mdm={} passed={}",
                            r.unsafe_overrides_rejected,
                            r.safe_keys_accepted,
                            r.cedar_denies_untrusted_override,
                            r.mdm_lock_enforced,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-18 failed".to_owned())
                    }
                }
                "ver-surf-47" => {
                    let r = runner.run_ver_surf_47().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-47: ok_16k={} bad_4k={} bad_armv7={} doze_net={} passed={}",
                            r.valid_16k_abis_accepted,
                            r.four_kb_align_rejected,
                            r.legacy_armv7_rejected,
                            r.doze_and_network_change_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-47 failed".to_owned())
                    }
                }
                "ver-surf-54" => {
                    let r = runner.run_ver_surf_54().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-54: occlude={} esc={} cedar_block={} cedar_read={} forged={} paths={} passed={}",
                            r.modal_occludes_input,
                            r.modal_escape_protected,
                            r.cedar_blocks_unapproved_action,
                            r.cedar_permits_safe_read,
                            r.forged_manifest_rejected,
                            r.protected_paths_enforced,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-54 failed".to_owned())
                    }
                }
                "ver-surf-57" => {
                    let r = runner.run_ver_surf_57().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-57: lattice={} low_c={} aa={} inject={} passed={}",
                            r.trust_rank_lattice_ok,
                            r.low_contrast_caught,
                            r.canonical_palette_aa_ok,
                            r.dirty_injection_blocked,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-57 failed".to_owned())
                    }
                }
                "ver-surf-63" => {
                    let r = runner.run_ver_surf_63().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-63: schema_v2={} counts={} wcag44={} rodata={} passed={}",
                            r.schema_v2_manifest_ok,
                            r.counts_and_digest_ok,
                            r.all_44_states_wcag_ok,
                            r.static_table_budget_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-63 failed".to_owned())
                    }
                }
                "ver-surf-64" => {
                    let r = runner.run_ver_surf_64().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-64: bsd3={} ofl_rej={} zero_fonts={} passed={}",
                            r.bsd3_manifest_accepted,
                            r.ofl_rejected_fail_closed,
                            r.zero_font_binaries_in_icons_and_web,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-64 failed".to_owned())
                    }
                }
                "ver-surf-69" => {
                    let r = runner.run_ver_surf_69().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-69: capped={} top_hit={} elapsed_ms={} budget_ok={} passed={}",
                            r.hit_count_capped,
                            r.top_hit_matched,
                            r.elapsed_ms,
                            r.within_150ms_budget,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-69 failed".to_owned())
                    }
                }
                "ver-surf-70" => {
                    let r = runner.run_ver_surf_70().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-70: opened_120_mib={} lru_8_mib={} trunc_detected={} passed={}",
                            r.opened_120_mib,
                            r.lru_bounded_8_mib,
                            r.external_truncation_detected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-70 failed".to_owned())
                    }
                }
                "ver-surf-71" => {
                    let r = runner.run_ver_surf_71().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-71: process_measured={} cold_ms={} warm_ms={} srx_ui_exec_ms={:?} srx_exec_ms={:?} passed={}",
                            r.process_measured,
                            r.cold_ms,
                            r.warm_ms,
                            r.srx_ui_exec_ms,
                            r.srx_exec_ms,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-71 failed".to_owned())
                    }
                }
                "ver-surf-72" => {
                    let r = runner.run_ver_surf_72().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-72: dirty_recovered={} secret_omitted={} passed={}",
                            r.dirty_recovered, r.secret_omitted, r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-72 failed".to_owned())
                    }
                }
                "ver-surf-73" => {
                    let r = runner.run_ver_surf_73().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-73: oversized={} deep_json={} project={} safety={} macro={} xxe={} scheme={} bundle={} passed={}",
                            r.oversized_rejected,
                            r.deep_json_rejected,
                            r.project_guards_ok,
                            r.safety_chords_blocked,
                            r.macro_bounded_ok,
                            r.snippet_xxe_rejected,
                            r.color_scheme_guards_ok,
                            r.bundle_disk_guards_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-73 failed".to_owned())
                    }
                }
                "ver-surf-74" => {
                    let r = runner.run_ver_surf_74().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-74: opcodes={} pipe_drop={} zero_slots={} passed={}",
                            r.opcodes_and_handle_ok,
                            r.pipe_drop_woke_in_budget,
                            r.zero_rpc_slots_held,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-74 failed".to_owned())
                    }
                }
                "ver-surf-75" => {
                    let r = runner.run_ver_surf_75().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-75: valid_editmsg={} spoof_gitdir={} hooks_path={} fifo={} passed={}",
                            r.valid_commit_editmsg_accepted,
                            r.spoofed_gitdir_rejected,
                            r.hooks_path_rejected,
                            r.non_regular_fifo_rejected,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-75 failed".to_owned())
                    }
                }
                "ver-surf-76" => {
                    let r = runner.run_ver_surf_76().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-76: split={} pager_2mib={} kkp={} tab={} esc_50ms={} rss={} passed={}",
                            r.split_threshold_ok,
                            r.pager_lru_2_mib_ok,
                            r.kkp_attach_ok,
                            r.tab_isolated_ok,
                            r.esc_timeout_50ms_ok,
                            r.rss_under_30_mib_or_unmeasured,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-76 failed".to_owned())
                    }
                }
                "ver-surf-77" => {
                    let r = runner.run_ver_surf_77().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-77: csp={} zero_storage={} island={} gzip={} wasm_abi={} passed={}",
                            r.csp_split_ok,
                            r.zero_storage_tokens_ok,
                            r.island_edit_undo_ok,
                            r.gzip_budgets_ok,
                            r.wasm_abi_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-77 failed".to_owned())
                    }
                }
                "ver-surf-78" => {
                    let r = runner.run_ver_surf_78().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive ver-surf-78: eight_syms={} abi_ver={} frames={} draft_too_large={} passed={}",
                            r.eight_symbols_only_ok,
                            r.abi_version_ok,
                            r.editor_frames_ok,
                            r.draft_too_large_ok,
                            r.passed
                        );
                    }
                    if r.passed {
                        Ok(())
                    } else {
                        Err("workload ver-surf-78 failed".to_owned())
                    }
                }
                "ver-plug-01" => run_ver_plug_01_cli(json),
                "all" => {
                    let r = runner.run_workloads_all().map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
                    } else {
                        println!(
                            "srx-drive workloads: w1={} w2={} w3={} w4={} ver_surf_01={} ver_surf_02={} ver_surf_03={} ver_surf_04={} ver_surf_05={} ver_surf_06={} ver_surf_07={} ver_surf_08={} ver_surf_09={} ver_surf_10={} ver_surf_11={} ver_surf_12={} ver_surf_13={} ver_surf_14={} ver_surf_15={} ver_surf_16={} ver_surf_17={} ver_surf_18={} ver_surf_19={} ver_surf_20={} ver_surf_21={} ver_surf_22={} ver_surf_23={} ver_surf_24={} ver_surf_25={} ver_surf_26={} ver_surf_27={} ver_surf_28={} ver_surf_29={} ver_surf_30={} ver_surf_31={} ver_surf_32={} ver_surf_33={} ver_surf_34={} ver_surf_35={} ver_surf_36={} ver_surf_37={} ver_surf_38={} ver_surf_39={} ver_surf_40={} ver_surf_41={} ver_surf_42={} ver_surf_43={} ver_surf_44={} ver_surf_45={} ver_surf_46={} ver_surf_47={} ver_surf_48={} ver_surf_49={} ver_surf_50={} ver_surf_51={} ver_surf_52={} ver_surf_53={} ver_surf_54={} ver_surf_55={} ver_surf_56={} ver_surf_57={} ver_surf_58={} ver_surf_59={} ver_surf_60={} ver_surf_61={} ver_surf_62={} ver_surf_63={} ver_surf_64={} ver_surf_65={} ver_surf_66={} ver_surf_67={} all_passed={}",
                            r.w1.passed,
                            r.w2.passed,
                            r.w3.passed,
                            r.w4.passed,
                            r.ver_surf_01.passed,
                            r.ver_surf_02.passed,
                            r.ver_surf_03.passed,
                            r.ver_surf_04.passed,
                            r.ver_surf_05.passed,
                            r.ver_surf_06.passed,
                            r.ver_surf_07.passed,
                            r.ver_surf_08.passed,
                            r.ver_surf_09.passed,
                            r.ver_surf_10.passed,
                            r.ver_surf_11.passed,
                            r.ver_surf_12.passed,
                            r.ver_surf_13.passed,
                            r.ver_surf_14.passed,
                            r.ver_surf_15.passed,
                            r.ver_surf_16.passed,
                            r.ver_surf_17.passed,
                            r.ver_surf_18.passed,
                            r.ver_surf_19.passed,
                            r.ver_surf_20.passed,
                            r.ver_surf_21.passed,
                            r.ver_surf_22.passed,
                            r.ver_surf_23.passed,
                            r.ver_surf_24.passed,
                            r.ver_surf_25.passed,
                            r.ver_surf_26.passed,
                            r.ver_surf_27.passed,
                            r.ver_surf_28.passed,
                            r.ver_surf_29.passed,
                            r.ver_surf_30.passed,
                            r.ver_surf_31.passed,
                            r.ver_surf_32.passed,
                            r.ver_surf_33.passed,
                            r.ver_surf_34.passed,
                            r.ver_surf_35.passed,
                            r.ver_surf_36.passed,
                            r.ver_surf_37.passed,
                            r.ver_surf_38.passed,
                            r.ver_surf_39.passed,
                            r.ver_surf_40.passed,
                            r.ver_surf_41.passed,
                            r.ver_surf_42.passed,
                            r.ver_surf_43.passed,
                            r.ver_surf_44.passed,
                            r.ver_surf_45.passed,
                            r.ver_surf_46.passed,
                            r.ver_surf_47.passed,
                            r.ver_surf_48.passed,
                            r.ver_surf_49.passed,
                            r.ver_surf_50.passed,
                            r.ver_surf_51.passed,
                            r.ver_surf_52.passed,
                            r.ver_surf_53.passed,
                            r.ver_surf_54.passed,
                            r.ver_surf_55.passed,
                            r.ver_surf_56.passed,
                            r.ver_surf_57.passed,
                            r.ver_surf_58.passed,
                            r.ver_surf_59.passed,
                            r.ver_surf_60.passed,
                            r.ver_surf_61.passed,
                            r.ver_surf_62.passed,
                            r.ver_surf_63.passed,
                            r.ver_surf_64.passed,
                            r.ver_surf_65.passed,
                            r.ver_surf_66.passed,
                            r.ver_surf_67.passed,
                            r.all_passed
                        );
                    }
                    if r.all_passed {
                        Ok(())
                    } else {
                        Err("one or more workloads failed".to_owned())
                    }
                }
                other => Err(format!(
                    "unknown workload: {other} (expected w1|w2|w3|w4|ver-plug-01|ver-surf-01|ver-surf-02|ver-surf-03|ver-surf-04|ver-surf-05|ver-surf-06|ver-surf-07|ver-surf-08|ver-surf-09|ver-surf-10|ver-surf-11|ver-surf-12|ver-surf-13|ver-surf-14|ver-surf-15|ver-surf-16|ver-surf-17|ver-surf-18|ver-surf-19|ver-surf-20|ver-surf-21|ver-surf-22|ver-surf-23|ver-surf-24|ver-surf-25|ver-surf-26|ver-surf-27|ver-surf-28|ver-surf-29|ver-surf-30|ver-surf-31|ver-surf-32|ver-surf-33|ver-surf-34|ver-surf-35|ver-surf-36|ver-surf-37|ver-surf-38|ver-surf-39|ver-surf-40|ver-surf-41|ver-surf-42|ver-surf-43|ver-surf-44|ver-surf-45|ver-surf-46|ver-surf-47|ver-surf-48|ver-surf-49|ver-surf-50|ver-surf-51|ver-surf-52|ver-surf-53|ver-surf-54|ver-surf-55|ver-surf-56|ver-surf-57|ver-surf-58|ver-surf-59|ver-surf-60|ver-surf-61|ver-surf-62|ver-surf-63|ver-surf-64|ver-surf-65|ver-surf-66|ver-surf-67|ver-surf-69|ver-surf-70|ver-surf-71|ver-surf-72|ver-surf-73|ver-surf-74|ver-surf-75|ver-surf-76|ver-surf-77|ver-surf-78|ver-surf-85|ver-surf-86|ver-surf-87|ver-surf-88|ver-surf-89|ver-surf-90|ver-surf-91|ver-surf-92|ver-surf-94|ver-surf-95|ver-surf-96|ver-surf-97|all)"
                )),
            }
        }
        "ver-plug-01" => {
            let mut json = false;
            for arg in &args[1..] {
                if arg == "--json" {
                    json = true;
                } else {
                    return Err(format!("unknown ver-plug-01 option: {arg}"));
                }
            }
            run_ver_plug_01_cli(json)
        }
        "def005" => {
            let mut json = false;
            let mut tier = HardwareTier::CiSoftware;
            let mut is_4k = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" => json = true,
                    "--4k" => is_4k = true,
                    "--hardware-tier" => {
                        let Some(val) = args.get(i + 1) else {
                            return Err("missing value for --hardware-tier".to_owned());
                        };
                        tier = HardwareTier::parse(val)
                            .ok_or_else(|| format!("invalid --hardware-tier value: {val}"))?;
                        i += 1;
                    }
                    other => {
                        return Err(format!("unknown def005 option: {other}"));
                    }
                }
                i += 1;
            }
            let meta = HardwareTierMetadata::detect_host(tier, is_4k);
            let report = runner.run_def_005_gate(meta).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "srx-drive def005: tier={} backend={} leak_per_1k={}B a11y_hz={:.2} w5_gzip={}B passed={}",
                    report.metadata.tier.as_str(),
                    sanitize_terminal_text(&report.metadata.gpu_backend),
                    report.rss_leak.leak_bytes_per_1k_frames,
                    report.a11y.observed_stream_hz,
                    report.w5.gzip_bytes,
                    report.all_passed
                );
            }
            if report.all_passed {
                Ok(())
            } else {
                Err("DEF-005 gate failed".to_owned())
            }
        }
        "send" => run_send(&args[1..]),
        "serve" => run_serve(&args[1..]),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

#[cfg(unix)]
fn run_send(args: &[String]) -> Result<(), String> {
    use srx_drive::{DriveOpcode, DriveRequest, DriveUdsClient};

    let mut sock: Option<&str> = None;
    let mut op_name: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --sock".to_owned());
                };
                sock = Some(val.as_str());
                i += 1;
            }
            other if op_name.is_none() => op_name = Some(other),
            other => {
                return Err(format!("unexpected send argument: {other}"));
            }
        }
        i += 1;
    }

    let Some(sock_path) = sock else {
        return Err(
            "usage: srx-drive send --sock <path> <ping|render|morph|swatches|bench|workloads|telemetry>"
                .to_owned(),
        );
    };
    let Some(name) = op_name else {
        return Err(
            "usage: srx-drive send --sock <path> <ping|render|morph|swatches|bench|workloads|telemetry>"
                .to_owned(),
        );
    };
    let opcode = match name {
        "ping" => DriveOpcode::Ping,
        "render" => DriveOpcode::RenderFrame,
        "morph" => DriveOpcode::MorphWorkspace,
        "swatches" => DriveOpcode::SwatchAudit,
        "bench" => DriveOpcode::Benchmark,
        "workloads" => DriveOpcode::RunWorkloads,
        "telemetry" => DriveOpcode::QueryTelemetry,
        other => {
            return Err(format!(
                "unknown send command: {other} (expected ping|render|morph|swatches|bench|workloads|telemetry)"
            ));
        }
    };
    let resp = DriveUdsClient::send(
        sock_path,
        &DriveRequest {
            opcode: opcode.as_u16(),
            payload: Vec::new(),
        },
    )
    .map_err(|e| e.to_string())?;
    let payload_text = sanitize_terminal_text(&String::from_utf8_lossy(&resp.payload));
    println!(
        "srx-drive send: opcode={:#06x} ok={} payload={}",
        resp.opcode, resp.ok, payload_text
    );
    if resp.ok {
        Ok(())
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "remote drive command failed".to_owned()))
    }
}

#[cfg(not(unix))]
fn run_send(_args: &[String]) -> Result<(), String> {
    Err("srx-drive send over UDS requires Unix".to_owned())
}

#[cfg(unix)]
fn run_serve(args: &[String]) -> Result<(), String> {
    use srx_drive::DriveUdsServer;
    use srx_ui::parse_theme_slug;

    let mut sock: Option<&str> = None;
    let mut requests: u64 = 1;
    let mut kiosk_tv = false;
    let mut theme_id = ThemeId::SharbhDark;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --sock".to_owned());
                };
                sock = Some(val.as_str());
                i += 1;
            }
            "--requests" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --requests".to_owned());
                };
                requests = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --requests value: {raw}"))?;
                if requests == 0 || requests > 10_000 {
                    return Err("--requests must be between 1 and 10000".to_owned());
                }
                i += 1;
            }
            "--kiosk-tv" => kiosk_tv = true,
            "--theme" => {
                let Some(slug) = args.get(i + 1) else {
                    return Err("missing value for --theme".to_owned());
                };
                theme_id = parse_theme_slug(slug)
                    .ok_or_else(|| format!("unknown --theme slug: {slug}"))?;
                i += 1;
            }
            other => {
                return Err(format!("unknown serve option: {other}"));
            }
        }
        i += 1;
    }

    let Some(sock_path) = sock else {
        return Err(
            "usage: srx-drive serve --sock <path> [--requests <N>] [--kiosk-tv] [--theme <slug>]"
                .to_owned(),
        );
    };
    let server = DriveUdsServer::bind(sock_path).map_err(|e| e.to_string())?;
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        kiosk_tv,
        theme_id,
    );
    for _ in 0..requests {
        let _ = server.serve_one(&mut shell).map_err(|e| e.to_string())?;
    }
    println!(
        "srx-drive serve: handled={requests} sock={}",
        sanitize_terminal_text(sock_path)
    );
    Ok(())
}

#[cfg(not(unix))]
fn run_serve(_args: &[String]) -> Result<(), String> {
    Err("srx-drive serve over UDS requires Unix".to_owned())
}

fn write_report_atomic(path: &std::path::Path, json_bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write symlink target: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create output parent {}: {e}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output file name: {}", path.display()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("open temp output {}: {e}", tmp_path.display()))?;
        file.write_all(json_bytes)
            .map_err(|e| format!("write temp output {}: {e}", tmp_path.display()))?;
        file.write_all(b"\n")
            .map_err(|e| format!("write temp newline {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync temp output {}: {e}", tmp_path.display()))?;
        drop(file);
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename temp output to {}: {e}", path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn run_ver_surf_gate_cli(runner: &DriveRunner, args: &[String]) -> Result<(), String> {
    let mut bin_dir: Option<std::path::PathBuf> = None;
    let mut output_path: Option<std::path::PathBuf> = None;
    let mut runs: u32 = srx_drive::DEFAULT_COLD_START_RUNS;
    let mut budget_ms: u64 = srx_drive::SUBLIME_COLD_START_BUDGET_MS;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--bin-dir" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --bin-dir".to_owned());
                };
                if val.is_empty() || val.chars().any(char::is_control) {
                    return Err("invalid --bin-dir value".to_owned());
                }
                bin_dir = Some(std::path::PathBuf::from(val));
                i += 1;
            }
            "--output" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --output".to_owned());
                };
                if val.is_empty() || val.chars().any(char::is_control) {
                    return Err("invalid --output value".to_owned());
                }
                output_path = Some(std::path::PathBuf::from(val));
                i += 1;
            }
            "--runs" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --runs".to_owned());
                };
                runs = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --runs value: {val}"))?;
                if runs == 0 || runs > 25 {
                    return Err(format!("--runs must be in 1..=25, got {runs}"));
                }
                i += 1;
            }
            "--budget-ms" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for --budget-ms".to_owned());
                };
                budget_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --budget-ms value: {val}"))?;
                if budget_ms == 0 || budget_ms > 60_000 {
                    return Err(format!("--budget-ms must be in 1..=60000, got {budget_ms}"));
                }
                i += 1;
            }
            other => return Err(format!("unknown ver-surf-gate option: {other}")),
        }
        i += 1;
    }

    let report = runner
        .run_ver_surf_release_gate(bin_dir.as_deref(), runs, budget_ms)
        .map_err(|e| e.to_string())?;
    if let Some(out) = output_path.as_deref() {
        let pretty = serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?;
        write_report_atomic(out, &pretty)?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "srx-drive ver-surf-gate: passed={}/{} all_passed={} failed=[{}]",
            report.passed_count,
            report.total_count,
            report.all_passed,
            report.failed_ids.join(",")
        );
    }
    if report.all_passed {
        Ok(())
    } else {
        Err(format!(
            "VER-SURF release gate failed: {}",
            report.failed_ids.join(", ")
        ))
    }
}

fn run_ver_plug_01_cli(json: bool) -> Result<(), String> {
    let r = run_ver_plug_01_plugin_ecosystem();
    if json {
        println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
    } else {
        println!(
            "srx-drive ver-plug-01: cap_rpc={} ui_xss={} surfaces={} cedar={} fsm_mirror={} push={} wit_ui={} sigstore={} passed={}",
            r.cap_and_rpc_ok,
            r.ui_slot_and_web_xss_ok,
            r.six_surface_approval_ok,
            r.cedar_policy_ok,
            r.kernel_fsm_and_mirror_ok,
            r.mobile_push_ok,
            r.wit_v2_and_ui_sandbox_ok,
            r.offline_sigstore_ok,
            r.passed
        );
    }
    if r.passed {
        Ok(())
    } else {
        Err("VER-PLUG-01 plugin ecosystem audit failed".to_owned())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {}", sanitize_terminal_text(&msg));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TERMINAL_TEXT_BYTES, sanitize_terminal_text};

    #[test]
    fn sanitize_terminal_text_strips_escapes_line_seps_tags_and_caps_length() {
        let dirty = "ok\x1b[31m\x1b]0;spoof\x07\u{009B}2J\u{2028}\u{2029}\u{202E}\u{206A}\u{FFF9}\u{FFFB}\u{E0001}end";
        assert_eq!(sanitize_terminal_text(dirty), "okend");

        let huge = "x".repeat(MAX_TERMINAL_TEXT_BYTES + 128);
        assert_eq!(sanitize_terminal_text(&huge).len(), MAX_TERMINAL_TEXT_BYTES);
    }
}
