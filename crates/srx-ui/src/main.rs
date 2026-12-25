#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_icons::theme::{ResolveInput, ThemeResolver};
use srx_ui::{
    DesktopShell, HeadlessDesktopBackend, UiDaemonBridge, default_sidecar_font_dirs,
    load_or_rotate_ui_state_file, load_verified_sidecar_font_bytes, parse_theme_slug,
    save_ui_state_file,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

const MAX_CLI_VALUE_BYTES: usize = 4_096;

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_err_token(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !is_bidi_or_invisible(c))
        .take(64)
        .collect()
}

fn validate_cli_value(raw: &str, flag: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > MAX_CLI_VALUE_BYTES
        || raw
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(format!(
            "invalid {flag} value: empty, oversized, or contains control/BiDi/invisible characters"
        ));
    }
    Ok(())
}

fn print_help() {
    println!("srx-ui - Sharbh desktop and TV kiosk shell");
    println!("Usage:");
    println!(
        "  srx-ui [--window] [--workspace <path>] [--state-dir <path>] [--theme <slug>] [--font-profile <slug>] [--fidelity-profile <auto|f0..f4|flat|balanced|full>] [--backdrop-mode <auto|vibrancy|opaque>] [--cvd-safe] [--kiosk-tv]"
    );
    println!(
        "  srx-ui --smoke-render [--kiosk-tv] [--theme <slug>] [--cvd-safe] [--font-profile <slug>] [--fidelity-profile <auto|f0..f4|flat|balanced|full>] [--backdrop-mode <auto|vibrancy|opaque>] [--state-dir <path>] [--ui-state <path>] [--srxcap-dir <path>]"
    );
    println!(
        "  srx-ui --headless-bench [--frames <N>] [--theme <slug>] [--json] [--fidelity-profile <auto|f0..f4|flat|balanced|full>] [--backdrop-mode <auto|vibrancy|opaque>]"
    );
    println!("  srx-ui --live-status --state-dir <path> [--json] [--kiosk-tv]");
    println!("  srx-ui --version | --help");
    println!(
        "Note: opens the native GPUI window by default when built with --features gpui-native."
    );
}

fn resolve_fidelity_and_backdrop(
    cli_fidelity: Option<&str>,
    cli_backdrop: Option<&str>,
) -> Result<
    (
        Option<srx_proto::FidelityProfile>,
        Option<u8>,
        srx_kit::BackdropMode,
    ),
    String,
> {
    let user_cfg = srx_kit::read_user_global_surface_config();
    let env_profile = std::env::var("SRX_RENDER_PROFILE").ok();
    let explicit_raw_profile = cli_fidelity.or(env_profile.as_deref());
    let (profile, level_pct) = if let Some(raw) = explicit_raw_profile {
        let norm = raw.trim().to_ascii_lowercase();
        let parsed = match norm.as_str() {
            "" | "auto" => None,
            "terminal" | "f0" => Some(srx_proto::FidelityProfile::Terminal),
            "embedded" | "f1" => Some(srx_proto::FidelityProfile::Embedded),
            "flat" | "f2" => Some(srx_proto::FidelityProfile::Flat),
            "balanced" | "f3" => Some(srx_proto::FidelityProfile::Balanced),
            "full" | "f4" => Some(srx_proto::FidelityProfile::Full),
            other => {
                return Err(format!(
                    "invalid --fidelity-profile value '{other}' (expected auto, f0..f4, terminal, embedded, flat, balanced, full)"
                ));
            }
        };
        (parsed, parsed.map(level_pct_for_profile))
    } else {
        match user_cfg.profile {
            Some(srx_kit::SurfaceProfilePref::Fixed(p)) => {
                let pct = user_cfg
                    .level_pct
                    .unwrap_or_else(|| level_pct_for_profile(p));
                (Some(p), Some(pct))
            }
            Some(srx_kit::SurfaceProfilePref::Auto) | None => (None, None),
        }
    };
    let backdrop = if let Some(raw) = cli_backdrop {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => srx_kit::BackdropMode::Auto,
            "vibrancy" => srx_kit::BackdropMode::Vibrancy,
            "opaque" => srx_kit::BackdropMode::Opaque,
            other => {
                return Err(format!(
                    "invalid --backdrop-mode value '{other}' (expected auto, vibrancy, opaque)"
                ));
            }
        }
    } else {
        user_cfg
            .backdrop_mode
            .unwrap_or(srx_kit::BackdropMode::Auto)
    };
    Ok((profile, level_pct, backdrop))
}

fn level_pct_for_profile(profile: srx_proto::FidelityProfile) -> u8 {
    match profile {
        srx_proto::FidelityProfile::Terminal => 0,
        srx_proto::FidelityProfile::Embedded => 20,
        srx_proto::FidelityProfile::Flat => 40,
        srx_proto::FidelityProfile::Balanced => 60,
        srx_proto::FidelityProfile::Full => 100,
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut smoke_render = false;
    let mut headless_bench = false;
    let mut live_status = false;
    let mut open_window = false;
    let mut as_json = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut kiosk_tv = false;
    let mut frames: u64 = 1000;
    let mut cli_theme: Option<String> = None;
    let mut cli_font_profile: Option<String> = None;
    let mut cli_fidelity_profile: Option<String> = None;
    let mut cli_backdrop_mode: Option<String> = None;
    let mut cvd_safe = false;
    let mut ui_state_path: Option<PathBuf> = None;
    let mut srxcap_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                if args.len() != 1 {
                    return Err("unexpected arguments with --help".to_owned());
                }
                print_help();
                return Ok(());
            }
            "--version" | "-V" => {
                if args.len() != 1 {
                    return Err("unexpected arguments with --version".to_owned());
                }
                println!("srx-ui {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--smoke-render" => smoke_render = true,
            "--headless-bench" => headless_bench = true,
            "--live-status" => live_status = true,
            "--window" => open_window = true,
            "--json" => as_json = true,
            "--kiosk-tv" => kiosk_tv = true,
            "--state-dir" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --state-dir".to_owned());
                };
                validate_cli_value(raw, "--state-dir")?;
                state_dir = Some(PathBuf::from(raw));
                i += 1;
            }
            "--workspace" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --workspace".to_owned());
                };
                validate_cli_value(raw, "--workspace")?;
                workspace_root = Some(PathBuf::from(raw));
                i += 1;
            }
            "--frames" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --frames".to_owned());
                };
                frames = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --frames value: {}", sanitize_err_token(raw)))?;
                if frames == 0 || frames > 1_000_000 {
                    return Err("--frames must be between 1 and 1000000".to_owned());
                }
                i += 1;
            }
            "--theme" => {
                let Some(slug) = args.get(i + 1) else {
                    return Err("missing value for --theme".to_owned());
                };
                let _ = parse_theme_slug(slug)
                    .ok_or_else(|| format!("unknown --theme slug: {}", sanitize_err_token(slug)))?;
                cli_theme = Some(slug.clone());
                i += 1;
            }
            "--cvd-safe" => cvd_safe = true,
            "--font-profile" => {
                let Some(slug) = args.get(i + 1) else {
                    return Err("missing value for --font-profile".to_owned());
                };
                validate_cli_value(slug, "--font-profile")?;
                cli_font_profile = Some(slug.clone());
                i += 1;
            }
            "--fidelity-profile" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --fidelity-profile".to_owned());
                };
                validate_cli_value(raw, "--fidelity-profile")?;
                cli_fidelity_profile = Some(raw.clone());
                i += 1;
            }
            "--backdrop-mode" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --backdrop-mode".to_owned());
                };
                validate_cli_value(raw, "--backdrop-mode")?;
                cli_backdrop_mode = Some(raw.clone());
                i += 1;
            }
            "--ui-state" => {
                let Some(path) = args.get(i + 1) else {
                    return Err("missing value for --ui-state".to_owned());
                };
                validate_cli_value(path, "--ui-state")?;
                ui_state_path = Some(PathBuf::from(path));
                i += 1;
            }
            "--srxcap-dir" => {
                let Some(dir) = args.get(i + 1) else {
                    return Err("missing value for --srxcap-dir".to_owned());
                };
                validate_cli_value(dir, "--srxcap-dir")?;
                srxcap_dir = Some(PathBuf::from(dir));
                i += 1;
            }
            other => {
                return Err(format!("unknown argument: {}", sanitize_err_token(other)));
            }
        }
        i += 1;
    }

    let env_theme = std::env::var("SRX_THEME").ok();
    let resolve_input = ResolveInput {
        cli_theme: cli_theme.as_deref(),
        env_srx_theme: env_theme.as_deref(),
        explicit_cvd_safe: cvd_safe.then_some(true),
        os_prefers_dark: Some(true),
        ..ResolveInput::default()
    };
    let resolved = ThemeResolver::resolve(resolve_input);
    let theme_id = resolved.selection.id;
    let resolved_cvd_safe = resolved.selection.cvd_safe;

    let (requested_profile, requested_level_pct, backdrop_mode) = resolve_fidelity_and_backdrop(
        cli_fidelity_profile.as_deref(),
        cli_backdrop_mode.as_deref(),
    )?;
    let requested_font_profile = cli_font_profile.or_else(srx_ui::read_user_global_font_profile);

    let explicit_headless = smoke_render || headless_bench || live_status;
    #[cfg(feature = "gpui-native")]
    if open_window || !explicit_headless {
        let ws = workspace_root.or_else(|| std::env::current_dir().ok());
        return srx_ui::gpui_app::run_native_window_with_morph_level(
            state_dir,
            ws,
            kiosk_tv,
            theme_id,
            resolved_cvd_safe,
            requested_font_profile,
            backdrop_mode,
            requested_profile,
            requested_level_pct,
        );
    }
    #[cfg(not(feature = "gpui-native"))]
    if open_window {
        let _ = (
            state_dir,
            workspace_root,
            kiosk_tv,
            theme_id,
            resolved_cvd_safe,
            requested_font_profile,
            explicit_headless,
        );
        return Err(
            "native window mode requires srx-ui built with --features gpui-native".to_owned(),
        );
    }
    let _ = (workspace_root, explicit_headless);

    let backend = Box::new(HeadlessDesktopBackend::default());
    let mut shell = DesktopShell::new(backend, kiosk_tv, theme_id);
    shell.set_theme(theme_id, resolved_cvd_safe);
    if !kiosk_tv {
        shell
            .set_backdrop_mode(backdrop_mode, 0)
            .map_err(|e| e.to_string())?;
        if let Some(profile) = requested_profile {
            let pct = requested_level_pct.unwrap_or_else(|| level_pct_for_profile(profile));
            shell
                .set_morph_slider(false, pct, Some(profile), 0)
                .map_err(|e| e.to_string())?;
        }
    }
    // First frame renders with SystemNative fonts before verifying sidecar font hashes.
    let _first_frame = shell.render_frame(0).map_err(|e| e.to_string())?;
    shell.boot_state.sidecar_fonts_verified = false;
    if let Some(ref slug) = requested_font_profile {
        let exe = std::env::current_exe().ok();
        let dirs = default_sidecar_font_dirs(exe.as_deref());
        let mut fp = shell.apply_font_profile(slug, &dirs);
        if smoke_render {
            let verified_bytes = if fp.sidecar_fonts.is_empty() {
                0
            } else {
                match load_verified_sidecar_font_bytes(fp) {
                    Ok(blobs) => blobs.iter().map(Vec::len).sum::<usize>(),
                    Err(_) => {
                        fp = shell.apply_font_profile("system-native", &[]);
                        0
                    }
                }
            };
            println!(
                "srx-ui fonts: requested={} effective={} sidecars={} verified_bytes={verified_bytes}",
                fp.requested.as_str(),
                fp.effective.as_str(),
                fp.sidecar_fonts.len()
            );
        }
        let eff = fp.effective;
        let has_sidecars = !fp.sidecar_fonts.is_empty();
        shell.boot_state.active_font_profile = eff;
        shell.boot_state.sidecar_fonts_verified = has_sidecars;
    }

    if live_status {
        let Some(dir) = state_dir else {
            return Err("missing required --state-dir for --live-status".to_owned());
        };
        shell.attach_daemon(dir);
        let state = shell.sync_daemon().map_err(|e| e.to_string())?;
        if as_json {
            let encoded = serde_json::to_string(state).map_err(|e| e.to_string())?;
            println!("{encoded}");
        } else {
            println!(
                "srx-ui live: connected={} worktrees={} runs={} sessions={} pending_approvals={} pairs={} proto={}.{}",
                state.connected,
                state.worktrees.len(),
                state.runs.len(),
                state.sessions.len(),
                state.pending_approval_count,
                state.paired_devices.len(),
                state.daemon_proto.major,
                state.daemon_proto.minor
            );
        }
        return Ok(());
    }

    if headless_bench {
        let start = Instant::now();
        let mut samples_us = Vec::with_capacity(frames.min(100_000) as usize);
        for idx in 0..frames {
            let f_start = Instant::now();
            let _frame = shell.render_frame(idx).map_err(|e| e.to_string())?;
            let frame_us = f_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            samples_us.push(frame_us);
            let now_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let _ = shell.record_frame_time_us(frame_us, now_ms);
        }
        let elapsed_ms = start.elapsed().as_millis();
        samples_us.sort_unstable();
        let pct_us = |pct: usize| -> u64 {
            if samples_us.is_empty() {
                return 0;
            }
            let idx = ((samples_us.len().saturating_sub(1)) * pct) / 100;
            samples_us[idx]
        };
        let p50_us = pct_us(50);
        let p95_us = pct_us(95);
        let p99_us = pct_us(99);
        let max_us = samples_us.last().copied().unwrap_or(0);
        let ewma_p95_us = shell.morph_engine.ewma_p95_us();
        let transitions = shell.telemetry.morph_transitions().len();
        let fidelity = shell.morph_engine.active_profile().as_str();
        let backdrop = shell.host_snapshot.backdrop_mode.as_str();
        let webviews = shell.webview_count();
        let rss_bytes = srx_sys::detect_self_rss_bytes();
        if as_json {
            let payload = serde_json::json!({
                "frames": frames,
                "theme": theme_id.slug(),
                "fidelity": fidelity,
                "backdrop": backdrop,
                "elapsed_ms": elapsed_ms,
                "p50_us": p50_us,
                "p95_us": p95_us,
                "p99_us": p99_us,
                "max_us": max_us,
                "ewma_p95_us": ewma_p95_us,
                "transitions": transitions,
                "webviews": webviews,
                "rss_bytes": rss_bytes,
            });
            println!("{payload}");
        } else {
            println!(
                "srx-ui bench: frames={frames} theme={} elapsed_ms={elapsed_ms} webviews={webviews} fidelity={fidelity} backdrop={backdrop} p50_us={p50_us} p95_us={p95_us} p99_us={p99_us} rss_bytes={}",
                theme_id.slug(),
                rss_bytes.unwrap_or(0),
            );
        }
        return Ok(());
    }

    if smoke_render || args.is_empty() {
        let mut rotated_corrupt: Option<bool> = None;
        if let Some(path) = ui_state_path {
            let outcome =
                load_or_rotate_ui_state_file(&path, [0u8; 32]).map_err(|e| e.to_string())?;
            rotated_corrupt = Some(outcome.rotated_corrupt);
            shell.ui_state = outcome.state;
            shell.sync_layout_mode(shell.ui_state.mode);
            if !kiosk_tv {
                save_ui_state_file(&path, &shell.ui_state).map_err(|e| e.to_string())?;
            }
        }
        let has_state_dir = state_dir.is_some();
        if let Some(dir) = state_dir {
            let bridge = UiDaemonBridge::new(dir);
            let _ = bridge.sync_into(&mut shell);
        }
        let summary = shell.smoke_summary().map_err(|e| e.to_string())?;
        println!(
            "srx-ui smoke: backend={} theme={} mode={:?} kiosk_tv={} webviews={} size={}x{} idle_hz={} proto={}.{} fidelity={} backdrop={}",
            summary.backend,
            summary.theme_slug,
            summary.mode,
            summary.kiosk_tv,
            summary.webview_count,
            summary.width,
            summary.height,
            summary.tick_hz_idle,
            summary.daemon_proto.major,
            summary.daemon_proto.minor,
            shell.morph_engine.active_profile().as_str(),
            shell.host_snapshot.backdrop_mode.as_str()
        );
        if has_state_dir {
            println!(
                "srx-ui daemon: connected={} worktrees={} sessions={} pending_approvals={}",
                shell.daemon_snapshot.connected,
                shell.daemon_snapshot.worktrees.len(),
                shell.daemon_snapshot.sessions.len(),
                shell.daemon_snapshot.pending_approvals
            );
        }
        if let Some(rotated) = rotated_corrupt {
            println!("srx-ui state: rotated_corrupt={rotated}");
        }
        if let Some(dir) = srxcap_dir {
            let report = shell
                .flush_telemetry(&dir, "smoke.srxcap")
                .map_err(|e| e.to_string())?;
            println!(
                "srx-ui srxcap: bytes={} pruned={}",
                report.bytes_written, report.pruned_files
            );
        }
        if shell.is_cvd_safe() {
            println!("srx-ui theme: slug={} cvd_safe=true", summary.theme_slug);
        }
        return Ok(());
    }

    print_help();
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_cli_value_blocks_invisible_format_and_unicode_tags() {
        assert!(validate_cli_value("/tmp/srx-ui", "--state-dir").is_ok());
        assert!(validate_cli_value("", "--state-dir").is_err());
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{115F}',
            '\u{17B4}',
            '\u{180E}',
            '\u{200B}',
            '\u{2028}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{E0001}',
            '\u{E007F}',
        ] {
            let bad = format!("val{ch}x");
            assert!(
                validate_cli_value(&bad, "--state-dir").is_err(),
                "expected rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn sanitize_err_token_strips_control_and_invisible_chars() {
        assert_eq!(
            sanitize_err_token("bad\x1b[31m\u{202E}\u{200B}\u{E0001}arg"),
            "bad[31marg"
        );
    }
}
