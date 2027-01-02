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
const MAX_ERR_TOKEN_CHARS: usize = 128;

fn is_bidi_or_invisible(c: char) -> bool {
    srx_proto::is_invisible_format(c)
}

fn sanitize_err_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_ERR_TOKEN_CHARS));
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_ERR_TOKEN_CHARS {
            truncated = true;
            break;
        }
        if ch.is_control() || is_bidi_or_invisible(ch) {
            out.push_str(&ch.escape_unicode().to_string());
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn is_macos_launch_psn_arg(raw: &str) -> bool {
    cfg!(target_os = "macos")
        && raw.starts_with("-psn_")
        && raw.len() > 5
        && raw.len() <= 32
        && raw.as_bytes()[5..]
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b'_')
}

#[cfg(any(feature = "gpui-native", test))]
fn resolve_default_workspace(
    workspace_root: Option<PathBuf>,
    cwd: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    workspace_root
        .or_else(|| cwd.filter(|dir| dir.parent().is_some()))
        .or_else(|| home.filter(|dir| !dir.as_os_str().is_empty()))
}

fn validate_cli_value(raw: &str, flag: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > MAX_CLI_VALUE_BYTES
        || raw
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(format!(
            "invalid {flag} value: empty, oversized, or contains control/BiDi characters"
        ));
    }
    Ok(())
}

fn print_help() {
    println!("srx-ui - Sharbh desktop and TV kiosk shell");
    println!("Usage:");
    println!(
        "  srx-ui [--window] [--workspace <path>] [--state-dir <path>] [--theme <slug>] [--font-profile <slug>] [--fidelity-profile <auto|f0..f5|plain|solid|flat|balanced|layered|optical>] [--backdrop-mode <auto|vibrancy|opaque>] [--safe-graphics] [--cvd-safe] [--kiosk-tv]"
    );
    println!(
        "  srx-ui --smoke-render [--kiosk-tv] [--theme <slug>] [--cvd-safe] [--font-profile <slug>] [--fidelity-profile <auto|f0..f5|plain|solid|flat|balanced|layered|optical>] [--backdrop-mode <auto|vibrancy|opaque>] [--state-dir <path>] [--ui-state <path>] [--srxcap-dir <path>]"
    );
    println!(
        "  srx-ui --headless-bench [--frames <N>] [--theme <slug>] [--json] [--fidelity-profile <auto|f0..f5|plain|solid|flat|balanced|layered|optical>] [--backdrop-mode <auto|vibrancy|opaque>]"
    );
    println!(
        "  srx-ui --native-bench [--width <PX>] [--height <PX>] [--frames <N>] [--theme <slug>] [--json] [--fidelity-profile <auto|f0..f5|plain|solid|flat|balanced|layered|optical>] [--backdrop-mode <auto|vibrancy|opaque>]"
    );
    println!(
        "  srx-ui --app <terminal|editor|chat|browser> [--attach-daemon] [--allow-loopback-origin <http://127.0.0.1:PORT>] [--chat-file <path>] [--smoke-render]"
    );
    println!("  srx-ui --live-status --state-dir <path> [--json] [--kiosk-tv]");
    println!("  srx-ui --version | --help");
    println!(
        "Note: opens the native GPUI window by default when built with --features gpui-native."
    );
    println!(
        "Note: connects to srxd via --state-dir <path> (client.sock); external peer UI clients use the same srx-proto IPC endpoint."
    );
}

fn clamp_fidelity_and_backdrop_with_org_mdm(
    requested_profile: Option<srx_proto::FidelityProfile>,
    requested_level_pct: Option<u8>,
    backdrop: srx_kit::BackdropMode,
    surface_cfg: &srx_kernel::SurfaceConfig,
    org_mdm_failed_closed: bool,
) -> (
    Option<srx_proto::FidelityProfile>,
    Option<u8>,
    srx_kit::BackdropMode,
) {
    if surface_cfg.safe_graphics || org_mdm_failed_closed {
        return (
            Some(srx_proto::FidelityProfile::Flat),
            Some(srx_proto::FidelityProfile::Flat.default_level_pct()),
            srx_kit::BackdropMode::Opaque,
        );
    }
    let Some(max_p) = surface_cfg
        .org_mdm_max_fidelity
        .as_deref()
        .and_then(srx_proto::FidelityProfile::parse_str)
    else {
        return (requested_profile, requested_level_pct, backdrop);
    };
    let clamped_profile = match requested_profile {
        Some(req) if req.to_u8() > max_p.to_u8() => Some(max_p),
        Some(req) => Some(req),
        None => Some(max_p),
    };
    let clamped_pct = match (requested_profile, requested_level_pct, clamped_profile) {
        (Some(req), Some(pct), Some(eff)) if eff.to_u8() < req.to_u8() => {
            Some(pct.min(eff.default_level_pct()))
        }
        (None, _, Some(eff)) => Some(eff.default_level_pct()),
        (_, pct, _) => pct,
    };
    let clamped_backdrop = if max_p.to_u8() <= srx_proto::FidelityProfile::Flat.to_u8() {
        srx_kit::BackdropMode::Opaque
    } else {
        backdrop
    };
    (clamped_profile, clamped_pct, clamped_backdrop)
}

fn resolve_fidelity_and_backdrop(
    cli_fidelity: Option<&str>,
    cli_backdrop: Option<&str>,
    cli_safe_graphics: bool,
) -> Result<
    (
        Option<srx_proto::FidelityProfile>,
        Option<u8>,
        srx_kit::BackdropMode,
        srx_kernel::SurfaceConfig,
    ),
    String,
> {
    let user_toml = srx_kit::user_global_surface_config_path()
        .and_then(|p| {
            srx_sys::read_regular_file_capped(&p, 64 * 1024, "user-global surface config").ok()
        })
        .and_then(|b| String::from_utf8(b).ok());
    let mdm_loader = srx_kernel::FsMdmPolicyLoader::os_default();
    let surface_res = srx_kernel::resolve_surface_config_with_os_mdm(
        &mdm_loader,
        cli_safe_graphics,
        user_toml.as_deref(),
        None,
    );
    let surface_cfg = surface_res.config;
    let user_cfg = srx_kit::read_user_global_surface_config();
    if cli_safe_graphics || surface_res.org_mdm_failed_closed || surface_cfg.safe_graphics {
        return Ok((
            Some(srx_proto::FidelityProfile::Flat),
            Some(srx_proto::FidelityProfile::Flat.default_level_pct()),
            srx_kit::BackdropMode::Opaque,
            surface_cfg,
        ));
    }
    let env_profile = std::env::var("SRX_RENDER_PROFILE").ok();
    let explicit_raw_profile = cli_fidelity.or(env_profile.as_deref());
    let (profile, level_pct) = if let Some(raw) = explicit_raw_profile {
        let norm = raw.trim().to_ascii_lowercase();
        let parsed = if norm.is_empty() || norm == "auto" {
            None
        } else if let Some(p) = srx_proto::FidelityProfile::parse_str(&norm) {
            Some(p)
        } else {
            return Err(format!(
                "invalid --fidelity-profile value '{}' (expected auto, f0..f5, plain, solid, flat, balanced, layered, optical)",
                sanitize_err_token(&norm)
            ));
        };
        (
            parsed,
            parsed.map(srx_proto::FidelityProfile::default_level_pct),
        )
    } else {
        match user_cfg.profile {
            Some(srx_kit::SurfaceProfilePref::Fixed(p)) => {
                let pct = user_cfg.level_pct.unwrap_or_else(|| p.default_level_pct());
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
                    "invalid --backdrop-mode value '{}' (expected auto, vibrancy, opaque)",
                    sanitize_err_token(other)
                ));
            }
        }
    } else {
        user_cfg
            .backdrop_mode
            .unwrap_or(srx_kit::BackdropMode::Auto)
    };
    let (profile, level_pct, backdrop) = clamp_fidelity_and_backdrop_with_org_mdm(
        profile,
        level_pct,
        backdrop,
        &surface_cfg,
        surface_res.org_mdm_failed_closed,
    );
    Ok((profile, level_pct, backdrop, surface_cfg))
}

fn level_pct_for_profile(profile: srx_proto::FidelityProfile) -> u8 {
    profile.default_level_pct()
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run_with_args(&args)
}

fn run_with_args(args: &[String]) -> Result<(), String> {
    let mut smoke_render = false;
    let mut headless_bench = false;
    let mut native_bench = false;
    let mut live_status = false;
    let mut open_window = false;
    let mut as_json = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut kiosk_tv = false;
    let mut frames: u64 = 1000;
    let mut width_px: u32 = 1280;
    let mut height_px: u32 = 720;
    let mut cli_theme: Option<String> = None;
    let mut cli_font_profile: Option<String> = None;
    let mut cli_fidelity_profile: Option<String> = None;
    let mut cli_backdrop_mode: Option<String> = None;
    let mut cli_safe_graphics = false;
    let mut cvd_safe = false;
    let mut ui_state_path: Option<PathBuf> = None;
    let mut srxcap_dir: Option<PathBuf> = None;
    let mut app_mode: Option<srx_ui::StandaloneAppMode> = None;
    let mut attach_daemon = false;
    let mut allow_loopback_origin: Option<String> = None;
    let mut chat_files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                if args.len() != 1 {
                    return Err(format!(
                        "{} must be passed standalone without additional arguments",
                        args[i]
                    ));
                }
                print_help();
                return Ok(());
            }
            "--version" | "-V" => {
                if args.len() != 1 {
                    return Err(format!(
                        "{} must be passed standalone without additional arguments",
                        args[i]
                    ));
                }
                println!("srx-ui {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--smoke-render" => smoke_render = true,
            "--headless-bench" => headless_bench = true,
            "--native-bench" => native_bench = true,
            "--live-status" => live_status = true,
            "--window" => open_window = true,
            "--json" => as_json = true,
            "--kiosk-tv" => kiosk_tv = true,
            "--width" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --width".to_owned());
                };
                width_px = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --width value: {}", sanitize_err_token(raw)))?;
                if !(320..=7680).contains(&width_px) {
                    return Err("--width must be between 320 and 7680".to_owned());
                }
                i += 1;
            }
            "--height" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --height".to_owned());
                };
                height_px = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --height value: {}", sanitize_err_token(raw)))?;
                if !(240..=4320).contains(&height_px) {
                    return Err("--height must be between 240 and 4320".to_owned());
                }
                i += 1;
            }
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
                validate_cli_value(slug, "--theme")?;
                let _ = parse_theme_slug(slug)
                    .ok_or_else(|| format!("unknown --theme slug: {}", sanitize_err_token(slug)))?;
                cli_theme = Some(slug.clone());
                i += 1;
            }
            "--cvd-safe" => cvd_safe = true,
            "--safe-graphics" => cli_safe_graphics = true,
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
            "--app" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --app".to_owned());
                };
                validate_cli_value(raw, "--app")?;
                app_mode = Some(srx_ui::StandaloneAppMode::parse_str(raw).ok_or_else(|| {
                    format!(
                        "invalid --app value '{}': expected terminal, editor, chat, or browser",
                        sanitize_err_token(raw)
                    )
                })?);
                i += 1;
            }
            "--attach-daemon" => attach_daemon = true,
            "--allow-loopback-origin" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --allow-loopback-origin".to_owned());
                };
                validate_cli_value(raw, "--allow-loopback-origin")?;
                allow_loopback_origin = Some(raw.clone());
                i += 1;
            }
            "--chat-file" => {
                let Some(raw) = args.get(i + 1) else {
                    return Err("missing value for --chat-file".to_owned());
                };
                validate_cli_value(raw, "--chat-file")?;
                chat_files.push(PathBuf::from(raw));
                i += 1;
            }
            other if is_macos_launch_psn_arg(other) => {}
            other => {
                return Err(format!("unknown argument: {}", sanitize_err_token(other)));
            }
        }
        i += 1;
    }

    let env_theme = std::env::var("SRX_THEME").ok();
    let os_prefers_dark = srx_kit::detect_terminal_prefers_dark();
    let resolve_input = ResolveInput {
        cli_theme: cli_theme.as_deref(),
        env_srx_theme: env_theme.as_deref(),
        explicit_cvd_safe: cvd_safe.then_some(true),
        os_prefers_dark,
        ..ResolveInput::default()
    };
    // Only the native window reads the polarity pin. Other builds do not resolve it.
    #[cfg(feature = "gpui-native")]
    let theme_polarity_pinned = {
        let resolved_ref = srx_icons::community::resolve_ref(ResolveInput {
            cli_theme: cli_theme.as_deref(),
            env_srx_theme: env_theme.as_deref(),
            explicit_cvd_safe: cvd_safe.then_some(true),
            os_prefers_dark,
            ..ResolveInput::default()
        });
        !resolved_ref.auto_polarity
    };
    let resolved = ThemeResolver::resolve(resolve_input);
    let theme_id = resolved.selection.id;
    let resolved_cvd_safe = resolved.selection.cvd_safe;

    let (requested_profile, requested_level_pct, backdrop_mode, surface_cfg) =
        resolve_fidelity_and_backdrop(
            cli_fidelity_profile.as_deref(),
            cli_backdrop_mode.as_deref(),
            cli_safe_graphics,
        )?;
    let requested_font_profile = cli_font_profile.or_else(srx_ui::read_user_global_font_profile);

    if native_bench {
        #[cfg(feature = "gpui-native")]
        {
            return srx_ui::gpui_app::run_native_bench(
                kiosk_tv,
                theme_id,
                resolved_cvd_safe,
                backdrop_mode,
                requested_profile,
                requested_level_pct,
                srx_ui::gpui_app::NativeBenchOptions {
                    width_px: width_px as f32,
                    height_px: height_px as f32,
                    frames,
                    as_json,
                },
            );
        }
        #[cfg(not(feature = "gpui-native"))]
        {
            let _ = (
                width_px,
                height_px,
                frames,
                as_json,
                backdrop_mode,
                requested_profile,
                requested_level_pct,
            );
            return Err(
                "native bench mode requires srx-ui built with --features gpui-native".to_owned(),
            );
        }
    }

    let explicit_headless = smoke_render || headless_bench || live_status;
    if let Some(mode) = app_mode {
        let ws_root = workspace_root
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| ".".to_owned());
        let chat_refs: Vec<&std::path::Path> = chat_files.iter().map(PathBuf::as_path).collect();
        let session = srx_ui::StandaloneAppSession::mount(
            mode,
            attach_daemon,
            allow_loopback_origin.as_deref(),
            &ws_root,
            &chat_refs,
        )?;
        #[cfg(feature = "gpui-native")]
        if open_window || !explicit_headless {
            let ws = resolve_default_workspace(
                workspace_root,
                std::env::current_dir().ok(),
                std::env::var_os("HOME").map(PathBuf::from),
            );
            let effective_state_dir = if attach_daemon {
                state_dir.or_else(srx_ui::default_ui_state_dir)
            } else {
                None
            };
            if attach_daemon
                && let (Some(dir), Some(ws_path)) = (effective_state_dir.as_deref(), ws.as_deref())
            {
                let _ = srx_ui::ensure_desktop_daemon_running(dir, ws_path);
            }
            return srx_ui::gpui_app::run_native_window_with_app_mode(
                effective_state_dir,
                ws,
                kiosk_tv,
                theme_id,
                resolved_cvd_safe,
                requested_font_profile,
                backdrop_mode,
                requested_profile,
                requested_level_pct,
                surface_cfg.chrome_opacity_pct,
                surface_cfg.org_mdm_min_opacity_pct,
                surface_cfg.safe_graphics,
                theme_polarity_pinned,
                Some(mode),
                session.posture,
            );
        }
        #[cfg(not(feature = "gpui-native"))]
        if open_window {
            return Err(
                "native window mode requires srx-ui built with --features gpui-native".to_owned(),
            );
        }
        println!("{}", session.smoke_summary_line());
        return Ok(());
    }
    if allow_loopback_origin.is_some() {
        return Err("--allow-loopback-origin requires --app browser".to_owned());
    }
    #[cfg(feature = "gpui-native")]
    if open_window || !explicit_headless {
        let ws = resolve_default_workspace(
            workspace_root,
            std::env::current_dir().ok(),
            std::env::var_os("HOME").map(PathBuf::from),
        );
        let state_dir = state_dir.or_else(srx_ui::default_ui_state_dir);
        if let (Some(dir), Some(ws_path)) = (state_dir.as_deref(), ws.as_deref()) {
            let _ = srx_ui::ensure_desktop_daemon_running(dir, ws_path);
        }
        return srx_ui::gpui_app::run_native_window_with_app_mode(
            state_dir,
            ws,
            kiosk_tv,
            theme_id,
            resolved_cvd_safe,
            requested_font_profile,
            backdrop_mode,
            requested_profile,
            requested_level_pct,
            surface_cfg.chrome_opacity_pct,
            surface_cfg.org_mdm_min_opacity_pct,
            surface_cfg.safe_graphics,
            theme_polarity_pinned,
            None,
            srx_ui::app_mode::RuntimePosture::AdeCedarSandbox,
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
    let kill_switches = srx_kernel::shader_interop::GraphicsKillSwitches::from_process_env(
        surface_cfg.safe_graphics,
    );
    let _ = shell.set_graphics_kill_switches(kill_switches, 0);
    if !kiosk_tv {
        shell
            .set_backdrop_mode(backdrop_mode, 0)
            .map_err(|e| e.to_string())?;
        let _ = shell.set_chrome_opacity_pct(
            surface_cfg.chrome_opacity_pct,
            surface_cfg.org_mdm_min_opacity_pct,
            kill_switches.safe_graphics,
        );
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
        let frame0_us = samples_us.first().copied().unwrap_or(0);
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
        let pss_bytes = srx_sys::detect_self_pss_kib().map(|k| k.saturating_mul(1024));
        let mut dormant_pacer = srx_kit::AdaptiveFramePacer::new();
        for sec in 0..60u64 {
            let _ = dormant_pacer.should_wake(
                sec.saturating_mul(1_000_000),
                srx_kit::PacingTier::Dormant0Hz,
            );
        }
        let dormant_idle_wakeups = dormant_pacer.wake_count;
        if as_json {
            let payload = serde_json::json!({
                "frames": frames,
                "theme": theme_id.slug(),
                "fidelity": fidelity,
                "backdrop": backdrop,
                "elapsed_ms": elapsed_ms,
                "frame0_us": frame0_us,
                "p50_us": p50_us,
                "p95_us": p95_us,
                "p99_us": p99_us,
                "max_us": max_us,
                "ewma_p95_us": ewma_p95_us,
                "transitions": transitions,
                "webviews": webviews,
                "rss_bytes": rss_bytes,
                "pss_bytes": pss_bytes,
                "dormant_idle_wakeups": dormant_idle_wakeups,
            });
            println!("{payload}");
        } else {
            println!(
                "srx-ui bench: frames={frames} theme={} elapsed_ms={elapsed_ms} webviews={webviews} fidelity={fidelity} backdrop={backdrop} frame0_us={frame0_us} p50_us={p50_us} p95_us={p95_us} p99_us={p99_us} rss_bytes={} pss_bytes={} dormant_idle_wakeups={dormant_idle_wakeups}",
                theme_id.slug(),
                rss_bytes.unwrap_or(0),
                pss_bytes.or(rss_bytes).unwrap_or(0),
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
    fn validate_cli_value_blocks_expanded_invisibles_and_bounds() {
        for bad in [
            "",
            "a\u{00AD}b",
            "a\u{034F}b",
            "a\u{180E}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{2065}b",
            "a\u{206A}b",
            "a\u{3164}b",
            "a\u{E0041}b",
        ] {
            assert!(
                validate_cli_value(bad, "--test").is_err(),
                "expected rejection for {bad:?}"
            );
        }
        let oversized = "x".repeat(MAX_CLI_VALUE_BYTES + 1);
        assert!(validate_cli_value(&oversized, "--test").is_err());
        assert!(validate_cli_value("valid-value", "--test").is_ok());
    }

    #[test]
    fn sanitize_err_token_escapes_controls_and_truncates() {
        let dirty = "bad\x1b[31m\n\u{202E}\u{E0041}ok";
        let clean = sanitize_err_token(dirty);
        assert!(
            !clean
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        );
        assert!(clean.contains("\\u{1b}"));
        assert!(clean.contains("\\u{a}"));
        assert!(clean.contains("\\u{202e}"));
        assert!(clean.contains("\\u{e0041}"));

        let long = "z".repeat(MAX_ERR_TOKEN_CHARS + 20);
        let trunc = sanitize_err_token(&long);
        assert!(trunc.ends_with("..."));
        assert_eq!(trunc.len(), MAX_ERR_TOKEN_CHARS + 3);
    }

    #[test]
    fn run_with_args_enforces_standalone_help_version_and_sanitizes_unknown() {
        for trailing in [
            vec!["--help", "--extra"],
            vec!["-h", "foo"],
            vec!["--version", "bar"],
            vec!["--kiosk-tv", "--help"],
            vec!["--kiosk-tv", "--version"],
        ] {
            let owned: Vec<String> = trailing.into_iter().map(str::to_owned).collect();
            assert!(
                run_with_args(&owned).is_err(),
                "expected standalone error for {owned:?}"
            );
        }
        let err = run_with_args(&["--bad\x1b[31m\u{E0041}".to_owned()])
            .err()
            .unwrap_or_default();
        assert!(
            !err.chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        );
        assert!(err.contains("\\u{e0041}"));
    }

    #[test]
    fn macos_launch_psn_and_root_cwd_fallback() {
        assert_eq!(
            is_macos_launch_psn_arg("-psn_0_123456"),
            cfg!(target_os = "macos")
        );
        assert!(!is_macos_launch_psn_arg("-psn_"));
        assert!(!is_macos_launch_psn_arg("-psn_0_bad"));
        assert!(!is_macos_launch_psn_arg("-psn_0_\u{202E}12"));
        assert!(!is_macos_launch_psn_arg(
            "-psn_0_123456789012345678901234567890"
        ));

        let explicit = PathBuf::from("/Users/test/repo");
        let non_root = PathBuf::from("/Users/test/work");
        let home = PathBuf::from("/Users/test");
        assert_eq!(
            resolve_default_workspace(
                Some(explicit.clone()),
                Some(PathBuf::from("/")),
                Some(home.clone())
            ),
            Some(explicit)
        );
        assert_eq!(
            resolve_default_workspace(None, Some(non_root.clone()), Some(home.clone())),
            Some(non_root)
        );
        assert_eq!(
            resolve_default_workspace(None, Some(PathBuf::from("/")), Some(home.clone())),
            Some(home)
        );
    }

    #[test]
    fn clamp_fidelity_and_backdrop_enforces_org_mdm_max_and_fail_closed() {
        let cfg = srx_kernel::SurfaceConfig {
            org_mdm_max_fidelity: Some("balanced".to_owned()),
            ..srx_kernel::SurfaceConfig::default()
        };
        let (p, pct, bm) = clamp_fidelity_and_backdrop_with_org_mdm(
            Some(srx_proto::FidelityProfile::Optical),
            Some(100),
            srx_kit::BackdropMode::Vibrancy,
            &cfg,
            false,
        );
        assert_eq!(p, Some(srx_proto::FidelityProfile::Balanced));
        assert_eq!(
            pct,
            Some(srx_proto::FidelityProfile::Balanced.default_level_pct())
        );
        assert_eq!(bm, srx_kit::BackdropMode::Vibrancy);

        let (auto_p, _, _) = clamp_fidelity_and_backdrop_with_org_mdm(
            None,
            None,
            srx_kit::BackdropMode::Auto,
            &cfg,
            false,
        );
        assert_eq!(auto_p, Some(srx_proto::FidelityProfile::Balanced));

        let (fc_p, fc_pct, fc_bm) = clamp_fidelity_and_backdrop_with_org_mdm(
            Some(srx_proto::FidelityProfile::Optical),
            Some(100),
            srx_kit::BackdropMode::Vibrancy,
            &srx_kernel::SurfaceConfig::default(),
            true,
        );
        assert_eq!(fc_p, Some(srx_proto::FidelityProfile::Flat));
        assert_eq!(
            fc_pct,
            Some(srx_proto::FidelityProfile::Flat.default_level_pct())
        );
        assert_eq!(fc_bm, srx_kit::BackdropMode::Opaque);
    }
}
