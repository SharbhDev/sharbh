#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Standalone CLI entry point for `srx-computer` self-testing and diagnostics.

use ed25519_dalek::SigningKey;
use srx_computer::{
    ComputerControl, DryRunAccessibilityBackend, DryRunEmulatorRunner, EmulatorKind,
    GuardedComputerController, InputEvent, KEY_A, KEY_ESC, KEY_Q, MOD_ALT, MOD_CTRL, MOD_META,
    MOD_SHIFT, OsPlatform, WindowInfo, sign_helper_manifest,
};
use srx_policy::{CedarPolicyEngine, PolicyContext};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, Sha256Digest,
    SurfaceKind, TrustRank,
};
use std::env;
use std::future::Future;
use std::pin::pin;
use std::process::ExitCode;
use std::task::{Context, Poll, Waker};

fn poll_ready<F: Future>(fut: F) -> Result<F::Output, String> {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(fut).poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => {
            Err("unexpected Pending from synchronous ComputerControl future".to_owned())
        }
    }
}

fn print_help() {
    println!(
        "srx-computer {} — three-OS accessibility guard and verified emulator interop\n\n\
         USAGE:\n\
         \x20 srx-computer --help        Show this help message\n\
         \x20 srx-computer --version     Show crate version\n\
         \x20 srx-computer --self-test   Verify default-off, INV-GUI-10, chords, Cedar, and helper signing",
        env!("CARGO_PKG_VERSION")
    );
}

fn sample_policy_ctx(tainted: bool) -> PolicyContext {
    PolicyContext {
        session_id: SessionId([1u8; 16]),
        autonomy_mode: AutonomyMode::SupervisedWave,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: tainted,
        action_consumes_tainted_input: tainted,
        target_is_pinned_llm_provider: false,
        source_trust_rank: TrustRank::VerifiedArtifact,
        action_risk: ActionRisk::LocalReversible,
        human_approved: false,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: false,
        room_shared: false,
        scrubbed_clean: true,
        surface_kind: SurfaceKind::DesktopGui,
        peer_role: "Operator".to_owned(),
        peer_verified: true,
        peer_revoked: false,
        target_url_scheme: None,
        target_url_host: None,
        target_url_path: None,
        expected_source_digest: None,
        declassification: None,
    }
}

fn run_self_test() -> Result<String, String> {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();
    let backend = DryRunAccessibilityBackend::new(OsPlatform::current());
    let target = WindowInfo {
        window_id: 101,
        owner_app: "Notes".to_owned(),
        bundle_or_class_id: "com.apple.Notes".to_owned(),
        title: "Scratch".to_owned(),
        is_sharbh_window: false,
        is_os_security_or_tcc_dialog: false,
        is_cedar_approval_modal: false,
    };
    let sharbh = WindowInfo {
        window_id: 102,
        owner_app: "Sharbh".to_owned(),
        bundle_or_class_id: "dev.sharbh.srx-ui".to_owned(),
        title: "Workspace".to_owned(),
        is_sharbh_window: true,
        is_os_security_or_tcc_dialog: false,
        is_cedar_approval_modal: false,
    };
    let tcc = WindowInfo {
        window_id: 103,
        owner_app: "UserNotificationCenter".to_owned(),
        bundle_or_class_id: "com.apple.UserNotificationCenter".to_owned(),
        title: "Accessibility Permission".to_owned(),
        is_sharbh_window: false,
        is_os_security_or_tcc_dialog: true,
        is_cedar_approval_modal: false,
    };
    backend
        .register_window(target.clone())
        .map_err(|e| e.to_string())?;
    backend
        .register_window(sharbh.clone())
        .map_err(|e| e.to_string())?;
    backend
        .register_window(tcc.clone())
        .map_err(|e| e.to_string())?;

    let engine = CedarPolicyEngine::new(verifying_key).map_err(|e| e.to_string())?;
    let ctrl = GuardedComputerController::new(
        backend,
        DryRunEmulatorRunner::new(),
        engine,
        sample_policy_ctx(false),
        1_000,
        verifying_key,
    );

    if poll_ready(ctrl.send_input(
        101,
        InputEvent::KeyPress {
            key_code: KEY_A,
            mods: 0,
        },
    ))?
    .is_ok()
    {
        return Err("default-off gate allowed input".to_owned());
    }
    ctrl.enable_with_operator_opt_in("grant-self-test".to_owned())
        .map_err(|e| e.to_string())?;
    if ctrl.allow_window(&sharbh).is_ok() || ctrl.allow_window(&tcc).is_ok() {
        return Err("allowlist accepted Sharbh or TCC window".to_owned());
    }
    ctrl.allow_window(&target).map_err(|e| e.to_string())?;
    if poll_ready(ctrl.send_input(
        101,
        InputEvent::KeyPress {
            key_code: KEY_Q,
            mods: MOD_META,
        },
    ))?
    .is_ok()
    {
        return Err("destructive chord Cmd+Q was not blocked".to_owned());
    }
    ctrl.set_cedar_modal_open(true).map_err(|e| e.to_string())?;
    if poll_ready(ctrl.send_input(101, InputEvent::PointerClick { button: 1 }))?.is_ok() {
        return Err("Cedar modal open did not pause input".to_owned());
    }
    ctrl.set_cedar_modal_open(false)
        .map_err(|e| e.to_string())?;
    poll_ready(ctrl.send_input(
        101,
        InputEvent::KeyPress {
            key_code: KEY_A,
            mods: 0,
        },
    ))?
    .map_err(|e| format!("expected safe input pass: {e}"))?;

    let frame = poll_ready(ctrl.capture_frame(64))?.map_err(|e| format!("capture_frame: {e}"))?;
    if frame.is_empty() {
        return Err("capture_frame returned empty bytes".to_owned());
    }

    let manifest = sign_helper_manifest(
        &signing_key,
        "scrcpy".to_owned(),
        "3.1.0".to_owned(),
        Sha256Digest([0xAA; 32]),
        "https://releases.sharbh.dev/scrcpy/3.1.0".to_owned(),
    );
    poll_ready(ctrl.launch_emulator(EmulatorKind::AndroidScrcpy, &manifest))?
        .map_err(|e| format!("launch_emulator: {e}"))?;
    let mut forged = manifest;
    forged.ed25519_sig[0] ^= 0xFF;
    if poll_ready(ctrl.launch_emulator(EmulatorKind::AndroidScrcpy, &forged))?.is_ok() {
        return Err("forged helper manifest was accepted".to_owned());
    }

    if poll_ready(ctrl.send_input(
        101,
        InputEvent::KeyPress {
            key_code: KEY_ESC,
            mods: MOD_CTRL | MOD_ALT | MOD_SHIFT,
        },
    ))?
    .is_ok()
    {
        return Err("hardware emergency stop chord did not trigger".to_owned());
    }

    Ok(
        "srx-computer self-test OK: default_off=pass allowlist=pass chords=pass modal=pass cedar=pass emulator=pass estop=pass"
            .to_owned(),
    )
}

const MAX_CLI_ERR_DISPLAY_CHARS: usize = 128;

const fn is_invisible_format_cli(ch: char) -> bool {
    matches!(
        ch,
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
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_cli_args(args: &[&str]) -> String {
    let raw = args.join(" ");
    let mut chars = raw.chars().peekable();
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('\u{0040}'..='\u{007E}').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() || is_invisible_format_cli(ch) {
            continue;
        }
        if count >= MAX_CLI_ERR_DISPLAY_CHARS {
            truncated = true;
            break;
        }
        out.push(ch);
        count += 1;
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match refs.as_slice() {
        [] | ["--help" | "-h"] => {
            print_help();
            ExitCode::SUCCESS
        }
        ["--version" | "-V"] => {
            println!("srx-computer {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["--self-test"] => match run_self_test() {
            Ok(msg) => {
                println!("{msg}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("srx-computer self-test FAILED: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!(
                "error: unrecognized arguments: {}",
                sanitize_cli_args(&refs)
            );
            ExitCode::from(2)
        }
    }
}
