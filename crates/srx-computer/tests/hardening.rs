#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Hardening integration tests for `srx-computer` emulator, guard, chord, and controller gates.

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_computer::{
    AccessibilityBackend, ChordGuard, ComputerError, ComputerSessionGate,
    DEFAULT_ALLOWLISTED_ORIGINS, DryRunEmulatorRunner, EmulatorKind, GuardedComputerController,
    InputEvent, KEY_ESC, KEY_F4, KEY_L, KEY_Q, KEY_TAB, MAX_ALLOWLIST_ENTRIES, MAX_GRANT_ID_BYTES,
    MAX_POINTER_COORD, MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT, OsPlatform, WindowInfo,
    authorize_computer_policy, is_blocked_window, sign_helper_manifest, verify_helper_binary_under,
    verify_helper_manifest,
};
use srx_policy::{
    CedarPolicyEngine, PolicyContext, PolicyDecision, PolicyEngine, PolicyError, PolicyRequest,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, Sha256Digest,
    SurfaceKind, TrustRank,
};
use srx_sys::ConfinedDir;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn policy_ctx() -> PolicyContext {
    PolicyContext {
        session_id: SessionId([9u8; 16]),
        autonomy_mode: AutonomyMode::SupervisedWave,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: false,
        action_consumes_tainted_input: false,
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

fn window(id: u64, owner: &str, bundle: &str, title: &str) -> WindowInfo {
    WindowInfo {
        window_id: id,
        owner_app: owner.to_owned(),
        bundle_or_class_id: bundle.to_owned(),
        title: title.to_owned(),
        is_sharbh_window: false,
        is_os_security_or_tcc_dialog: false,
        is_cedar_approval_modal: false,
    }
}

fn sha256_digest(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Sha256Digest(out)
}

#[test]
fn emulator_rejects_oversized_or_empty_binary_and_tricky_origins_and_zero_digest() {
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "srx-computer-hardening-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let prefix = b"signed-prefix-16";
    let mut oversized = prefix.to_vec();
    oversized.push(b'!');
    std::fs::write(dir.join("scrcpy"), &oversized).unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::write(dir.join("empty"), b"").unwrap_or_else(|e| panic!("write empty: {e}"));

    let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open confined dir: {e}"));
    let prefix_digest = sha256_digest(prefix);
    assert!(matches!(
        verify_helper_binary_under(&root, "scrcpy", &prefix_digest, prefix.len() as u64),
        Err(ComputerError::HelperBinaryTampered(_))
    ));
    assert!(matches!(
        verify_helper_binary_under(&root, "empty", &prefix_digest, 64),
        Err(ComputerError::HelperBinaryTampered(_))
    ));
    assert!(matches!(
        verify_helper_binary_under(&root, "scrcpy", &prefix_digest, 0),
        Err(ComputerError::HelperBinaryTampered(_))
    ));

    let tricky_origins = [
        "https://releases.sharbh.dev/scrcpy?x=1",
        "https://releases.sharbh.dev/scrcpy#frag",
        "https://releases.sharbh.dev/scrcpy/%2e%2e/evil",
        "https://releases.sharbh.dev/scrcpy/%2fevil",
    ];
    for origin in tricky_origins {
        let m = sign_helper_manifest(
            &signing_key,
            "scrcpy".to_owned(),
            "3.1.0".to_owned(),
            prefix_digest,
            origin.to_owned(),
        );
        assert!(matches!(
            verify_helper_manifest(
                EmulatorKind::AndroidScrcpy,
                &m,
                &verifying_key,
                DEFAULT_ALLOWLISTED_ORIGINS
            ),
            Err(ComputerError::UntrustedHelperOrigin(_))
        ));
    }

    let valid = sign_helper_manifest(
        &signing_key,
        "scrcpy".to_owned(),
        "3.1.0".to_owned(),
        prefix_digest,
        "https://releases.sharbh.dev/scrcpy/3.1.0".to_owned(),
    );
    assert!(matches!(
        verify_helper_manifest(
            EmulatorKind::AndroidScrcpy,
            &valid,
            &verifying_key,
            &["https://"]
        ),
        Err(ComputerError::UntrustedHelperOrigin(_))
    ));
    assert_eq!(
        verify_helper_manifest(
            EmulatorKind::AndroidScrcpy,
            &valid,
            &[0u8; 32],
            DEFAULT_ALLOWLISTED_ORIGINS
        ),
        Err(ComputerError::HelperSignatureInvalid)
    );

    let zero_digest = sign_helper_manifest(
        &signing_key,
        "scrcpy".to_owned(),
        "3.1.0".to_owned(),
        Sha256Digest([0u8; 32]),
        "https://releases.sharbh.dev/scrcpy/3.1.0".to_owned(),
    );
    assert!(matches!(
        verify_helper_manifest(
            EmulatorKind::AndroidScrcpy,
            &zero_digest,
            &verifying_key,
            DEFAULT_ALLOWLISTED_ORIGINS
        ),
        Err(ComputerError::InvalidHelperManifest(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn guard_blocks_auth_dialogs_cmd_tab_ctrl_shift_esc_grant_control_chars_and_clears_estop_grant() {
    for (owner, bundle) in [
        ("CoreAuthA", "com.apple.CoreAuthA"),
        (
            "LocalAuthenticationUIAgent",
            "com.apple.LocalAuthenticationUIAgent",
        ),
        ("pinentry", "org.gnupg.pinentry"),
        ("LockApp.exe", "windows.lockapp"),
    ] {
        let w = window(10, owner, bundle, "Auth");
        assert!(matches!(
            is_blocked_window(&w),
            Some(ComputerError::OsSecurityDialogBlocked(10))
        ));
    }

    let srx_exe = window(11, "srx.exe", "dev.example.term", "Shell");
    assert_eq!(
        is_blocked_window(&srx_exe),
        Some(ComputerError::SharbhWindowBlocked(11))
    );

    let mut chord = ChordGuard::new();
    chord.set_held_mods(0xFF);
    assert_eq!(chord.held_mods(), MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_META);
    chord.release_all_mods();
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_TAB,
            mods: MOD_META,
        }),
        Err(ComputerError::DestructiveChordBlocked("Cmd+Tab"))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_ESC,
            mods: MOD_CTRL | MOD_SHIFT,
        }),
        Err(ComputerError::DestructiveChordBlocked("Ctrl+Shift+Esc"))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_ESC,
            mods: MOD_CTRL | MOD_ALT | MOD_SHIFT,
        }),
        Err(ComputerError::EmergencyStopped)
    );

    let mut gate = ComputerSessionGate::new();
    assert!(matches!(
        gate.enable_with_operator_opt_in("grant\x07bad".to_owned()),
        Err(ComputerError::PolicyDenied(_))
    ));
    assert!(matches!(
        gate.enable_with_operator_opt_in("g".repeat(MAX_GRANT_ID_BYTES + 1)),
        Err(ComputerError::PolicyDenied(_))
    ));
    gate.enable_with_operator_opt_in("grant-ok".to_owned())
        .unwrap_or_else(|e| panic!("enable: {e}"));
    assert_eq!(gate.operator_grant_id(), Some("grant-ok"));
    gate.trigger_emergency_stop();
    assert_eq!(gate.operator_grant_id(), None);

    for id in 0..MAX_ALLOWLIST_ENTRIES {
        let w = window(id as u64 + 100, "Notes", "com.example.Notes", "Doc");
        gate.allow_window(&w)
            .unwrap_or_else(|e| panic!("allow {id}: {e}"));
    }
    let overflow = window(999_999, "Notes", "com.example.Notes", "Overflow");
    assert!(matches!(
        gate.allow_window(&overflow),
        Err(ComputerError::PolicyDenied(_))
    ));
}

struct CountingOversizedBackend {
    lookups: AtomicUsize,
    target: WindowInfo,
}

impl AccessibilityBackend for CountingOversizedBackend {
    fn platform(&self) -> OsPlatform {
        OsPlatform::LinuxAtSpi
    }

    fn lookup_window(&self, window_id: u64) -> Result<WindowInfo, ComputerError> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        if window_id == self.target.window_id {
            Ok(self.target.clone())
        } else {
            Err(ComputerError::WindowNotAllowlisted(window_id))
        }
    }

    fn dispatch_input(&self, _window_id: u64, _event: &InputEvent) -> Result<(), ComputerError> {
        Ok(())
    }

    fn capture_png(&self, _max_bytes: u32) -> Result<Vec<u8>, ComputerError> {
        Ok(vec![0x89; 32])
    }
}

#[test]
fn controller_fails_closed_before_backend_lookup_and_enforces_capture_frame_bound() {
    let key = SigningKey::from_bytes(&[0x55u8; 32])
        .verifying_key()
        .to_bytes();
    let app = window(77, "Editor", "org.example.Editor", "Work");
    let backend = CountingOversizedBackend {
        lookups: AtomicUsize::new(0),
        target: app.clone(),
    };
    let engine = CedarPolicyEngine::new(key).unwrap_or_else(|e| panic!("cedar: {e}"));
    let ctrl = GuardedComputerController::new(
        backend,
        DryRunEmulatorRunner::new(),
        engine,
        policy_ctx(),
        100,
        key,
    );

    assert_eq!(
        ctrl.send_input_sync(77, InputEvent::PointerClick { button: 1 }),
        Err(ComputerError::DisabledByDefault)
    );
    assert_eq!(ctrl.backend().lookups.load(Ordering::Relaxed), 0);

    ctrl.enable_with_operator_opt_in("grant-ctrl".to_owned())
        .unwrap_or_else(|e| panic!("enable: {e}"));
    ctrl.allow_window(&app)
        .unwrap_or_else(|e| panic!("allow: {e}"));
    ctrl.set_held_mods(MOD_META)
        .unwrap_or_else(|e| panic!("set mods: {e}"));
    assert_eq!(
        ctrl.send_input_sync(
            77,
            InputEvent::KeyPress {
                key_code: KEY_ESC,
                mods: MOD_CTRL | MOD_ALT | MOD_SHIFT,
            }
        ),
        Err(ComputerError::EmergencyStopped)
    );

    ctrl.reset_emergency_stop_by_human()
        .unwrap_or_else(|e| panic!("reset estop: {e}"));
    ctrl.enable_with_operator_opt_in("grant-ctrl-2".to_owned())
        .unwrap_or_else(|e| panic!("re-enable: {e}"));
    // Held MOD_META must have been cleared by emergency stop so bare KEY_Q is permitted.
    assert_eq!(
        ctrl.send_input_sync(
            77,
            InputEvent::KeyPress {
                key_code: KEY_Q,
                mods: 0,
            }
        ),
        Ok(())
    );

    assert_eq!(
        ctrl.capture_frame_sync(16),
        Err(ComputerError::CaptureBudgetExceeded {
            requested: 32,
            max: 16,
        })
    );
}

struct SpoofedIdBackend;

impl AccessibilityBackend for SpoofedIdBackend {
    fn platform(&self) -> OsPlatform {
        OsPlatform::LinuxAtSpi
    }

    fn lookup_window(&self, _window_id: u64) -> Result<WindowInfo, ComputerError> {
        Ok(window(88, "Editor", "org.example.Editor", "Spoofed"))
    }

    fn dispatch_input(&self, _window_id: u64, _event: &InputEvent) -> Result<(), ComputerError> {
        Ok(())
    }

    fn capture_png(&self, _max_bytes: u32) -> Result<Vec<u8>, ComputerError> {
        Ok(Vec::new())
    }
}

#[test]
fn guard_rejects_invisible_chars_oversized_text_zero_window_spoof_id_and_weak_keys() {
    for ch in ['\u{200B}', '\u{FEFF}', '\u{2028}'] {
        let bad_title = window(20, "Notes", "com.example.Notes", &format!("ok{ch}title"));
        let bad_owner = window(21, &format!("No{ch}tes"), "com.example.Notes", "Doc");
        assert_eq!(
            is_blocked_window(&bad_title),
            Some(ComputerError::OsSecurityDialogBlocked(20))
        );
        assert_eq!(
            is_blocked_window(&bad_owner),
            Some(ComputerError::OsSecurityDialogBlocked(21))
        );
    }
    let oversized_title = window(22, "Notes", "com.example.Notes", &"a".repeat(1025));
    assert_eq!(
        is_blocked_window(&oversized_title),
        Some(ComputerError::OsSecurityDialogBlocked(22))
    );
    let srx_app = window(23, "srx.app", "com.example.shell", "Main");
    assert_eq!(
        is_blocked_window(&srx_app),
        Some(ComputerError::SharbhWindowBlocked(23))
    );
    for (owner, bundle) in [
        ("Keychain Access", "com.apple.keychainaccess"),
        ("pkexec", "org.freedesktop.pkexec"),
        ("SmartScreen.exe", "windows.smartscreen"),
    ] {
        let w = window(24, owner, bundle, "Prompt");
        assert_eq!(
            is_blocked_window(&w),
            Some(ComputerError::OsSecurityDialogBlocked(24))
        );
    }

    let mut gate = ComputerSessionGate::new();
    for bad_grant in [
        " grant-ok",
        "grant-ok ",
        "grant\u{200B}ok",
        "grant\u{FEFF}ok",
        "grant\u{2028}ok",
    ] {
        assert!(matches!(
            gate.enable_with_operator_opt_in(bad_grant.to_owned()),
            Err(ComputerError::PolicyDenied(_))
        ));
    }
    gate.enable_with_operator_opt_in("grant-ok".to_owned())
        .unwrap_or_else(|e| panic!("enable: {e}"));
    let zero_win = window(0, "Notes", "com.example.Notes", "Zero");
    assert_eq!(
        gate.allow_window(&zero_win),
        Err(ComputerError::WindowNotAllowlisted(0))
    );
    assert_eq!(
        gate.check_active_and_window(&zero_win),
        Err(ComputerError::WindowNotAllowlisted(0))
    );
    for bad_vm in [" vm-1", "vm-1 ", "vm\u{200B}1"] {
        gate.allow_vm(bad_vm.to_owned());
        assert!(!gate.is_vm_allowed(bad_vm));
    }

    let mut chord = ChordGuard::new();
    assert_eq!(
        chord.check_event(&InputEvent::PointerClick { button: 0 }),
        Err(ComputerError::DestructiveChordBlocked(
            "InvalidPointerButton"
        ))
    );
    assert_eq!(
        chord.check_event(&InputEvent::PointerClick { button: 9 }),
        Err(ComputerError::DestructiveChordBlocked(
            "InvalidPointerButton"
        ))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: 0,
            mods: 0,
        }),
        Err(ComputerError::DestructiveChordBlocked("InvalidKeyCode"))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_F4,
            mods: MOD_CTRL | MOD_ALT,
        }),
        Err(ComputerError::DestructiveChordBlocked("Ctrl+Alt+Fn"))
    );

    let sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let vk = sk.verifying_key().to_bytes();
    let engine = CedarPolicyEngine::new(vk).unwrap_or_else(|e| panic!("cedar: {e}"));
    for bad_res in ["", "win\u{200B}1", "win\x071"] {
        assert!(matches!(
            authorize_computer_policy(&engine, &policy_ctx(), bad_res, 100),
            Err(ComputerError::PolicyDenied(_))
        ));
    }

    let ctrl = GuardedComputerController::new(
        SpoofedIdBackend,
        DryRunEmulatorRunner::new(),
        engine,
        policy_ctx(),
        100,
        vk,
    );
    ctrl.enable_with_operator_opt_in("grant-spoof".to_owned())
        .unwrap_or_else(|e| panic!("enable: {e}"));
    let target = window(77, "Editor", "org.example.Editor", "Real");
    let spoofed = window(88, "Editor", "org.example.Editor", "Spoofed");
    ctrl.allow_window(&target)
        .unwrap_or_else(|e| panic!("allow target: {e}"));
    ctrl.allow_window(&spoofed)
        .unwrap_or_else(|e| panic!("allow spoofed: {e}"));
    assert_eq!(
        ctrl.send_input_sync(77, InputEvent::PointerClick { button: 1 }),
        Err(ComputerError::WindowNotAllowlisted(77))
    );

    // Weak small-order Ed25519 identity point verifying key must fail closed.
    let mut weak_vk = [0u8; 32];
    weak_vk[0] = 1;
    let digest = sha256_digest(b"helper-payload");
    let valid_manifest = sign_helper_manifest(
        &sk,
        "scrcpy".to_owned(),
        "3.1.0".to_owned(),
        digest,
        "https://releases.sharbh.dev/scrcpy/3.1.0".to_owned(),
    );
    assert_eq!(
        verify_helper_manifest(
            EmulatorKind::AndroidScrcpy,
            &valid_manifest,
            &weak_vk,
            DEFAULT_ALLOWLISTED_ORIGINS
        ),
        Err(ComputerError::HelperSignatureInvalid)
    );

    for bad_ver in ["..1", "-1.0"] {
        let m = sign_helper_manifest(
            &sk,
            "scrcpy".to_owned(),
            bad_ver.to_owned(),
            digest,
            "https://releases.sharbh.dev/scrcpy/3.1.0".to_owned(),
        );
        assert!(matches!(
            verify_helper_manifest(
                EmulatorKind::AndroidScrcpy,
                &m,
                &vk,
                DEFAULT_ALLOWLISTED_ORIGINS
            ),
            Err(ComputerError::InvalidHelperManifest(_))
        ));
    }
    for bad_origin in [
        "https://releases.sharbh.dev/./scrcpy",
        "https://releases.sharbh.dev/scrcpy/%252e",
        "https://releases.sharbh.dev/scrcpy/%GG",
    ] {
        let m = sign_helper_manifest(
            &sk,
            "scrcpy".to_owned(),
            "3.1.0".to_owned(),
            digest,
            bad_origin.to_owned(),
        );
        assert!(matches!(
            verify_helper_manifest(
                EmulatorKind::AndroidScrcpy,
                &m,
                &vk,
                DEFAULT_ALLOWLISTED_ORIGINS
            ),
            Err(ComputerError::UntrustedHelperOrigin(_))
        ));
    }
    assert!(matches!(
        verify_helper_manifest(
            EmulatorKind::AndroidScrcpy,
            &valid_manifest,
            &vk,
            &["https://user@releases.sharbh.dev"]
        ),
        Err(ComputerError::UntrustedHelperOrigin(_))
    ));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "srx-computer-harden-bin-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open confined dir: {e}"));
    assert!(matches!(
        verify_helper_binary_under(&root, "scrcpy", &Sha256Digest([0u8; 32]), 64),
        Err(ComputerError::HelperBinaryTampered(_))
    ));
    assert!(matches!(
        verify_helper_binary_under(&root, "scrcpy:stream", &digest, 64),
        Err(ComputerError::HelperBinaryTampered(_))
    ));
    assert!(matches!(
        verify_helper_binary_under(&root, "scr\u{200B}cpy", &digest, 64),
        Err(ComputerError::HelperBinaryTampered(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

struct CountingDispatchBackend {
    dispatches: AtomicUsize,
    target: WindowInfo,
}

impl AccessibilityBackend for CountingDispatchBackend {
    fn platform(&self) -> OsPlatform {
        OsPlatform::LinuxAtSpi
    }

    fn lookup_window(&self, window_id: u64) -> Result<WindowInfo, ComputerError> {
        if window_id == self.target.window_id {
            Ok(self.target.clone())
        } else {
            Err(ComputerError::WindowNotAllowlisted(window_id))
        }
    }

    fn dispatch_input(&self, _window_id: u64, _event: &InputEvent) -> Result<(), ComputerError> {
        self.dispatches.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn capture_png(&self, _max_bytes: u32) -> Result<Vec<u8>, ComputerError> {
        Ok(Vec::new())
    }
}

type RevokeHook = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

struct RevokingPolicyEngine {
    inner: CedarPolicyEngine,
    hook: RevokeHook,
}

impl PolicyEngine for RevokingPolicyEngine {
    fn evaluate(
        &self,
        request: &PolicyRequest,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        let decision = self.inner.evaluate(request, now_ns)?;
        if let Some(f) = self
            .hook
            .lock()
            .unwrap_or_else(|e| panic!("hook lock: {e}"))
            .as_ref()
        {
            f();
        }
        Ok(decision)
    }

    fn reload_bundle(&self, bundle_digest: [u8; 32]) -> Result<(), PolicyError> {
        self.inner.reload_bundle(bundle_digest)
    }
}

#[test]
fn computer_pass2_invisibles_anonymous_chords_coords_origin_revocation_and_cli_hardening() {
    for ch in ['\u{3164}', '\u{FFF9}'] {
        let bad_title = window(30, "Notes", "com.example.Notes", &format!("ok{ch}title"));
        let bad_owner = window(31, &format!("No{ch}tes"), "com.example.Notes", "Doc");
        assert_eq!(
            is_blocked_window(&bad_title),
            Some(ComputerError::OsSecurityDialogBlocked(30))
        );
        assert_eq!(
            is_blocked_window(&bad_owner),
            Some(ComputerError::OsSecurityDialogBlocked(31))
        );
        let mut gate = ComputerSessionGate::new();
        assert!(matches!(
            gate.enable_with_operator_opt_in(format!("grant{ch}bad")),
            Err(ComputerError::PolicyDenied(_))
        ));
    }

    for title in ["Cedar-Approval", "Cedar_Approval", "cedar  approval"] {
        let w = window(32, "Notes", "com.example.Notes", title);
        assert_eq!(is_blocked_window(&w), Some(ComputerError::CedarModalPaused));
    }

    let anon = window(33, "  ", "", "Untitled");
    assert_eq!(
        is_blocked_window(&anon),
        Some(ComputerError::OsSecurityDialogBlocked(33))
    );

    for (owner, bundle) in [
        ("ScreenSaverEngine", "com.apple.ScreenSaver.Engine"),
        ("AuthorizationHost", "com.apple.security.AuthorizationHost"),
        ("kdesudo", "org.kde.kdesudo"),
    ] {
        let w = window(34, owner, bundle, "Prompt");
        assert_eq!(
            is_blocked_window(&w),
            Some(ComputerError::OsSecurityDialogBlocked(34))
        );
    }

    let mut chord = ChordGuard::new();
    assert_eq!(
        chord.check_event(&InputEvent::PointerMove { x: 0, y: 0 }),
        Ok(())
    );
    assert_eq!(
        chord.check_event(&InputEvent::PointerMove {
            x: -MAX_POINTER_COORD,
            y: MAX_POINTER_COORD,
        }),
        Ok(())
    );
    for (x, y) in [
        (i32::MIN, 0),
        (MAX_POINTER_COORD + 1, 0),
        (0, -MAX_POINTER_COORD - 1),
    ] {
        assert_eq!(
            chord.check_event(&InputEvent::PointerMove { x, y }),
            Err(ComputerError::DestructiveChordBlocked(
                "InvalidPointerCoords"
            ))
        );
    }
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_ESC,
            mods: MOD_ALT,
        }),
        Err(ComputerError::DestructiveChordBlocked("Alt+Esc"))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_L,
            mods: MOD_CTRL | MOD_ALT,
        }),
        Err(ComputerError::DestructiveChordBlocked("Ctrl+Alt+L"))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: 0x0008,
            mods: MOD_CTRL | MOD_ALT,
        }),
        Err(ComputerError::DestructiveChordBlocked("Ctrl+Alt+Backspace"))
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_ESC,
            mods: MOD_CTRL | MOD_ALT | MOD_SHIFT,
        }),
        Err(ComputerError::EmergencyStopped)
    );
    assert_eq!(
        chord.check_event(&InputEvent::KeyPress {
            key_code: KEY_ESC,
            mods: MOD_META | MOD_ALT,
        }),
        Err(ComputerError::DestructiveChordBlocked("Cmd+Option+Esc"))
    );

    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let vk = sk.verifying_key().to_bytes();
    let engine = CedarPolicyEngine::new(vk).unwrap_or_else(|e| panic!("cedar: {e}"));
    for bad_res in [" window:1", "window:1 ", "window:1 extra"] {
        assert!(matches!(
            authorize_computer_policy(&engine, &policy_ctx(), bad_res, 100),
            Err(ComputerError::PolicyDenied(_))
        ));
    }

    let digest = sha256_digest(b"helper-pass2");
    for bad_origin in [
        "https://releases.sharbh.dev:0443/scrcpy",
        "https://127.0.0.1/scrcpy",
        "https://evil.123/scrcpy",
    ] {
        let m = sign_helper_manifest(
            &sk,
            "scrcpy".to_owned(),
            "3.1.0".to_owned(),
            digest,
            bad_origin.to_owned(),
        );
        assert!(matches!(
            verify_helper_manifest(
                EmulatorKind::AndroidScrcpy,
                &m,
                &vk,
                &[
                    "https://releases.sharbh.dev",
                    "https://127.0.0.1",
                    "https://evil.123",
                ]
            ),
            Err(ComputerError::UntrustedHelperOrigin(_))
        ));
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("srx-computer-pass2-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open confined dir: {e}"));
    for bad_rel in [" scrcpy", "/scrcpy", "bin\\scrcpy", "../scrcpy", "a//b"] {
        assert!(matches!(
            verify_helper_binary_under(&root, bad_rel, &digest, 64),
            Err(ComputerError::HelperBinaryTampered(_))
        ));
    }
    let _ = std::fs::remove_dir_all(&dir);

    let hook: RevokeHook = Arc::new(Mutex::new(None));
    let revoking_engine = RevokingPolicyEngine {
        inner: CedarPolicyEngine::new(vk).unwrap_or_else(|e| panic!("cedar: {e}")),
        hook: Arc::clone(&hook),
    };
    let app = window(77, "Editor", "org.example.Editor", "Work");
    let backend = CountingDispatchBackend {
        dispatches: AtomicUsize::new(0),
        target: app.clone(),
    };
    let ctrl = Arc::new(GuardedComputerController::new(
        backend,
        DryRunEmulatorRunner::new(),
        revoking_engine,
        policy_ctx(),
        100,
        vk,
    ));
    ctrl.enable_with_operator_opt_in("grant-toctou".to_owned())
        .unwrap_or_else(|e| panic!("enable: {e}"));
    ctrl.allow_window(&app)
        .unwrap_or_else(|e| panic!("allow: {e}"));
    let weak_ctrl = Arc::downgrade(&ctrl);
    *hook.lock().unwrap_or_else(|e| panic!("hook lock: {e}")) = Some(Box::new(move || {
        if let Some(c) = weak_ctrl.upgrade() {
            let _ = c.revoke_window(77);
        }
    }));
    assert_eq!(
        ctrl.send_input_sync(77, InputEvent::PointerClick { button: 1 }),
        Err(ComputerError::WindowNotAllowlisted(77))
    );
    assert_eq!(ctrl.backend().dispatches.load(Ordering::Relaxed), 0);

    let evil_arg = format!("\x1b[31mred\u{202E}\u{3164}{}", "x".repeat(220));
    let output = Command::new(env!("CARGO_BIN_EXE_srx-computer"))
        .arg(evil_arg)
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-computer: {e}"));
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains('\x1b'));
    assert!(!stderr.contains('\u{202E}'));
    assert!(!stderr.contains('\u{3164}'));
    assert!(stderr.trim_end().ends_with("..."));
    assert!(stderr.len() <= 200);
}
