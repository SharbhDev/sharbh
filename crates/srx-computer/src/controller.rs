//! Guarded controller wiring [`ComputerSessionGate`], [`ChordGuard`], `Cedar`, and emulators.

use crate::backend::AccessibilityBackend;
use crate::emulator::{
    DEFAULT_ALLOWLISTED_ORIGINS, EmulatorRunner, verify_helper_binary_under, verify_helper_manifest,
};
use crate::guard::{ChordGuard, ComputerSessionGate, authorize_computer_policy};
use crate::overlay::{DEFAULT_OVERLAY_TTL_NS, OverlayRect, OverlayScene, OverlayTracker};
use crate::types::{
    ComputerControl, ComputerError, EmulatorKind, InputEvent, MAX_CAPTURE_FRAME_BYTES,
    MAX_HELPER_BINARY_BYTES, SignedHelperManifest, WindowInfo,
};
use async_trait::async_trait;
use srx_kit::SurfaceError;
use srx_policy::{PolicyContext, PolicyEngine};
use srx_sys::ConfinedDir;
use std::sync::Mutex;

struct ControllerState {
    gate: ComputerSessionGate,
    chord_guard: ChordGuard,
    overlay: OverlayTracker,
    policy_ctx: PolicyContext,
    now_ns: i64,
}

/// Fail-closed orchestrator implementing [`ComputerControl`] without holding locks across `.await`.
pub struct GuardedComputerController<B, E, P> {
    state: Mutex<ControllerState>,
    backend: B,
    emulator: E,
    policy_engine: P,
    pinned_release_key: [u8; 32],
    allowlisted_origins: Vec<String>,
    helper_root: Option<(ConfinedDir, String)>,
}

impl<B, E, P> GuardedComputerController<B, E, P>
where
    B: AccessibilityBackend,
    E: EmulatorRunner,
    P: PolicyEngine,
{
    /// Constructs a controller disabled by default with pinned release key and default origins.
    pub fn new(
        backend: B,
        emulator: E,
        policy_engine: P,
        policy_ctx: PolicyContext,
        now_ns: i64,
        pinned_release_key: [u8; 32],
    ) -> Self {
        Self {
            state: Mutex::new(ControllerState {
                gate: ComputerSessionGate::new(),
                chord_guard: ChordGuard::new(),
                overlay: OverlayTracker::new(),
                policy_ctx,
                now_ns,
            }),
            backend,
            emulator,
            policy_engine,
            pinned_release_key,
            allowlisted_origins: DEFAULT_ALLOWLISTED_ORIGINS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            helper_root: None,
        }
    }

    /// Overrides the pinned HTTPS origin allowlist used for manifest verification.
    pub fn with_allowlisted_origins(mut self, origins: Vec<String>) -> Self {
        self.allowlisted_origins = origins;
        self
    }

    /// Configures a confined helper directory and relative binary path for SHA-256 verification.
    pub fn with_helper_binary(mut self, root: ConfinedDir, rel_path: String) -> Self {
        self.helper_root = Some((root, rel_path));
        self
    }

    /// Enables computer control after explicit operator opt-in.
    pub fn enable_with_operator_opt_in(&self, grant_id: String) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        let badge = grant_id.clone();
        st.gate.enable_with_operator_opt_in(grant_id)?;
        let now_ns = st.now_ns;
        st.overlay.set_active(&badge, now_ns);
        Ok(())
    }

    /// Disables computer control and revokes the active operator grant.
    pub fn disable(&self) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.gate.disable();
        let now_ns = st.now_ns;
        st.overlay.set_disabled(now_ns);
        Ok(())
    }

    /// Allowlists a non-blocked window identifier.
    pub fn allow_window(&self, window: &WindowInfo) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.gate.allow_window(window)
    }

    /// Removes a window identifier from the allowlist.
    pub fn revoke_window(&self, window_id: u64) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.gate.revoke_window(window_id);
        Ok(())
    }

    /// Updates held modifier state for stateful destructive chord filtering.
    pub fn set_held_mods(&self, mods: u8) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.chord_guard.set_held_mods(mods);
        Ok(())
    }

    /// Notifies the controller that a `Cedar` approval modal opened or closed.
    pub fn set_cedar_modal_open(&self, open: bool) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        if open {
            st.gate.notify_cedar_modal_open();
        } else {
            st.gate.notify_cedar_modal_closed();
        }
        st.overlay.set_cedar_modal_paused(open);
        Ok(())
    }

    /// Latches the emergency stop immediately.
    pub fn trigger_emergency_stop(&self) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.gate.trigger_emergency_stop();
        st.chord_guard.release_all_mods();
        let now_ns = st.now_ns;
        st.overlay.latch_emergency_stop(now_ns);
        Ok(())
    }

    /// Clears the emergency stop latch after explicit human reset.
    pub fn reset_emergency_stop_by_human(&self) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.gate.reset_emergency_stop_by_human();
        st.overlay.clear_emergency_stop();
        Ok(())
    }

    /// Registers one redacted window region on the visual overlay surface.
    pub fn register_redacted_window(
        &self,
        window: &WindowInfo,
        rect: OverlayRect,
    ) -> Result<u64, ComputerError> {
        let mut st = self.lock_state()?;
        let now_ns = st.now_ns;
        st.overlay.register_redacted_window(window, rect, now_ns)
    }

    /// Removes any redaction mask bound to `window_id`.
    pub fn clear_redacted_window(&self, window_id: u64) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        st.overlay.clear_redacted_window(window_id);
        Ok(())
    }

    /// Returns a pruned snapshot of the current visual overlay scene at `now_ns`.
    pub fn overlay_scene(&self, now_ns: i64) -> Result<OverlayScene, ComputerError> {
        let mut st = self.lock_state()?;
        Ok(st.overlay.snapshot(now_ns))
    }

    /// Replaces the active `Cedar` policy context and monotonic timestamp.
    pub fn update_policy_context(
        &self,
        policy_ctx: PolicyContext,
        now_ns: i64,
    ) -> Result<(), ComputerError> {
        let mut st = self.lock_state()?;
        if now_ns < st.now_ns {
            return Err(ComputerError::PolicyDenied(
                "policy timestamp cannot move backwards".to_owned(),
            ));
        }
        st.policy_ctx = policy_ctx;
        st.now_ns = now_ns;
        Ok(())
    }

    /// Returns a reference to the underlying accessibility backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a reference to the underlying emulator runner.
    pub fn emulator(&self) -> &E {
        &self.emulator
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, ControllerState>, ComputerError> {
        self.state
            .lock()
            .map_err(|_| ComputerError::PlatformUnavailable("controller lock poisoned".to_owned()))
    }

    /// Synchronous guarded input dispatch (`FF-108`, `INV-GUI-10`).
    pub fn send_input_sync(
        &self,
        target_window_id: u64,
        event: InputEvent,
    ) -> Result<(), ComputerError> {
        {
            let st = self.lock_state()?;
            st.gate.check_active()?;
        }
        let window = self.backend.lookup_window(target_window_id)?;
        if window.window_id != target_window_id {
            return Err(ComputerError::WindowNotAllowlisted(target_window_id));
        }
        let (ctx, now_ns) = {
            let mut st = self.lock_state()?;
            st.gate.check_active_and_window(&window)?;
            match st.chord_guard.check_event(&event) {
                Ok(()) => {}
                Err(ComputerError::EmergencyStopped) => {
                    st.gate.trigger_emergency_stop();
                    st.chord_guard.release_all_mods();
                    let now_ns = st.now_ns;
                    st.overlay.latch_emergency_stop(now_ns);
                    return Err(ComputerError::EmergencyStopped);
                }
                Err(err) => return Err(err),
            }
            (st.policy_ctx.clone(), st.now_ns)
        };
        authorize_computer_policy(
            &self.policy_engine,
            &ctx,
            &format!("window:{target_window_id}"),
            now_ns,
        )?;
        {
            let st = self.lock_state()?;
            st.gate.check_active_and_window(&window)?;
        }
        self.backend.dispatch_input(target_window_id, &event)?;
        {
            let mut st = self.lock_state()?;
            let now_ns = st.now_ns;
            st.overlay
                .record_input_event(target_window_id, &event, now_ns, DEFAULT_OVERLAY_TTL_NS);
        }
        Ok(())
    }

    /// Synchronous guarded frame capture bounded by [`MAX_CAPTURE_FRAME_BYTES`].
    pub fn capture_frame_sync(&self, max_bytes: u32) -> Result<Vec<u8>, ComputerError> {
        let (ctx, now_ns) = {
            let st = self.lock_state()?;
            st.gate.check_active()?;
            (st.policy_ctx.clone(), st.now_ns)
        };
        authorize_computer_policy(&self.policy_engine, &ctx, "display:capture", now_ns)?;
        {
            let st = self.lock_state()?;
            st.gate.check_active()?;
        }
        if max_bytes == 0 || max_bytes > MAX_CAPTURE_FRAME_BYTES {
            return Err(ComputerError::CaptureBudgetExceeded {
                requested: max_bytes,
                max: MAX_CAPTURE_FRAME_BYTES,
            });
        }
        let frame = self.backend.capture_png(max_bytes)?;
        if frame.len() > max_bytes as usize {
            return Err(ComputerError::CaptureBudgetExceeded {
                requested: u32::try_from(frame.len()).unwrap_or(u32::MAX),
                max: max_bytes,
            });
        }
        Ok(frame)
    }

    /// Synchronous verified emulator launch (`FF-109`).
    pub fn launch_emulator_sync(
        &self,
        kind: EmulatorKind,
        manifest: &SignedHelperManifest,
    ) -> Result<(), ComputerError> {
        let (ctx, now_ns) = {
            let st = self.lock_state()?;
            st.gate.check_active()?;
            (st.policy_ctx.clone(), st.now_ns)
        };
        authorize_computer_policy(
            &self.policy_engine,
            &ctx,
            &format!("emulator:{}", kind.expected_helper_name()),
            now_ns,
        )?;
        if self.pinned_release_key == [0u8; 32] {
            return Err(ComputerError::HelperSignatureInvalid);
        }
        if self.allowlisted_origins.is_empty() {
            return Err(ComputerError::UntrustedHelperOrigin(
                "no allowlisted release origins configured".to_owned(),
            ));
        }
        let origins: Vec<&str> = self
            .allowlisted_origins
            .iter()
            .map(String::as_str)
            .collect();
        verify_helper_manifest(kind, manifest, &self.pinned_release_key, &origins)?;
        if let Some((root, rel_path)) = &self.helper_root {
            let _len = verify_helper_binary_under(
                root,
                rel_path,
                &manifest.sha256,
                MAX_HELPER_BINARY_BYTES,
            )?;
        }
        {
            let st = self.lock_state()?;
            st.gate.check_active()?;
        }
        self.emulator.launch_verified(kind, manifest)
    }
}

#[async_trait]
impl<B, E, P> ComputerControl for GuardedComputerController<B, E, P>
where
    B: AccessibilityBackend,
    E: EmulatorRunner,
    P: PolicyEngine,
{
    async fn send_input(
        &self,
        target_window_id: u64,
        event: InputEvent,
    ) -> Result<(), SurfaceError> {
        self.send_input_sync(target_window_id, event)
            .map_err(SurfaceError::from)
    }

    async fn capture_frame(&self, max_bytes: u32) -> Result<Vec<u8>, SurfaceError> {
        self.capture_frame_sync(max_bytes)
            .map_err(SurfaceError::from)
    }

    async fn launch_emulator(
        &self,
        kind: EmulatorKind,
        manifest: &SignedHelperManifest,
    ) -> Result<(), SurfaceError> {
        self.launch_emulator_sync(kind, manifest)
            .map_err(SurfaceError::from)
    }
}

#[cfg(test)]
mod controller_hardening_tests {
    use super::*;
    use crate::{DryRunAccessibilityBackend, DryRunEmulatorRunner, OsPlatform};
    use srx_policy::CedarPolicyEngine;
    use srx_proto::{
        ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, SurfaceKind,
        TrustRank,
    };

    fn sample_ctx() -> PolicyContext {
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

    #[test]
    fn update_policy_context_rejects_backward_clock_regression() -> Result<(), ComputerError> {
        let engine = CedarPolicyEngine::new([0x11; 32])
            .map_err(|e| ComputerError::PolicyDenied(e.to_string()))?;
        let ctrl = GuardedComputerController::new(
            DryRunAccessibilityBackend::new(OsPlatform::LinuxAtSpi),
            DryRunEmulatorRunner::new(),
            engine,
            sample_ctx(),
            500,
            [1u8; 32],
        );
        assert!(ctrl.update_policy_context(sample_ctx(), 499).is_err());
        ctrl.update_policy_context(sample_ctx(), 500)?;
        ctrl.update_policy_context(sample_ctx(), 501)?;
        Ok(())
    }
}
