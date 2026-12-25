//! `INV-GUI-10` window allowlist, modal auto-pause, stateful chord guard, and `Cedar` policy gate.

use crate::types::{
    ComputerError, InputEvent, KEY_DELETE, KEY_ESC, KEY_F4, KEY_L, KEY_Q, KEY_R, KEY_SPACE,
    KEY_TAB, MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT, WindowInfo,
};
use srx_policy::{PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict};
use std::collections::BTreeSet;

/// Maximum permitted byte length for an operator opt-in grant identifier.
pub const MAX_GRANT_ID_BYTES: usize = 128;
/// Maximum number of explicit window entries allowed in one [`ComputerSessionGate`].
pub const MAX_ALLOWLIST_ENTRIES: usize = 256;

const MAX_WINDOW_TEXT_BYTES: usize = 1024;
const MAX_RESOURCE_ID_BYTES: usize = 256;
const VALID_MODS_MASK: u8 = MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_META;

fn has_disallowed_window_chars(s: &str) -> bool {
    s.len() > MAX_WINDOW_TEXT_BYTES
        || s.chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
}

fn is_sharbh_owner(owner: &str, bundle_or_class: &str) -> bool {
    let owner_base = owner.rsplit(['/', '\\']).next().unwrap_or(owner);
    let ol = owner.to_ascii_lowercase();
    let obl = owner_base.to_ascii_lowercase();
    let bl = bundle_or_class.to_ascii_lowercase();
    for token in ["sharbh", "srx-ui", "srxd", "srx-computer"] {
        if ol.contains(token) || obl.contains(token) || bl.contains(token) {
            return true;
        }
    }
    // Avoid false positives like unrelated apps merely containing "srx" only when exact/delimited.
    ol == "srx"
        || obl == "srx"
        || obl == "srx.exe"
        || obl.starts_with("srx.")
        || obl.starts_with("srx-")
        || obl.starts_with("srx_")
        || bl == "srx"
        || bl.contains(".srx")
        || bl.starts_with("srx.")
        || bl.starts_with("srx-")
        || bl.starts_with("srx_")
}

fn is_os_security_or_tcc_owner(owner: &str, bundle_or_class: &str, title: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "usernotificationcenter",
        "coreservicesuiagent",
        "coreautha",
        "coreauthui",
        "localauthenticationuiagent",
        "securityagent",
        "com.apple.security",
        "keychainaccess",
        "keychain access",
        "system settings",
        "system preferences",
        "com.apple.systempreferences",
        "consent.exe",
        "credentialuibroker",
        "logonui.exe",
        "smartscreen.exe",
        "lockapp",
        "winlogon",
        "pinentry",
        "ssh-askpass",
        "pkexec",
        "kdesu",
        "gksu",
        "gcr-prompter",
        "polkit",
        "policykit",
        "xfce-polkit",
        "lxpolkit",
        "xdg-desktop-portal",
        "org.freedesktop.impl.portal",
        "tcc",
        "1password",
        "bitwarden",
        "keepassxc",
        "keepass",
        "lastpass",
        "dashlane",
        "seahorse",
        "kwallet",
        "gpg-agent",
        "osascript",
        "runas.exe",
    ];
    let ol = owner.to_ascii_lowercase();
    let bl = bundle_or_class.to_ascii_lowercase();
    let tl = title.to_ascii_lowercase();
    for pat in PATTERNS {
        if ol.contains(pat) || bl.contains(pat) {
            return true;
        }
    }
    tl.contains("accessibility permission")
        || tl.contains("would like to control")
        || tl.contains("user account control")
        || tl.contains("keychain access")
        || tl.contains("authentication required")
}

/// Returns a blocking error when `window` must never receive synthetic input (`INV-GUI-10`).
pub fn is_blocked_window(window: &WindowInfo) -> Option<ComputerError> {
    if has_disallowed_window_chars(&window.owner_app)
        || has_disallowed_window_chars(&window.bundle_or_class_id)
        || has_disallowed_window_chars(&window.title)
    {
        return Some(ComputerError::OsSecurityDialogBlocked(window.window_id));
    }
    if window.is_cedar_approval_modal
        || window.title.to_ascii_lowercase().contains("cedar approval")
    {
        return Some(ComputerError::CedarModalPaused);
    }
    if window.is_sharbh_window || is_sharbh_owner(&window.owner_app, &window.bundle_or_class_id) {
        return Some(ComputerError::SharbhWindowBlocked(window.window_id));
    }
    if window.is_os_security_or_tcc_dialog
        || is_os_security_or_tcc_owner(&window.owner_app, &window.bundle_or_class_id, &window.title)
    {
        return Some(ComputerError::OsSecurityDialogBlocked(window.window_id));
    }
    None
}

/// Default-off session gate enforcing explicit opt-in, allowlists, modal pause, and emergency stop.
#[derive(Clone, Debug, Default)]
pub struct ComputerSessionGate {
    enabled: bool,
    paused_for_modal: bool,
    emergency_stopped: bool,
    allowed_windows: BTreeSet<u64>,
    allowed_displays: BTreeSet<u32>,
    allowed_vms: BTreeSet<String>,
    operator_grant_id: Option<String>,
}

impl ComputerSessionGate {
    /// Creates a gate disabled by default with empty allowlists.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables automation for one operator session grant unless emergency-stopped.
    pub fn enable_with_operator_opt_in(&mut self, grant_id: String) -> Result<(), ComputerError> {
        if self.emergency_stopped {
            return Err(ComputerError::EmergencyStopped);
        }
        let trimmed = grant_id.trim();
        if trimmed.is_empty()
            || trimmed.len() != grant_id.len()
            || grant_id.len() > MAX_GRANT_ID_BYTES
            || grant_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(ComputerError::PolicyDenied(format!(
                "operator grant id must be 1..={MAX_GRANT_ID_BYTES} non-control bytes"
            )));
        }
        self.operator_grant_id = Some(grant_id);
        self.enabled = true;
        Ok(())
    }

    /// Disables computer automation and clears active opt-in grant.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.operator_grant_id = None;
    }

    /// Returns whether the gate currently holds an active operator opt-in.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns whether a `Cedar` approval modal currently pauses automation.
    pub fn is_paused_for_modal(&self) -> bool {
        self.paused_for_modal
    }

    /// Returns whether the hardware emergency stop latch is engaged.
    pub fn is_emergency_stopped(&self) -> bool {
        self.emergency_stopped
    }

    /// Returns the active operator grant identifier if enabled.
    pub fn operator_grant_id(&self) -> Option<&str> {
        self.operator_grant_id.as_deref()
    }

    /// Adds a target window to the explicit allowlist after verifying it is not blocked.
    pub fn allow_window(&mut self, window: &WindowInfo) -> Result<(), ComputerError> {
        if self.emergency_stopped {
            return Err(ComputerError::EmergencyStopped);
        }
        if window.window_id == 0 {
            return Err(ComputerError::WindowNotAllowlisted(0));
        }
        if let Some(err) = is_blocked_window(window) {
            return Err(err);
        }
        if !self.allowed_windows.contains(&window.window_id)
            && self.allowed_windows.len() >= MAX_ALLOWLIST_ENTRIES
        {
            return Err(ComputerError::PolicyDenied(format!(
                "window allowlist reached maximum of {MAX_ALLOWLIST_ENTRIES} entries"
            )));
        }
        self.allowed_windows.insert(window.window_id);
        Ok(())
    }

    /// Removes a window identifier from the allowlist.
    pub fn revoke_window(&mut self, window_id: u64) {
        self.allowed_windows.remove(&window_id);
    }

    /// Adds an operator-approved display identifier.
    pub fn allow_display(&mut self, display_id: u32) {
        if self.emergency_stopped {
            return;
        }
        if self.allowed_displays.contains(&display_id)
            || self.allowed_displays.len() < MAX_ALLOWLIST_ENTRIES
        {
            self.allowed_displays.insert(display_id);
        }
    }

    /// Adds an operator-approved VM identifier.
    pub fn allow_vm(&mut self, vm_id: String) {
        if self.emergency_stopped {
            return;
        }
        let trimmed = vm_id.trim();
        if !trimmed.is_empty()
            && trimmed.len() == vm_id.len()
            && vm_id.len() <= MAX_GRANT_ID_BYTES
            && !vm_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            && (self.allowed_vms.contains(&vm_id) || self.allowed_vms.len() < MAX_ALLOWLIST_ENTRIES)
        {
            self.allowed_vms.insert(vm_id);
        }
    }

    /// Returns whether `display_id` is allowlisted.
    pub fn is_display_allowed(&self, display_id: u32) -> bool {
        self.allowed_displays.contains(&display_id)
    }

    /// Returns whether `vm_id` is allowlisted.
    pub fn is_vm_allowed(&self, vm_id: &str) -> bool {
        self.allowed_vms.contains(vm_id)
    }

    /// Pauses automation automatically when a `Cedar` approval modal opens.
    pub fn notify_cedar_modal_open(&mut self) {
        self.paused_for_modal = true;
    }

    /// Resumes eligibility after the `Cedar` approval modal closes.
    pub fn notify_cedar_modal_closed(&mut self) {
        self.paused_for_modal = false;
    }

    /// Latches the emergency stop and immediately disables automation.
    pub fn trigger_emergency_stop(&mut self) {
        self.emergency_stopped = true;
        self.enabled = false;
        self.operator_grant_id = None;
    }

    /// Clears the emergency stop latch after explicit human intervention.
    pub fn reset_emergency_stop_by_human(&mut self) {
        self.emergency_stopped = false;
    }

    /// Verifies global readiness without inspecting a target window (used for frame capture).
    pub fn check_active(&self) -> Result<(), ComputerError> {
        if self.emergency_stopped {
            return Err(ComputerError::EmergencyStopped);
        }
        if !self.enabled {
            return Err(ComputerError::DisabledByDefault);
        }
        if self.paused_for_modal {
            return Err(ComputerError::CedarModalPaused);
        }
        Ok(())
    }

    /// Verifies global readiness, `INV-GUI-10` window exclusions, and explicit allowlist membership.
    pub fn check_active_and_window(&self, window: &WindowInfo) -> Result<(), ComputerError> {
        self.check_active()?;
        if window.window_id == 0 {
            return Err(ComputerError::WindowNotAllowlisted(0));
        }
        if let Some(err) = is_blocked_window(window) {
            return Err(err);
        }
        if !self.allowed_windows.contains(&window.window_id) {
            return Err(ComputerError::WindowNotAllowlisted(window.window_id));
        }
        Ok(())
    }
}

/// Stateful modifier tracker rejecting destructive OS chords and detecting emergency stop.
#[derive(Clone, Debug, Default)]
pub struct ChordGuard {
    held_mods: u8,
}

impl ChordGuard {
    /// Creates a chord guard with no modifiers held.
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates currently held modifier bits (Meta/Ctrl/Alt/Shift).
    pub fn set_held_mods(&mut self, mods: u8) {
        self.held_mods = mods & VALID_MODS_MASK;
    }

    /// Returns currently held modifier bits.
    pub fn held_mods(&self) -> u8 {
        self.held_mods
    }

    /// Releases all tracked modifier keys.
    pub fn release_all_mods(&mut self) {
        self.held_mods = 0;
    }

    /// Validates an [`InputEvent`] against stateful modifiers and destructive chord rules.
    pub fn check_event(&mut self, event: &InputEvent) -> Result<(), ComputerError> {
        let InputEvent::KeyPress { key_code, mods } = *event else {
            if let InputEvent::PointerClick { button } = *event
                && (button == 0 || button > 8)
            {
                return Err(ComputerError::DestructiveChordBlocked(
                    "InvalidPointerButton",
                ));
            }
            return Ok(());
        };
        if key_code == 0 {
            return Err(ComputerError::DestructiveChordBlocked("InvalidKeyCode"));
        }
        if (mods & !VALID_MODS_MASK) != 0 {
            return Err(ComputerError::DestructiveChordBlocked(
                "InvalidModifierMask",
            ));
        }
        let eff = self.held_mods | mods;
        let has_meta = (eff & MOD_META) != 0;
        let has_alt = (eff & MOD_ALT) != 0;
        let has_ctrl = (eff & MOD_CTRL) != 0;
        let has_shift = (eff & MOD_SHIFT) != 0;

        if has_ctrl && has_alt && has_shift && key_code == KEY_ESC {
            return Err(ComputerError::EmergencyStopped);
        }
        if has_ctrl && has_alt && (0x0070..=0x007B).contains(&key_code) {
            return Err(ComputerError::DestructiveChordBlocked("Ctrl+Alt+Fn"));
        }
        if has_ctrl && has_shift && key_code == KEY_ESC {
            return Err(ComputerError::DestructiveChordBlocked("Ctrl+Shift+Esc"));
        }
        if has_meta && has_alt && key_code == KEY_ESC {
            return Err(ComputerError::DestructiveChordBlocked("Cmd+Option+Esc"));
        }
        if has_ctrl && has_alt && key_code == KEY_DELETE {
            return Err(ComputerError::DestructiveChordBlocked("Ctrl+Alt+Delete"));
        }
        if has_meta && key_code == KEY_DELETE {
            return Err(ComputerError::DestructiveChordBlocked("Cmd+Delete"));
        }
        if has_meta && key_code == KEY_Q {
            return Err(ComputerError::DestructiveChordBlocked("Cmd+Q"));
        }
        if has_alt && key_code == KEY_F4 {
            return Err(ComputerError::DestructiveChordBlocked("Alt+F4"));
        }
        if has_meta && key_code == KEY_L {
            return Err(ComputerError::DestructiveChordBlocked("Win+L"));
        }
        if has_meta && key_code == KEY_SPACE {
            return Err(ComputerError::DestructiveChordBlocked("Cmd+Space"));
        }
        if has_meta && key_code == KEY_R {
            return Err(ComputerError::DestructiveChordBlocked("Win+R"));
        }
        if has_meta && key_code == KEY_TAB {
            return Err(ComputerError::DestructiveChordBlocked("Cmd+Tab"));
        }
        if has_alt && key_code == KEY_TAB {
            return Err(ComputerError::DestructiveChordBlocked("Alt+Tab"));
        }
        if has_alt && key_code == KEY_ESC {
            return Err(ComputerError::DestructiveChordBlocked("Alt+Esc"));
        }
        if has_ctrl && key_code == KEY_ESC {
            return Err(ComputerError::DestructiveChordBlocked("Ctrl+Esc"));
        }
        Ok(())
    }
}

/// Evaluates `Cedar` policy authorization for one `srx-computer` tool action.
pub fn authorize_computer_policy(
    engine: &dyn PolicyEngine,
    ctx: &PolicyContext,
    resource_id: &str,
    now_ns: i64,
) -> Result<(), ComputerError> {
    if resource_id.is_empty()
        || resource_id.len() > MAX_RESOURCE_ID_BYTES
        || resource_id.trim() != resource_id
        || resource_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
    {
        return Err(ComputerError::PolicyDenied(format!(
            "resource_id must be 1..={MAX_RESOURCE_ID_BYTES} non-control bytes"
        )));
    }
    let request = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: "srx-computer".to_owned(),
        action: "InvokeTool".to_owned(),
        resource_type: "Tool".to_owned(),
        resource_id: resource_id.to_owned(),
        context: ctx.clone(),
    };
    let decision = engine
        .evaluate(&request, now_ns)
        .map_err(|e| ComputerError::PolicyDenied(e.to_string()))?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        PolicyVerdict::RequireApproval { advice_reason } => Err(ComputerError::PolicyDenied(
            format!("approval required: {advice_reason}"),
        )),
        PolicyVerdict::RequireDeclassification {
            rule_id,
            destination_scope,
            ..
        } => Err(ComputerError::PolicyDenied(format!(
            "declassification required ({rule_id}) for {destination_scope}"
        ))),
        PolicyVerdict::Forbid { rule_id } => Err(ComputerError::PolicyDenied(format!(
            "forbidden by Cedar rule {rule_id}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_win(id: u64, owner: &str, bundle: &str) -> WindowInfo {
        WindowInfo {
            window_id: id,
            owner_app: owner.to_owned(),
            bundle_or_class_id: bundle.to_owned(),
            title: "Main".to_owned(),
            is_sharbh_window: false,
            is_os_security_or_tcc_dialog: false,
            is_cedar_approval_modal: false,
        }
    }

    #[test]
    fn blocks_password_managers_and_forbids_allowlist_mutations_during_estop() {
        for (owner, bundle) in [
            ("1Password", "com.1password.1password"),
            ("Bitwarden", "com.bitwarden.desktop"),
            ("KeePassXC", "org.keepassxc.keepassxc"),
            ("osascript", "com.apple.osascript"),
        ] {
            let w = sample_win(50, owner, bundle);
            assert_eq!(
                is_blocked_window(&w),
                Some(ComputerError::OsSecurityDialogBlocked(50))
            );
        }

        let mut gate = ComputerSessionGate::new();
        gate.trigger_emergency_stop();
        let w = sample_win(51, "Notes", "com.example.Notes");
        assert_eq!(gate.allow_window(&w), Err(ComputerError::EmergencyStopped));
        gate.allow_display(1);
        assert!(!gate.is_display_allowed(1));
        gate.allow_vm("vm-1".to_owned());
        assert!(!gate.is_vm_allowed("vm-1"));
    }

    #[test]
    fn blocks_alt_esc_and_ctrl_esc_chords() {
        let mut chord = ChordGuard::new();
        assert_eq!(
            chord.check_event(&InputEvent::KeyPress {
                key_code: KEY_ESC,
                mods: MOD_ALT,
            }),
            Err(ComputerError::DestructiveChordBlocked("Alt+Esc"))
        );
        assert_eq!(
            chord.check_event(&InputEvent::KeyPress {
                key_code: KEY_ESC,
                mods: MOD_CTRL,
            }),
            Err(ComputerError::DestructiveChordBlocked("Ctrl+Esc"))
        );
    }
}
