#![forbid(unsafe_code)]

//! Additive `G16` `N-1` `StranglerSeam` view models for air-gap and proximity posture
//! (`ADR-0017`, `ADR-0018`, `Prangri ADR-0007`).

use serde::{Deserialize, Serialize};
use srx_proto::{EgressTier, HostRadioAdvisory, ProximityPosture};

/// Semantic badge label displayed while `EgressTier::AirgapLocal` is active.
pub const AIRGAP_BADGE_LOCAL: &str = "AIRGAP:LOCAL";

/// Semantic badge label displayed while the out-of-process proximity worker is active.
pub const PROXIMITY_BADGE_ACTIVE: &str = "BLE:ACTIVE";

/// User disclosure warning about BLE Generic Access Device Name (`0x2A00`) exposure.
pub const PROXIMITY_HOSTNAME_EXPOSURE_WARNING: &str =
    "BLE GATT 0x2A00 may expose the OS device hostname to nearby scanners.";

/// User disclosure explaining Bluetooth controller power state after worker shutdown.
pub const PROXIMITY_CONTROLLER_POWER_DISCLOSURE: &str = "Stopping srx-proximity leaves the OS Bluetooth controller powered on; disable Bluetooth in OS settings if required.";

/// Fallback CLI hint displayed for payloads exceeding the proximity transfer limit.
pub const PROXIMITY_OVERSIZE_FALLBACK_HINT: &str = "srx bundle export --change <id>";

const fn default_egress_tier() -> EgressTier {
    EgressTier::AirgapLocal
}

const fn default_radio_advisory() -> HostRadioAdvisory {
    HostRadioAdvisory::Partial
}

/// Pending offline export receipt confirmation payload sent across `StranglerSeam`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AirgapExportReceiptView {
    pub receipt_id: String,
    pub issuer_key_id: String,
    pub org_mdm_authorized: bool,
    pub expires_in_secs: u64,
}

/// Additive air-gap status payload rendered by desktop and SBC `StranglerSeam` shells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AirgapSurfaceView {
    #[serde(default = "default_egress_tier")]
    pub egress_tier: EgressTier,
    #[serde(default = "default_radio_advisory")]
    pub radio_advisory: HostRadioAdvisory,
    pub badge_label: String,
    pub lane_b_diff_sanitized: bool,
    pub pending_receipt: Option<AirgapExportReceiptView>,
}

impl Default for AirgapSurfaceView {
    fn default() -> Self {
        Self::from_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial)
    }
}

impl AirgapSurfaceView {
    /// Builds a fail-closed surface view from host egress and radio advisory state.
    pub fn from_posture(egress_tier: EgressTier, radio_advisory: HostRadioAdvisory) -> Self {
        let badge_label = match egress_tier {
            EgressTier::AirgapLocal => AIRGAP_BADGE_LOCAL.to_owned(),
            EgressTier::LanVpnMesh => "LAN:MESH".to_owned(),
            EgressTier::InternetRelay => "EGRESS:RELAY".to_owned(),
        };
        Self {
            egress_tier,
            radio_advisory,
            badge_label,
            lane_b_diff_sanitized: true,
            pending_receipt: None,
        }
    }
}

/// Foreground manual pairing prompt shown only during explicit user pairing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProximityPairingSheetView {
    pub peer_short_fingerprint: String,
    pub session_ttl_secs: u64,
    pub foreground_manual_only: bool,
}

/// Additive proximity status payload rendered by desktop and SBC `StranglerSeam` shells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProximitySurfaceView {
    pub posture: ProximityPosture,
    pub radio_active: bool,
    pub badge_label: String,
    pub ttl_remaining_secs: u64,
    pub transport_mode: Option<String>,
    pub spool_queued: u32,
    pub spool_control: u32,
    pub spool_bulk: u32,
    pub spool_tombstones: u32,
    pub hostname_exposure_warning: String,
    pub controller_power_disclosure: String,
    pub oversize_fallback_hint: String,
    pub pairing_sheet: Option<ProximityPairingSheetView>,
}

impl Default for ProximitySurfaceView {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ProximitySurfaceView {
    /// Returns the fail-closed disabled proximity surface view.
    pub fn disabled() -> Self {
        Self {
            posture: ProximityPosture::Disabled,
            radio_active: false,
            badge_label: String::new(),
            ttl_remaining_secs: 0,
            transport_mode: None,
            spool_queued: 0,
            spool_control: 0,
            spool_bulk: 0,
            spool_tombstones: 0,
            hostname_exposure_warning: PROXIMITY_HOSTNAME_EXPOSURE_WARNING.to_owned(),
            controller_power_disclosure: PROXIMITY_CONTROLLER_POWER_DISCLOSURE.to_owned(),
            oversize_fallback_hint: PROXIMITY_OVERSIZE_FALLBACK_HINT.to_owned(),
            pairing_sheet: None,
        }
    }

    /// Returns an active `PairedTeamDtn` view with mandatory user disclosures.
    ///
    /// Fails closed to [`Self::disabled`] when `ttl_remaining_secs == 0`.
    pub fn active(
        ttl_remaining_secs: u64,
        pairing_sheet: Option<ProximityPairingSheetView>,
    ) -> Self {
        if ttl_remaining_secs == 0 {
            return Self::disabled();
        }
        Self {
            posture: ProximityPosture::PairedTeamDtn,
            radio_active: true,
            badge_label: PROXIMITY_BADGE_ACTIVE.to_owned(),
            ttl_remaining_secs,
            transport_mode: None,
            spool_queued: 0,
            spool_control: 0,
            spool_bulk: 0,
            spool_tombstones: 0,
            hostname_exposure_warning: PROXIMITY_HOSTNAME_EXPOSURE_WARNING.to_owned(),
            controller_power_disclosure: PROXIMITY_CONTROLLER_POWER_DISCLOSURE.to_owned(),
            oversize_fallback_hint: PROXIMITY_OVERSIZE_FALLBACK_HINT.to_owned(),
            pairing_sheet,
        }
    }

    /// Attaches normalized DTN spool telemetry when radio is active (fail-closed otherwise).
    pub fn with_dtn_telemetry(
        mut self,
        transport_mode: Option<String>,
        queued: u32,
        control: u32,
        bulk: u32,
        tombstones: u32,
    ) -> Self {
        if !self.radio_active
            || self.posture != ProximityPosture::PairedTeamDtn
            || self.ttl_remaining_secs == 0
        {
            return self;
        }
        let normalized = match transport_mode.as_deref() {
            Some("l2cap_coc") => Some("l2cap_coc".to_owned()),
            Some("gatt") | None => Some("gatt".to_owned()),
            Some(_) => None,
        };
        if let Some(mode) = normalized {
            self.transport_mode = Some(mode);
            self.spool_control = control;
            self.spool_bulk = bulk;
            self.spool_queued = queued.max(control.saturating_add(bulk));
            self.spool_tombstones = tombstones;
        }
        self
    }

    /// Formats a compact DTN spool HUD badge when proximity radio is active.
    pub fn dtn_spool_summary(&self) -> Option<String> {
        if !self.radio_active
            || self.posture != ProximityPosture::PairedTeamDtn
            || self.ttl_remaining_secs == 0
        {
            return None;
        }
        let label = match self.transport_mode.as_deref() {
            Some("l2cap_coc") => "L2CAP",
            Some("gatt") | None => "GATT",
            Some(_) => return None,
        };
        Some(format!(
            "[BLE:{label}] q={} ctrl={} bulk={} tomb={}",
            self.spool_queued, self.spool_control, self.spool_bulk, self.spool_tombstones
        ))
    }

    /// Returns the disabled view enforced when `AirgapLocal` overrides proximity.
    pub fn for_airgap_override() -> Self {
        Self::disabled()
    }
}

const fn is_bidi_or_invisible(ch: char) -> bool {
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
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn skip_csi_params(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if ('@'..='~').contains(&c) {
            break;
        }
    }
}

fn skip_osc_body(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\x07' || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn skip_st_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

/// Strips ANSI CSI/OSC/DCS/SOS/PM/APC escapes, 8-bit C1 sequences, 2-byte ESC sequences,
/// C0/C1 control chars (except `\n` and `\t`), and BiDi/invisible/Unicode Tag chars.
pub fn sanitize_lane_b_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_params(&mut chars);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_osc_body(&mut chars);
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_st_string(&mut chars);
                }
                Some(' '..='/') => {
                    while let Some(next) = chars.peek().copied() {
                        let _ = chars.next();
                        if ('0'..='~').contains(&next) {
                            break;
                        }
                        if !(' '..='/').contains(&next) {
                            break;
                        }
                    }
                }
                Some('0'..='~') => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            skip_csi_params(&mut chars);
            continue;
        }
        if ch == '\u{009D}' {
            skip_osc_body(&mut chars);
            continue;
        }
        if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            skip_st_string(&mut chars);
            continue;
        }
        let code = ch as u32;
        if (code <= 0x1F && ch != '\n' && ch != '\t') || (0x7F..=0x9F).contains(&code) {
            continue;
        }
        if is_bidi_or_invisible(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_lane_b_display;

    #[test]
    fn sanitize_lane_b_strips_vt_c1_and_invisible_sequences() {
        assert_eq!(sanitize_lane_b_display("ok\x1b[31mred\x1b[0m"), "okred");
        assert_eq!(sanitize_lane_b_display("a\x1b]0;title\x07b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1b]0;title\x1b\\b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1b]0;title\u{009C}b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1bP1$q\x1b\\b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1bXsecret\x1b\\b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1b^priv\x1b\\b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1b_apc\u{009C}b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\u{009B}32mb"), "ab");
        assert_eq!(sanitize_lane_b_display("a\u{009D}0;t\u{009C}b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\u{0090}dcs\u{009C}b"), "ab");
        assert_eq!(sanitize_lane_b_display("a\x1bcb\x1b(B!"), "ab!");
        assert_eq!(
            sanitize_lane_b_display(
                "hi\u{202E}\u{200B}\u{E0001}\u{E0061}\u{E007F}\u{180E}\u{3164}\u{FFF9}\t\nok"
            ),
            "hi\t\nok"
        );
        assert_eq!(sanitize_lane_b_display("αβγ\n\tdepot"), "αβγ\n\tdepot");
    }

    #[test]
    fn proximity_dtn_telemetry_fails_closed_and_formats_badges() {
        let disabled = super::ProximitySurfaceView::disabled().with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            4,
            1,
            3,
            2,
        );
        assert_eq!(disabled.transport_mode, None);
        assert_eq!(disabled.spool_queued, 0);
        assert_eq!(disabled.dtn_spool_summary(), None);

        let gatt = super::ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("gatt".to_owned()),
            1,
            2,
            1,
            4,
        );
        assert_eq!(
            gatt.dtn_spool_summary().as_deref(),
            Some("[BLE:GATT] q=3 ctrl=2 bulk=1 tomb=4")
        );

        let l2cap = super::ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            5,
            2,
            3,
            1,
        );
        assert_eq!(
            l2cap.dtn_spool_summary().as_deref(),
            Some("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1")
        );

        let bad = super::ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("invalid".to_owned()),
            5,
            2,
            3,
            1,
        );
        assert_eq!(bad.transport_mode, None);
        assert_eq!(bad.spool_queued, 0);

        let expired = super::ProximitySurfaceView::active(0, None);
        assert!(!expired.radio_active);
        assert_eq!(expired.posture, super::ProximityPosture::Disabled);
        assert_eq!(expired.dtn_spool_summary(), None);

        let mut forged = super::ProximitySurfaceView::disabled();
        forged.radio_active = true;
        forged.ttl_remaining_secs = 60;
        let forged = forged.with_dtn_telemetry(Some("gatt".to_owned()), 2, 1, 1, 0);
        assert_eq!(forged.transport_mode, None);
        assert_eq!(forged.dtn_spool_summary(), None);
    }
}
