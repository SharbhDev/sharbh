#![forbid(unsafe_code)]

//! Additive `G16` `N-1` `StranglerSeam` view models for air-gap and proximity posture
//! (`ADR-0017`, `ADR-0018`, `Prangri ADR-0007`).

use serde::{Deserialize, Serialize};
use srx_proto::{EgressTier, HostRadioAdvisory, ProximityPosture};

/// Semantic badge label displayed while `EgressTier::AirgapLocal` is active.
pub const AIRGAP_BADGE_LOCAL: &str = "AIRGAP:LOCAL";

/// Maximum allowed proximity session TTL (`24 h`, matching `srx-collab`, `srx`, and `pn-seam`).
pub const PROXIMITY_MAX_TTL_SECS: u64 = 86_400;

/// Semantic badge label displayed while the out-of-process proximity worker is active.
pub const PROXIMITY_BADGE_ACTIVE: &str = "BLE:ACTIVE";

/// User disclosure warning about BLE Generic Access Device Name (`0x2A00`) exposure.
pub const PROXIMITY_HOSTNAME_EXPOSURE_WARNING: &str =
    "BLE GATT 0x2A00 may expose the OS device hostname to nearby scanners.";

/// User disclosure explaining Bluetooth controller power state after worker shutdown.
pub const PROXIMITY_CONTROLLER_POWER_DISCLOSURE: &str = "Stopping srx-proximity leaves the OS Bluetooth controller powered on; disable Bluetooth in OS settings if required.";

/// Fallback CLI hint displayed for payloads exceeding the proximity transfer limit.
pub const PROXIMITY_OVERSIZE_FALLBACK_HINT: &str = "srx bundle export --change <id>";
/// Fixed binary wire length for DTN spool telemetry matching `shulni`, `prangri`, and `srx-collab`.
pub const DTN_TELEMETRY_WIRE_BYTES: usize = 17;
/// Binary wire byte for disabled proximity transport.
pub const DTN_TRANSPORT_WIRE_DISABLED: u8 = 0;
/// Binary wire byte for BLE GATT fallback transport.
pub const DTN_TRANSPORT_WIRE_GATT: u8 = 1;
/// Binary wire byte for BLE L2CAP CoC fast-path transport.
pub const DTN_TRANSPORT_WIRE_L2CAP_COC: u8 = 2;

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

fn is_windows_reserved_stem(id: &str) -> bool {
    let stem = id
        .split('.')
        .next()
        .unwrap_or(id)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

impl AirgapExportReceiptView {
    /// Maximum allowed receipt TTL (`7 days`).
    pub const MAX_EXPIRES_IN_SECS: u64 = 7 * 86_400;

    fn is_safe_id_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
    }

    /// Validates fail-closed receipt fields matching `pn-seam::AirgapReceiptPrompt`.
    pub fn validate(&self) -> Result<(), String> {
        if self.receipt_id.is_empty()
            || self.receipt_id.len() > 64
            || self.receipt_id == "."
            || self.receipt_id == ".."
            || self.receipt_id.starts_with('-')
            || self.receipt_id.starts_with('.')
            || self.receipt_id.ends_with('.')
            || self.receipt_id.contains("..")
            || is_windows_reserved_stem(&self.receipt_id)
        {
            return Err("receipt_id must be 1..=64 safe ASCII bytes".to_owned());
        }
        if !self.receipt_id.bytes().all(Self::is_safe_id_byte) {
            return Err("receipt_id contains invalid characters".to_owned());
        }
        if self.issuer_key_id.is_empty()
            || self.issuer_key_id.len() > 128
            || self.issuer_key_id == "."
            || self.issuer_key_id == ".."
            || self.issuer_key_id.starts_with('-')
            || self.issuer_key_id.starts_with('.')
            || self.issuer_key_id.ends_with('.')
            || self.issuer_key_id.contains("..")
            || is_windows_reserved_stem(&self.issuer_key_id)
        {
            return Err("issuer_key_id must be 1..=128 safe ASCII bytes".to_owned());
        }
        if !self.issuer_key_id.bytes().all(Self::is_safe_id_byte) {
            return Err("issuer_key_id contains invalid characters".to_owned());
        }
        if self.expires_in_secs == 0 || self.expires_in_secs > Self::MAX_EXPIRES_IN_SECS {
            return Err("expires_in_secs must be within 1..=604800".to_owned());
        }
        Ok(())
    }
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

    /// Validates fail-closed air-gap surface fields and any pending export receipt.
    pub fn validate(&self) -> Result<(), String> {
        if self.badge_label.trim().is_empty()
            || self
                .badge_label
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err("airgap badge_label must be clean and non-empty".to_owned());
        }
        if let Some(ref receipt) = self.pending_receipt {
            receipt.validate()?;
        }
        Ok(())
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

impl ProximityPairingSheetView {
    /// Maximum allowed foreground pairing session TTL (`24 h`).
    pub const MAX_TTL_SECS: u64 = 86_400;

    /// Validates fail-closed pairing sheet invariants matching `pn-seam::ProximityPairingSheet`.
    pub fn validate(&self) -> Result<(), String> {
        if !self.foreground_manual_only {
            return Err("proximity pairing requires foreground manual mode".to_owned());
        }
        if self.session_ttl_secs == 0 || self.session_ttl_secs > Self::MAX_TTL_SECS {
            return Err("proximity pairing session_ttl_secs must be within 1..=86400".to_owned());
        }
        if self
            .peer_short_fingerprint
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(
                "peer_short_fingerprint contains control or invisible characters".to_owned(),
            );
        }
        if self.peer_short_fingerprint.is_empty()
            || self.peer_short_fingerprint.len() > 64
            || self.peer_short_fingerprint != self.peer_short_fingerprint.trim()
            || self.peer_short_fingerprint.starts_with('-')
        {
            return Err(
                "peer_short_fingerprint must be 1..=64 trimmed printable ASCII bytes without leading dash"
                    .to_owned(),
            );
        }
        if !self
            .peer_short_fingerprint
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err("peer_short_fingerprint contains non-printable bytes".to_owned());
        }
        Ok(())
    }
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

    /// Returns `true` when proximity radio is active with valid `PairedTeamDtn` posture and TTL.
    pub fn is_active_posture_valid(&self) -> bool {
        self.radio_active
            && self.posture == ProximityPosture::PairedTeamDtn
            && self.ttl_remaining_secs > 0
            && self.ttl_remaining_secs <= PROXIMITY_MAX_TTL_SECS
    }

    /// Returns `true` when optional DTN telemetry mode and counters are consistent.
    pub fn is_dtn_consistent(&self) -> bool {
        if let Some(mode) = self.transport_mode.as_deref() {
            matches!(mode, "gatt" | "l2cap_coc")
                && self
                    .spool_control
                    .checked_add(self.spool_bulk)
                    .is_some_and(|sum| self.spool_queued >= sum)
        } else {
            (self.spool_queued | self.spool_control | self.spool_bulk | self.spool_tombstones) == 0
        }
    }

    fn clear_dtn_telemetry(&mut self) {
        self.transport_mode = None;
        self.spool_queued = 0;
        self.spool_control = 0;
        self.spool_bulk = 0;
        self.spool_tombstones = 0;
    }

    /// Validates proximity posture, TTL, transport mode, pairing sheet, and DTN counter invariants fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if !self.radio_active {
            if self.transport_mode.is_some()
                || (self.spool_queued
                    | self.spool_control
                    | self.spool_bulk
                    | self.spool_tombstones)
                    != 0
            {
                return Err("inactive proximity view must not carry DTN telemetry".to_owned());
            }
            if self.pairing_sheet.is_some() {
                return Err("inactive proximity view must not carry pairing sheet".to_owned());
            }
            if self.posture != ProximityPosture::Disabled {
                return Err("inactive proximity view must use Disabled posture".to_owned());
            }
            if self.ttl_remaining_secs != 0 {
                return Err("inactive proximity view must have zero TTL".to_owned());
            }
            if !self.badge_label.is_empty() {
                return Err("inactive proximity view must have empty badge_label".to_owned());
            }
            return Ok(());
        }
        if !self.is_active_posture_valid() {
            return Err(
                "active proximity telemetry requires PairedTeamDtn posture and non-zero TTL"
                    .to_owned(),
            );
        }
        if self.transport_mode.is_none()
            && (self.spool_queued | self.spool_control | self.spool_bulk | self.spool_tombstones)
                != 0
        {
            return Err("missing transport_mode for non-zero DTN counters".to_owned());
        }
        if let Some(mode) = self.transport_mode.as_deref()
            && !matches!(mode, "gatt" | "l2cap_coc")
        {
            return Err("unknown DTN transport_mode".to_owned());
        }
        let sum = self
            .spool_control
            .checked_add(self.spool_bulk)
            .ok_or_else(|| "DTN counter overflow".to_owned())?;
        if self.spool_queued < sum {
            return Err("spool_queued < control + bulk".to_owned());
        }
        if self.badge_label.trim().is_empty()
            || self
                .badge_label
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err("active proximity view requires clean non-empty badge_label".to_owned());
        }
        for disclosure in [
            self.hostname_exposure_warning.as_str(),
            self.controller_power_disclosure.as_str(),
            self.oversize_fallback_hint.as_str(),
        ] {
            if disclosure.trim().is_empty()
                || disclosure
                    .chars()
                    .any(|c| c.is_control() || is_bidi_or_invisible(c))
            {
                return Err("active proximity view requires clean non-empty disclosures".to_owned());
            }
        }
        if let Some(ref sheet) = self.pairing_sheet {
            sheet.validate()?;
        }
        Ok(())
    }

    /// Returns an active `PairedTeamDtn` view with mandatory user disclosures.
    ///
    /// Fails closed to [`Self::disabled`] when `ttl_remaining_secs == 0 || ttl_remaining_secs > PROXIMITY_MAX_TTL_SECS`.
    pub fn active(
        ttl_remaining_secs: u64,
        pairing_sheet: Option<ProximityPairingSheetView>,
    ) -> Self {
        if ttl_remaining_secs == 0 || ttl_remaining_secs > PROXIMITY_MAX_TTL_SECS {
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
            pairing_sheet: pairing_sheet.filter(|s| s.validate().is_ok()),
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
        if !self.is_active_posture_valid() {
            self.clear_dtn_telemetry();
            return self;
        }
        let normalized = match transport_mode.as_deref() {
            Some("l2cap_coc") => Some("l2cap_coc".to_owned()),
            Some("gatt") | None => Some("gatt".to_owned()),
            Some(_) => None,
        };
        if let (Some(mode), Some(min_queued)) = (normalized, control.checked_add(bulk)) {
            self.transport_mode = Some(mode);
            self.spool_control = control;
            self.spool_bulk = bulk;
            self.spool_queued = queued.max(min_queued);
            self.spool_tombstones = tombstones;
        } else {
            self.clear_dtn_telemetry();
        }
        self
    }

    /// Formats a compact DTN spool HUD badge when proximity radio is active.
    pub fn dtn_spool_summary(&self) -> Option<String> {
        if !self.is_active_posture_valid() || !self.is_dtn_consistent() {
            return None;
        }
        let label = match self.transport_mode.as_deref() {
            Some("l2cap_coc") => "L2CAP",
            Some("gatt") | None => "GATT",
            Some(_) => return None,
        };
        let sum = self.spool_control.checked_add(self.spool_bulk)?;
        if self.spool_queued < sum {
            return None;
        }
        Some(format!(
            "[BLE:{label}] q={} ctrl={} bulk={} tomb={}",
            self.spool_queued, self.spool_control, self.spool_bulk, self.spool_tombstones
        ))
    }

    /// Returns the disabled view enforced when `AirgapLocal` overrides proximity.
    pub fn for_airgap_override() -> Self {
        Self::disabled()
    }

    /// Encodes DTN spool telemetry into the canonical 17-byte LE format shared across the Trinity.
    pub fn to_dtn_telemetry_wire(&self) -> Result<[u8; DTN_TELEMETRY_WIRE_BYTES], String> {
        if !self.radio_active {
            return Ok([0u8; DTN_TELEMETRY_WIRE_BYTES]);
        }
        if !self.is_active_posture_valid() {
            return Err(
                "active proximity telemetry requires PairedTeamDtn posture and non-zero TTL"
                    .to_owned(),
            );
        }
        let mode = match self.transport_mode.as_deref() {
            None => {
                if (self.spool_queued
                    | self.spool_control
                    | self.spool_bulk
                    | self.spool_tombstones)
                    == 0
                {
                    return Ok([0u8; DTN_TELEMETRY_WIRE_BYTES]);
                }
                return Err("missing transport_mode for non-zero DTN counters".to_owned());
            }
            Some("gatt") => DTN_TRANSPORT_WIRE_GATT,
            Some("l2cap_coc") => DTN_TRANSPORT_WIRE_L2CAP_COC,
            Some(_) => return Err("unknown DTN transport_mode".to_owned()),
        };
        let sum = self
            .spool_control
            .checked_add(self.spool_bulk)
            .ok_or_else(|| "DTN counter overflow".to_owned())?;
        if self.spool_queued < sum {
            return Err("spool_queued < control + bulk".to_owned());
        }
        let mut out = [0u8; DTN_TELEMETRY_WIRE_BYTES];
        out[0] = mode;
        out[1..5].copy_from_slice(&self.spool_queued.to_le_bytes());
        out[5..9].copy_from_slice(&self.spool_control.to_le_bytes());
        out[9..13].copy_from_slice(&self.spool_bulk.to_le_bytes());
        out[13..17].copy_from_slice(&self.spool_tombstones.to_le_bytes());
        Ok(out)
    }

    /// Decodes a 17-byte LE DTN telemetry frame onto this surface view fail-closed.
    pub fn with_dtn_telemetry_wire(mut self, raw: &[u8]) -> Result<Self, String> {
        if raw.len() != DTN_TELEMETRY_WIRE_BYTES {
            return Err("invalid DTN telemetry wire length".to_owned());
        }
        let mode = raw[0];
        if mode > DTN_TRANSPORT_WIRE_L2CAP_COC {
            return Err("unknown DTN transport wire byte".to_owned());
        }
        let queued = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let control = u32::from_le_bytes([raw[5], raw[6], raw[7], raw[8]]);
        let bulk = u32::from_le_bytes([raw[9], raw[10], raw[11], raw[12]]);
        let tombstones = u32::from_le_bytes([raw[13], raw[14], raw[15], raw[16]]);
        if mode == DTN_TRANSPORT_WIRE_DISABLED {
            if (queued | control | bulk | tombstones) != 0 {
                return Err("disabled DTN telemetry must have zero counters".to_owned());
            }
        } else {
            let sum = control
                .checked_add(bulk)
                .ok_or_else(|| "DTN counter overflow".to_owned())?;
            if queued < sum {
                return Err("spool_queued < control + bulk".to_owned());
            }
        }
        if !self.radio_active {
            return Ok(Self::disabled());
        }
        if !self.is_active_posture_valid() {
            return Err(
                "active proximity telemetry requires PairedTeamDtn posture and non-zero TTL"
                    .to_owned(),
            );
        }
        if mode == DTN_TRANSPORT_WIRE_DISABLED {
            self.transport_mode = None;
            self.spool_queued = 0;
            self.spool_control = 0;
            self.spool_bulk = 0;
            self.spool_tombstones = 0;
            return Ok(self);
        }
        let label = if mode == DTN_TRANSPORT_WIRE_GATT {
            "gatt"
        } else {
            "l2cap_coc"
        };
        Ok(self.with_dtn_telemetry(Some(label.to_owned()), queued, control, bulk, tombstones))
    }
}

const fn is_bidi_or_invisible(ch: char) -> bool {
    srx_proto::is_invisible_format(ch)
        || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn skip_csi_params(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if ('0'..='?').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if (' '..='/').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    if let Some(&c) = chars.peek()
        && ('@'..='~').contains(&c)
    {
        let _ = chars.next();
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

/// Maximum numbered optical Base45 QR frames for one `SyncFrontier` sheet.
pub const OPTICAL_FRONTIER_MAX_FRAMES: u8 = 8;

/// Fail-closed summary view for a decoded zero-RF optical Base45 QR `SyncFrontier` sheet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpticalFrontierSurfaceView {
    pub workspace_id: String,
    pub repo_head_short: String,
    pub frame_count: u8,
    pub signature_verified: bool,
    pub airgap_enforced: bool,
}

impl OpticalFrontierSurfaceView {
    fn is_safe_workspace_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
    }

    /// Validates identifiers, short hex head, and QR frame count bounds fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.workspace_id.is_empty()
            || self.workspace_id.len() > 64
            || self.workspace_id == "."
            || self.workspace_id == ".."
            || self.workspace_id.starts_with('-')
            || self.workspace_id.starts_with('.')
            || self.workspace_id.ends_with('.')
            || self.workspace_id.contains("..")
            || is_windows_reserved_stem(&self.workspace_id)
        {
            return Err("workspace_id must be 1..=64 safe ASCII bytes".to_owned());
        }
        if !self.workspace_id.bytes().all(Self::is_safe_workspace_byte) {
            return Err("workspace_id contains invalid characters".to_owned());
        }
        if !(4..=64).contains(&self.repo_head_short.len())
            || !self.repo_head_short.bytes().all(|b| b.is_ascii_hexdigit())
            || !self.repo_head_short.bytes().any(|b| b != b'0')
        {
            return Err("repo_head_short must be 4..=64 ASCII hex characters".to_owned());
        }
        if self.frame_count == 0 || self.frame_count > OPTICAL_FRONTIER_MAX_FRAMES {
            return Err("frame_count must be within 1..=8".to_owned());
        }
        Ok(())
    }

    /// Builds a validated optical frontier view, rejecting unsafe input without mutation.
    pub fn try_new(
        workspace_id: &str,
        repo_head_short: &str,
        frame_count: u8,
        signature_verified: bool,
        airgap_enforced: bool,
    ) -> Result<Self, String> {
        let view = Self {
            workspace_id: workspace_id.to_owned(),
            repo_head_short: repo_head_short.to_owned(),
            frame_count,
            signature_verified,
            airgap_enforced,
        };
        view.validate()?;
        Ok(view)
    }

    /// Renders a sanitized one-line summary for CLI, TUI, desktop, web, mobile, and TV shells.
    pub fn summary_line(&self) -> String {
        let sig = if self.signature_verified {
            "SIG:VERIFIED"
        } else {
            "SIG:UNVERIFIED"
        };
        let airgap = if self.airgap_enforced { " AIRGAP" } else { "" };
        format!(
            "[QR:{}/{} {sig}{airgap}] {} @ {}",
            self.frame_count,
            self.frame_count,
            sanitize_lane_b_display(&self.workspace_id),
            sanitize_lane_b_display(&self.repo_head_short),
        )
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
        assert_eq!(sanitize_lane_b_display("\x1b[2 qok\u{009B}0 q!"), "ok!");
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
    }

    #[test]
    fn proximity_surface_view_binary_dtn_telemetry_wire_roundtrip_and_fail_closed()
    -> Result<(), String> {
        let disabled = super::ProximitySurfaceView::disabled();
        assert_eq!(
            disabled.to_dtn_telemetry_wire()?,
            [0u8; super::DTN_TELEMETRY_WIRE_BYTES]
        );

        let l2cap = super::ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            5,
            2,
            3,
            1,
        );
        let expected: [u8; super::DTN_TELEMETRY_WIRE_BYTES] =
            [2, 5, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0];
        assert_eq!(l2cap.to_dtn_telemetry_wire()?, expected);

        let decoded =
            super::ProximitySurfaceView::active(600, None).with_dtn_telemetry_wire(&expected)?;
        assert_eq!(
            decoded.dtn_spool_summary().as_deref(),
            Some("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1")
        );

        let mut gatt_wire = expected;
        gatt_wire[0] = super::DTN_TRANSPORT_WIRE_GATT;
        let gatt =
            super::ProximitySurfaceView::active(600, None).with_dtn_telemetry_wire(&gatt_wire)?;
        assert_eq!(
            gatt.dtn_spool_summary().as_deref(),
            Some("[BLE:GATT] q=5 ctrl=2 bulk=3 tomb=1")
        );

        // Inactive view stays disabled even when fed valid active bytes.
        let inactive =
            super::ProximitySurfaceView::disabled().with_dtn_telemetry_wire(&expected)?;
        assert!(!inactive.radio_active);
        assert_eq!(inactive.transport_mode, None);

        // Disabled wire clears fields on active view.
        let cleared = decoded.with_dtn_telemetry_wire(&[0u8; super::DTN_TELEMETRY_WIRE_BYTES])?;
        assert_eq!(cleared.transport_mode, None);
        assert_eq!(cleared.spool_queued, 0);
        assert_eq!(cleared.spool_control, 0);
        assert_eq!(cleared.spool_bulk, 0);
        assert_eq!(cleared.spool_tombstones, 0);

        // Missing transport_mode with non-zero counters fails closed.
        let mut missing_mode = super::ProximitySurfaceView::active(600, None);
        missing_mode.spool_queued = 1;
        assert!(missing_mode.to_dtn_telemetry_wire().is_err());

        // Fail-closed wire rejections.
        let mut bad_mode = expected;
        bad_mode[0] = 9;
        let mut bad_disabled = [0u8; super::DTN_TELEMETRY_WIRE_BYTES];
        bad_disabled[1..5].copy_from_slice(&1u32.to_le_bytes());
        let mut bad_overflow = expected;
        bad_overflow[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        bad_overflow[9..13].copy_from_slice(&1u32.to_le_bytes());
        let mut bad_queued = expected;
        bad_queued[1..5].copy_from_slice(&4u32.to_le_bytes());
        let trailing = [0u8; super::DTN_TELEMETRY_WIRE_BYTES + 1];
        for bad in [
            &expected[..16],
            &trailing[..],
            &bad_mode[..],
            &bad_disabled[..],
            &bad_overflow[..],
            &bad_queued[..],
        ] {
            assert!(
                super::ProximitySurfaceView::active(600, None)
                    .with_dtn_telemetry_wire(bad)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn optical_frontier_surface_view_validates_and_formats_summary() -> Result<(), String> {
        let verified = super::OpticalFrontierSurfaceView::try_new(
            "ws-airgap-22",
            "aaaaaaaaaaaa",
            3,
            true,
            true,
        )?;
        assert_eq!(
            verified.summary_line(),
            "[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-22 @ aaaaaaaaaaaa"
        );
        let unverified =
            super::OpticalFrontierSurfaceView::try_new("ws-lan-01", "deadbeef", 1, false, false)?;
        assert_eq!(
            unverified.summary_line(),
            "[QR:1/1 SIG:UNVERIFIED] ws-lan-01 @ deadbeef"
        );
        for bad_ws in [
            "",
            "ws<script>",
            "ws\u{202E}bad",
            " ws-padded ",
            ".",
            "..",
            "a..b",
            "-ws",
            ".ws",
            "ws.",
            "CON",
            "NUL.ws",
        ] {
            assert!(
                super::OpticalFrontierSurfaceView::try_new(bad_ws, "deadbeef", 1, true, true)
                    .is_err()
            );
        }
        assert!(
            super::OpticalFrontierSurfaceView::try_new("ws-01", "00000000", 1, true, true).is_err()
        );
        let max_ok = super::ProximitySurfaceView::active(super::PROXIMITY_MAX_TTL_SECS, None);
        assert!(max_ok.is_active_posture_valid());
        assert_eq!(
            super::ProximitySurfaceView::active(super::PROXIMITY_MAX_TTL_SECS + 1, None),
            super::ProximitySurfaceView::disabled()
        );
        let mut over_ttl = max_ok;
        over_ttl.ttl_remaining_secs = super::PROXIMITY_MAX_TTL_SECS + 1;
        assert!(!over_ttl.is_active_posture_valid());
        assert!(over_ttl.validate().is_err());

        for bad_id in [".hidden", "rcpt.", "CON", "NUL.txt"] {
            assert!(
                super::AirgapExportReceiptView {
                    receipt_id: bad_id.to_owned(),
                    issuer_key_id: "org-key".to_owned(),
                    org_mdm_authorized: true,
                    expires_in_secs: 600,
                }
                .validate()
                .is_err()
            );
            assert!(
                super::AirgapExportReceiptView {
                    receipt_id: "rcpt-01".to_owned(),
                    issuer_key_id: bad_id.to_owned(),
                    org_mdm_authorized: true,
                    expires_in_secs: 600,
                }
                .validate()
                .is_err()
            );
        }
        assert!(super::OpticalFrontierSurfaceView::try_new("ws-01", "abc", 1, true, true).is_err());
        assert!(
            super::OpticalFrontierSurfaceView::try_new("ws-01", "xyz1", 1, true, true).is_err()
        );
        assert!(
            super::OpticalFrontierSurfaceView::try_new("ws-01", "deadbeef", 0, true, true).is_err()
        );
        assert!(
            super::OpticalFrontierSurfaceView::try_new("ws-01", "deadbeef", 9, true, true).is_err()
        );
        Ok(())
    }

    #[test]
    fn with_dtn_telemetry_clears_stale_state_and_summary_normalizes_queued() {
        let seeded = super::ProximitySurfaceView::active(900, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            9,
            4,
            5,
            2,
        );
        let cleared_unknown =
            seeded
                .clone()
                .with_dtn_telemetry(Some("wifi_direct".to_owned()), 9, 4, 5, 2);
        assert_eq!(cleared_unknown.transport_mode, None);
        assert_eq!(cleared_unknown.spool_queued, 0);
        assert_eq!(cleared_unknown.spool_control, 0);
        assert_eq!(cleared_unknown.spool_bulk, 0);
        assert_eq!(cleared_unknown.spool_tombstones, 0);

        let mut inactive_stale = seeded;
        inactive_stale.radio_active = false;
        let cleared_inactive =
            inactive_stale.with_dtn_telemetry(Some("l2cap_coc".to_owned()), 5, 2, 3, 1);
        assert_eq!(cleared_inactive.transport_mode, None);
        assert_eq!(cleared_inactive.spool_queued, 0);
        assert_eq!(cleared_inactive.spool_control, 0);
        assert_eq!(cleared_inactive.spool_bulk, 0);
        assert_eq!(cleared_inactive.spool_tombstones, 0);

        let mut mutated = super::ProximitySurfaceView::active(900, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            1,
            1,
            0,
            0,
        );
        mutated.spool_queued = 1;
        mutated.spool_control = 3;
        mutated.spool_bulk = 4;
        mutated.spool_tombstones = 2;
        assert_eq!(mutated.dtn_spool_summary(), None);
        mutated.spool_queued = 7;
        assert_eq!(
            mutated.dtn_spool_summary().as_deref(),
            Some("[BLE:L2CAP] q=7 ctrl=3 bulk=4 tomb=2")
        );

        let cleared_overflow = super::ProximitySurfaceView::active(900, None)
            .with_dtn_telemetry(Some("l2cap_coc".to_owned()), 9, 4, 5, 2)
            .with_dtn_telemetry(Some("gatt".to_owned()), u32::MAX, u32::MAX, 1, 2);
        assert_eq!(cleared_overflow.transport_mode, None);
        assert_eq!(cleared_overflow.spool_queued, 0);
        assert_eq!(cleared_overflow.spool_control, 0);
        assert_eq!(cleared_overflow.spool_bulk, 0);
        assert_eq!(cleared_overflow.spool_tombstones, 0);

        mutated.spool_control = u32::MAX;
        mutated.spool_bulk = 1;
        mutated.spool_queued = u32::MAX;
        assert_eq!(mutated.dtn_spool_summary(), None);
    }

    #[test]
    fn active_proximity_requires_paired_team_dtn_and_nonzero_ttl() {
        let zero_ttl = super::ProximitySurfaceView::active(0, None);
        assert!(!zero_ttl.radio_active);
        assert_eq!(zero_ttl.posture, super::ProximityPosture::Disabled);
        assert_eq!(zero_ttl.ttl_remaining_secs, 0);

        let mut forged_posture = super::ProximitySurfaceView::active(60, None);
        forged_posture.posture = super::ProximityPosture::Disabled;
        assert!(forged_posture.validate().is_err());
        assert_eq!(forged_posture.dtn_spool_summary(), None);
        let cleared =
            forged_posture
                .clone()
                .with_dtn_telemetry(Some("gatt".to_owned()), 3, 1, 2, 0);
        assert_eq!(cleared.transport_mode, None);
        assert_eq!(cleared.spool_queued, 0);
        assert!(forged_posture.to_dtn_telemetry_wire().is_err());
        assert!(
            forged_posture
                .with_dtn_telemetry_wire(&[0u8; super::DTN_TELEMETRY_WIRE_BYTES])
                .is_err()
        );

        let mut forged_ttl = super::ProximitySurfaceView::active(60, None);
        forged_ttl.ttl_remaining_secs = 0;
        assert!(forged_ttl.validate().is_err());
        assert_eq!(forged_ttl.dtn_spool_summary(), None);
        assert!(forged_ttl.to_dtn_telemetry_wire().is_err());
        assert!(
            forged_ttl
                .with_dtn_telemetry_wire(&[0u8; super::DTN_TELEMETRY_WIRE_BYTES])
                .is_err()
        );
    }

    #[test]
    fn proximity_surface_view_validate_rejects_spoofed_inactive_and_unsafe_active_fields() {
        let mut bad_posture = super::ProximitySurfaceView::disabled();
        bad_posture.posture = super::ProximityPosture::PairedTeamDtn;
        assert!(bad_posture.validate().is_err());

        let mut bad_ttl = super::ProximitySurfaceView::disabled();
        bad_ttl.ttl_remaining_secs = 60;
        assert!(bad_ttl.validate().is_err());

        let mut bad_badge = super::ProximitySurfaceView::disabled();
        bad_badge.badge_label = "BLE:ACTIVE".to_owned();
        assert!(bad_badge.validate().is_err());

        let mut missing_mode = super::ProximitySurfaceView::active(60, None);
        missing_mode.spool_queued = 1;
        assert!(missing_mode.validate().is_err());

        for bad in ["", "BLE\nACTIVE", "BLE\u{202E}", "BLE\u{FE0E}"] {
            let mut active = super::ProximitySurfaceView::active(60, None);
            active.badge_label = bad.to_owned();
            assert!(active.validate().is_err(), "expected badge reject: {bad:?}");
        }

        let mut empty_warn = super::ProximitySurfaceView::active(60, None);
        empty_warn.hostname_exposure_warning.clear();
        assert!(empty_warn.validate().is_err());

        let mut bidi_pwr = super::ProximitySurfaceView::active(60, None);
        bidi_pwr.controller_power_disclosure = "pwr\u{202E}".to_owned();
        assert!(bidi_pwr.validate().is_err());

        let mut ctrl_hint = super::ProximitySurfaceView::active(60, None);
        ctrl_hint.oversize_fallback_hint = "hint\x1b[31m".to_owned();
        assert!(ctrl_hint.validate().is_err());

        assert!(super::ProximitySurfaceView::disabled().validate().is_ok());
        assert!(
            super::ProximitySurfaceView::active(60, None)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn airgap_surface_view_validate_reserved_stems_and_dtn_consistency() {
        assert!(super::AirgapSurfaceView::default().validate().is_ok());

        for bad in ["", "AIRGAP\nLOCAL", "AIRGAP\u{202E}", "AIRGAP\u{FE0E}"] {
            let view = super::AirgapSurfaceView {
                badge_label: bad.to_owned(),
                ..Default::default()
            };
            assert!(view.validate().is_err(), "expected badge reject: {bad:?}");
        }

        for stem in ["CONIN$", "CONOUT$", "conin$.json", "conout$.txt"] {
            let receipt = super::AirgapExportReceiptView {
                receipt_id: stem.to_owned(),
                issuer_key_id: "issuer-1".to_owned(),
                org_mdm_authorized: true,
                expires_in_secs: 60,
            };
            assert!(receipt.validate().is_err(), "expected stem reject: {stem}");
        }
        assert!(super::is_windows_reserved_stem("CON "));
        assert!(super::is_windows_reserved_stem("conout$ .json"));

        let with_bad_receipt = super::AirgapSurfaceView {
            pending_receipt: Some(super::AirgapExportReceiptView {
                receipt_id: "CONIN$".to_owned(),
                issuer_key_id: "issuer-1".to_owned(),
                org_mdm_authorized: false,
                expires_in_secs: 60,
            }),
            ..Default::default()
        };
        assert!(with_bad_receipt.validate().is_err());

        let mut ok_dtn = super::ProximitySurfaceView::active(60, None);
        assert!(ok_dtn.is_dtn_consistent());
        ok_dtn.transport_mode = Some("gatt".to_owned());
        ok_dtn.spool_control = 2;
        ok_dtn.spool_bulk = 3;
        ok_dtn.spool_queued = 5;
        assert!(ok_dtn.is_dtn_consistent());

        let mut bad_mode = ok_dtn.clone();
        bad_mode.transport_mode = Some("mesh_spoof".to_owned());
        assert!(!bad_mode.is_dtn_consistent());

        let mut under_queued = ok_dtn.clone();
        under_queued.spool_queued = 4;
        assert!(!under_queued.is_dtn_consistent());

        let mut overflow = ok_dtn;
        overflow.spool_control = u32::MAX;
        overflow.spool_bulk = 1;
        overflow.spool_queued = u32::MAX;
        assert!(!overflow.is_dtn_consistent());
    }

    #[test]
    fn airgap_and_proximity_views_reject_whitespace_only_badges_disclosures_and_com0_lpt0() {
        let mut airgap = super::AirgapSurfaceView::default();
        assert!(airgap.validate().is_ok());
        airgap.badge_label = "   ".to_owned();
        assert!(airgap.validate().is_err());

        for reserved in ["COM0", "LPT0"] {
            let receipt = super::AirgapExportReceiptView {
                receipt_id: reserved.to_owned(),
                issuer_key_id: "org-key-1".to_owned(),
                org_mdm_authorized: true,
                expires_in_secs: 60,
            };
            assert!(
                receipt.validate().is_err(),
                "expected rejection for receipt_id {reserved:?}"
            );
        }

        let prox_ok = super::ProximitySurfaceView::active(60, None);
        assert!(prox_ok.validate().is_ok());

        let mut bad_badge = prox_ok.clone();
        bad_badge.badge_label = "   ".to_owned();
        assert!(bad_badge.validate().is_err());

        let mut bad_host = prox_ok.clone();
        bad_host.hostname_exposure_warning = "   ".to_owned();
        assert!(bad_host.validate().is_err());

        let mut bad_power = prox_ok.clone();
        bad_power.controller_power_disclosure = "   ".to_owned();
        assert!(bad_power.validate().is_err());

        let mut bad_fallback = prox_ok;
        bad_fallback.oversize_fallback_hint = "   ".to_owned();
        assert!(bad_fallback.validate().is_err());
    }

    #[test]
    fn dtn_consistency_and_summary_fail_closed_on_nonzero_counters_without_transport_mode() {
        let base = super::ProximitySurfaceView::active(600, None);
        assert!(base.transport_mode.is_none());
        assert!(base.is_dtn_consistent());
        assert_eq!(
            base.dtn_spool_summary().as_deref(),
            Some("[BLE:GATT] q=0 ctrl=0 bulk=0 tomb=0")
        );

        let mut with_queued = base.clone();
        with_queued.spool_queued = 1;
        assert!(!with_queued.is_dtn_consistent());
        assert_eq!(with_queued.dtn_spool_summary(), None);

        let mut with_control = base.clone();
        with_control.spool_control = 1;
        assert!(!with_control.is_dtn_consistent());
        assert_eq!(with_control.dtn_spool_summary(), None);

        let mut with_bulk = base.clone();
        with_bulk.spool_bulk = 1;
        assert!(!with_bulk.is_dtn_consistent());
        assert_eq!(with_bulk.dtn_spool_summary(), None);

        let mut with_tombstones = base;
        with_tombstones.spool_tombstones = 1;
        assert!(!with_tombstones.is_dtn_consistent());
        assert_eq!(with_tombstones.dtn_spool_summary(), None);
    }
}
