#![forbid(unsafe_code)]

//! Headless `wasm32`-clean Sharbh Identity status model for `srx-tui`, `srx-ui`, and `Prangri`.
//!
//! Keeps cryptographic signing, `rusqlite`, `ring`, and network transports out of UI crates.

use crate::secret_compat::{LinearSecretMatcher, SecretMatcher, strip_unsafe_before_redact};
use serde::{Deserialize, Serialize};
use srx_proto::{
    EgressTier, FederatedAttestationRecord, FederationKind, IDENTITY_ENVELOPE_VER_V2_XWING,
    IdDeviceListResp, IdDeviceRecord, IdFederationListResp, IdProfileListResp, IdStatusResp,
    IdentityProfileSummary, SignerRole, SurfaceKind, VaultEpochSummary, VaultId,
};

const SENSITIVE_IDENTITY_MARKERS: [&str; 3] = ["srx-rk1-", "srx-pqc-sk1:", "srx-pqc-wrap1:"];

fn contains_sensitive_identity_marker(cleaned: &str) -> bool {
    let lower = cleaned.to_ascii_lowercase();
    SENSITIVE_IDENTITY_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}
const MAX_SRX_ID_SHORT_CHARS: usize = 15;
const MAX_PROFILE_SLUG_CHARS: usize = 32;
const MAX_ATTESTATION_ID_SHORT_CHARS: usize = 12;
const MAX_FED_FIELD_CHARS: usize = 96;
const MAX_DEVICE_LABEL_CHARS: usize = 64;
const MAX_NODE_ID_SHORT_CHARS: usize = 12;
const MAX_HEX_ID_CHARS: usize = 64;
/// Maximum device rows retained inside [`IdentityDetailView`].
pub const MAX_IDENTITY_DETAIL_DEVICES: usize = 32;
/// Maximum federation rows retained inside [`IdentityDetailView`].
pub const MAX_IDENTITY_DETAIL_FEDERATION: usize = 32;
/// Maximum profile rows retained inside [`IdentityDetailView`].
pub const MAX_IDENTITY_DETAIL_PROFILES: usize = 32;
/// Maximum vault epoch rows retained inside [`IdentityDetailView`].
pub const MAX_IDENTITY_DETAIL_VAULTS: usize = 8;

fn is_extra_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn sanitize_short_srx_id(raw: &str) -> Option<String> {
    let cleaned: String = strip_unsafe_before_redact(raw)
        .chars()
        .filter(|&c| !is_extra_invisible_char(c))
        .collect();
    if contains_sensitive_identity_marker(&cleaned) {
        return None;
    }
    let matcher = LinearSecretMatcher::new();
    let (redacted, count) = matcher.redact(&cleaned);
    if count > 0 {
        return None;
    }
    let filtered: String = redacted
        .chars()
        .filter(|&c| !c.is_control() && !c.is_whitespace() && !is_extra_invisible_char(c))
        .take(MAX_SRX_ID_SHORT_CHARS)
        .collect();
    if filtered.is_empty() || contains_sensitive_identity_marker(&filtered) {
        None
    } else {
        Some(filtered)
    }
}

fn sanitize_profile_slug(raw: &str) -> Option<String> {
    let cleaned = strip_unsafe_before_redact(raw);
    if contains_sensitive_identity_marker(&cleaned) {
        return None;
    }
    let matcher = LinearSecretMatcher::new();
    let (redacted, count) = matcher.redact(&cleaned);
    if count > 0 {
        return None;
    }
    let filtered: String = redacted
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
        .take(MAX_PROFILE_SLUG_CHARS)
        .collect();
    if filtered.is_empty() || contains_sensitive_identity_marker(&filtered) {
        None
    } else {
        Some(filtered)
    }
}

fn sanitize_fed_text(raw: &str, max_chars: usize) -> String {
    let cleaned = strip_unsafe_before_redact(raw);
    if contains_sensitive_identity_marker(&cleaned) {
        return "[REDACTED]".to_owned();
    }
    let matcher = LinearSecretMatcher::new();
    let (redacted, count) = matcher.redact(&cleaned);
    let clean_redacted: String = redacted.chars().filter(|c| !c.is_control()).collect();
    if count > 0 && clean_redacted.chars().count() > max_chars {
        return "[REDACTED]".to_owned();
    }
    let filtered: String = clean_redacted.chars().take(max_chars).collect();
    if contains_sensitive_identity_marker(&filtered) {
        "[REDACTED]".to_owned()
    } else {
        filtered
    }
}

fn sanitize_hex_id(raw: &str) -> String {
    let cleaned = strip_unsafe_before_redact(raw);
    if contains_sensitive_identity_marker(&cleaned) {
        return String::new();
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HEX_ID_CHARS
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        || trimmed.bytes().all(|b| b == b'0')
    {
        return String::new();
    }
    trimmed.to_ascii_lowercase()
}

fn federation_kind_label(kind: FederationKind) -> &'static str {
    match kind {
        FederationKind::OidcJwks => "OIDC/JWKS",
        FederationKind::DidWeb => "did:web",
        FederationKind::SigstoreFulcio => "Sigstore",
    }
}

fn surface_kind_label(kind: SurfaceKind) -> &'static str {
    match kind {
        SurfaceKind::Cli => "CLI",
        SurfaceKind::Tui => "TUI",
        SurfaceKind::DesktopGui => "Desktop",
        SurfaceKind::Web => "Web",
        SurfaceKind::Mobile => "Mobile",
        SurfaceKind::Tablet => "Tablet",
        SurfaceKind::TvKiosk => "TV Kiosk",
    }
}

fn signer_role_label(role: SignerRole) -> &'static str {
    match role {
        SignerRole::OfflineRoot => "Root",
        SignerRole::DeviceAdmin => "Admin",
        SignerRole::Operational => "Operational",
    }
}

fn vault_id_label(id: VaultId) -> &'static str {
    match id {
        VaultId::AppearanceWallboard => "Appearance & Wallboard",
        VaultId::Workspace => "Workspace",
        VaultId::SecurityPolicy => "Security Policy",
        VaultId::Secrets => "Secrets",
        VaultId::HistoryMemory => "History & Memory",
    }
}

/// Sanitized headless row view for one paired or revoked `SrxId` device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDeviceItemView {
    #[serde(default)]
    pub node_id_hex: String,
    pub node_id_short: String,
    pub device_label: String,
    pub surface_label: String,
    pub role_label: String,
    pub vault_mask: u8,
    pub revoked: bool,
}

impl IdentityDeviceItemView {
    /// Converts an [`IdDeviceRecord`] into a secret-scrubbed UI item view.
    pub fn from_record(record: &IdDeviceRecord) -> Self {
        let node_id_hex = sanitize_hex_id(&record.node_id_hex);
        let node_id_short = node_id_hex.chars().take(MAX_NODE_ID_SHORT_CHARS).collect();
        Self {
            node_id_hex,
            node_id_short,
            device_label: sanitize_fed_text(&record.device_label, MAX_DEVICE_LABEL_CHARS),
            surface_label: surface_kind_label(record.surface_kind).to_owned(),
            role_label: signer_role_label(record.role).to_owned(),
            vault_mask: record.vault_mask,
            revoked: record.revoked,
        }
    }
}

/// Sanitized headless row view for one encrypted identity vault epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityVaultEpochView {
    pub vault_id: u8,
    pub vault_label: String,
    pub current_epoch: u64,
    pub envelope_ver: u16,
    pub pqc_xwing: bool,
}

impl IdentityVaultEpochView {
    /// Converts a [`VaultEpochSummary`] into a read-only vault epoch view.
    pub fn from_summary(summary: &VaultEpochSummary) -> Self {
        Self {
            vault_id: summary.vault_id as u8,
            vault_label: vault_id_label(summary.vault_id).to_owned(),
            current_epoch: summary.current_epoch,
            envelope_ver: summary.envelope_ver,
            pqc_xwing: summary.envelope_ver >= IDENTITY_ENVELOPE_VER_V2_XWING,
        }
    }
}

/// Sanitized headless row view for one `v0.4.0` federated attestation binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityFederationItemView {
    #[serde(default)]
    pub attestation_id_hex: String,
    pub attestation_id_short: String,
    pub kind_label: String,
    pub issuer: String,
    pub subject: String,
    pub revoked: bool,
}

impl IdentityFederationItemView {
    /// Converts a [`FederatedAttestationRecord`] into a secret-scrubbed UI item view.
    pub fn from_record(record: &FederatedAttestationRecord) -> Self {
        let attestation_id_hex = sanitize_hex_id(&record.attestation_id_hex);
        let attestation_id_short = attestation_id_hex
            .chars()
            .take(MAX_ATTESTATION_ID_SHORT_CHARS)
            .collect();
        Self {
            attestation_id_hex,
            attestation_id_short,
            kind_label: federation_kind_label(record.kind).to_owned(),
            issuer: sanitize_fed_text(&record.issuer, MAX_FED_FIELD_CHARS),
            subject: sanitize_fed_text(&record.subject, MAX_FED_FIELD_CHARS),
            revoked: record.revoked,
        }
    }
}

/// Sanitized headless row view for one isolated `v0.4.0` local `SrxId` profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProfileItemView {
    pub slug: String,
    pub active: bool,
    pub is_default: bool,
}

impl IdentityProfileItemView {
    /// Converts an [`IdentityProfileSummary`] into a sanitized UI item view.
    pub fn from_summary(summary: &IdentityProfileSummary) -> Option<Self> {
        let slug = sanitize_profile_slug(&summary.slug)?;
        Some(Self {
            slug,
            active: summary.active,
            is_default: summary.is_default,
        })
    }
}

/// Read-only Sharbh Identity status view rendered across desktop, TUI, web, and `Prangri`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityStatusView {
    pub active: bool,
    pub srx_id_short: Option<String>,
    pub device_count: u32,
    pub revoked_count: u32,
    pub vault_count: u32,
    pub sync_paused_airgap: bool,
    #[serde(default)]
    pub pqc_xwing_active: bool,
    #[serde(default)]
    pub max_envelope_ver: u16,
    #[serde(default)]
    pub federation_count: u32,
    #[serde(default)]
    pub profile_count: u32,
    #[serde(default)]
    pub active_profile: Option<String>,
}

impl IdentityStatusView {
    /// Returns the default inactive standalone state.
    pub fn inactive() -> Self {
        Self::default()
    }

    /// Converts an `IdStatusResp` wire DTO into a sanitized headless status view.
    pub fn from_status_resp(resp: &IdStatusResp, egress_tier: Option<EgressTier>) -> Self {
        let srx_id_short = if resp.active {
            resp.srx_id.as_deref().and_then(sanitize_short_srx_id)
        } else {
            None
        };
        let max_envelope_ver = resp
            .vault_epochs
            .iter()
            .map(|v| v.envelope_ver)
            .max()
            .unwrap_or(0);
        let pqc_xwing_active = resp.active && max_envelope_ver >= IDENTITY_ENVELOPE_VER_V2_XWING;
        Self {
            active: resp.active,
            srx_id_short,
            device_count: resp.device_count,
            revoked_count: resp.revoked_count,
            vault_count: u32::try_from(resp.vault_epochs.len()).unwrap_or(u32::MAX),
            sync_paused_airgap: egress_tier.unwrap_or(resp.egress_tier) == EgressTier::AirgapLocal,
            pqc_xwing_active,
            max_envelope_ver,
            federation_count: 0,
            profile_count: 0,
            active_profile: None,
        }
    }

    /// Enriches an existing view with optional `v0.4.0` federation and profile summaries.
    pub fn with_v040_details(
        &self,
        federation: Option<&IdFederationListResp>,
        profiles: Option<&IdProfileListResp>,
    ) -> Self {
        let federation_count = federation.map_or(self.federation_count, |list| {
            let active = list.bindings.iter().filter(|b| !b.revoked).count();
            u32::try_from(active).unwrap_or(u32::MAX)
        });
        let (profile_count, active_profile) = profiles.map_or_else(
            || (self.profile_count, self.active_profile.clone()),
            |list| {
                let count = u32::try_from(list.profiles.len()).unwrap_or(u32::MAX);
                let active = list
                    .profiles
                    .iter()
                    .find(|p| p.active)
                    .and_then(|p| sanitize_profile_slug(&p.slug));
                (count, active)
            },
        );
        Self {
            federation_count,
            profile_count,
            active_profile,
            ..self.clone()
        }
    }

    /// Applies `AirgapLocal` override while keeping local `SrxId` active.
    pub fn with_airgap_override(&self) -> Self {
        Self {
            sync_paused_airgap: true,
            ..self.clone()
        }
    }

    /// Filters sensitive federation and profile metadata for read-only `TV/Kiosk` surfaces.
    pub fn for_kiosk(&self) -> Self {
        Self {
            federation_count: 0,
            profile_count: 0,
            active_profile: None,
            ..self.clone()
        }
    }

    /// Returns a compact status badge label (`ID:LOCAL-ONLY`, `ID:<N>D+PQ`, or `ID:<N>D`).
    pub fn badge_label(&self) -> Option<String> {
        if !self.active {
            return None;
        }
        if self.sync_paused_airgap {
            return Some("ID:LOCAL-ONLY".to_owned());
        }
        if self.pqc_xwing_active {
            return Some(format!("ID:{}D+PQ", self.device_count));
        }
        Some(format!("ID:{}D", self.device_count))
    }

    /// Returns a concise single-line sanitized summary suitable for tooltips and status lines.
    pub fn detail_summary(&self) -> Option<String> {
        let badge = self.badge_label()?;
        let mut parts = vec![badge];
        if self.federation_count > 0 {
            parts.push(format!("{} fed", self.federation_count));
        }
        if self.profile_count > 0 {
            if let Some(slug) = &self.active_profile {
                parts.push(format!("{} prof ({slug})", self.profile_count));
            } else {
                parts.push(format!("{} prof", self.profile_count));
            }
        }
        Some(parts.join(" | "))
    }

    /// Returns `true` when `AirgapLocal` pauses remote vault sync.
    pub const fn is_airgap_paused(&self) -> bool {
        self.sync_paused_airgap
    }
}

/// Read-only aggregate Sharbh Identity detail model shared across Desktop, TUI, and Web.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDetailView {
    pub status: IdentityStatusView,
    pub vault_epochs: Vec<IdentityVaultEpochView>,
    pub devices: Vec<IdentityDeviceItemView>,
    pub federation: Vec<IdentityFederationItemView>,
    pub profiles: Vec<IdentityProfileItemView>,
    pub kiosk_filtered: bool,
}

impl IdentityDetailView {
    /// Returns the default inactive detail view.
    pub fn inactive() -> Self {
        Self::default()
    }

    /// Builds a sanitized detail view from `srxd` identity status and optional list responses.
    pub fn from_responses(
        status_resp: &IdStatusResp,
        egress_tier: Option<EgressTier>,
        devices_resp: Option<&IdDeviceListResp>,
        federation_resp: Option<&IdFederationListResp>,
        profiles_resp: Option<&IdProfileListResp>,
    ) -> Self {
        let status = IdentityStatusView::from_status_resp(status_resp, egress_tier)
            .with_v040_details(federation_resp, profiles_resp);
        if !status_resp.active {
            return Self {
                status,
                ..Self::default()
            };
        }
        let vault_epochs = status_resp
            .vault_epochs
            .iter()
            .take(MAX_IDENTITY_DETAIL_VAULTS)
            .map(IdentityVaultEpochView::from_summary)
            .collect();
        let devices = devices_resp.map_or_else(Vec::new, |list| {
            list.devices
                .iter()
                .take(MAX_IDENTITY_DETAIL_DEVICES)
                .map(IdentityDeviceItemView::from_record)
                .collect()
        });
        let federation = federation_resp.map_or_else(Vec::new, |list| {
            list.bindings
                .iter()
                .take(MAX_IDENTITY_DETAIL_FEDERATION)
                .map(IdentityFederationItemView::from_record)
                .collect()
        });
        let profiles = profiles_resp.map_or_else(Vec::new, |list| {
            list.profiles
                .iter()
                .filter_map(IdentityProfileItemView::from_summary)
                .take(MAX_IDENTITY_DETAIL_PROFILES)
                .collect()
        });
        Self {
            status,
            vault_epochs,
            devices,
            federation,
            profiles,
            kiosk_filtered: false,
        }
    }

    /// Applies `AirgapLocal` override while keeping local `SrxId` active.
    pub fn with_airgap_override(&self) -> Self {
        Self {
            status: self.status.with_airgap_override(),
            ..self.clone()
        }
    }

    /// Filters sensitive identity details for read-only `TV/Kiosk` surfaces (Vault `0` only).
    pub fn for_kiosk(&self) -> Self {
        let vault_epochs = self
            .vault_epochs
            .iter()
            .filter(|v| v.vault_id == 0)
            .cloned()
            .collect();
        Self {
            status: self.status.for_kiosk(),
            vault_epochs,
            devices: Vec::new(),
            federation: Vec::new(),
            profiles: Vec::new(),
            kiosk_filtered: true,
        }
    }

    /// Returns bounded, read-only ASD-STE100 plain text lines for TUI and Desktop panels.
    pub fn plain_lines(&self) -> Vec<String> {
        if !self.status.active {
            return vec![
                "Sharbh Identity inactive. Run srx id init to create a local SrxId.".to_owned(),
            ];
        }
        let badge = self.status.badge_label().unwrap_or_else(|| "ID".to_owned());
        let srx_id = self.status.srx_id_short.as_deref().unwrap_or("[REDACTED]");
        let pqc_state = if self.status.pqc_xwing_active {
            "Active (v2)"
        } else {
            "Classical (v1)"
        };
        let sync_state = if self.status.is_airgap_paused() {
            "Airgap Local-Only"
        } else {
            "Active"
        };
        let mut lines = vec![
            format!("Status: {badge}"),
            format!("SrxId: {srx_id}"),
            format!("PQC X-Wing: {pqc_state}"),
            format!("Sync Posture: {sync_state}"),
        ];
        if self.vault_epochs.is_empty() {
            lines.push("Vaults: none".to_owned());
        } else {
            lines.push("Vaults:".to_owned());
            for v in &self.vault_epochs {
                let pq = if v.pqc_xwing { "v2 X-Wing" } else { "v1" };
                lines.push(format!(
                    "  V{} {}: epoch {} ({pq})",
                    v.vault_id, v.vault_label, v.current_epoch
                ));
            }
        }
        if self.kiosk_filtered {
            lines.push("Kiosk mode: device, federation, and profile lists hidden.".to_owned());
            return lines;
        }
        if self.devices.is_empty() {
            lines.push(format!(
                "Devices ({} active, {} revoked): list unavailable",
                self.status.device_count, self.status.revoked_count
            ));
        } else {
            lines.push(format!(
                "Devices ({} active, {} revoked):",
                self.status.device_count, self.status.revoked_count
            ));
            for d in &self.devices {
                let state = if d.revoked { "revoked" } else { "active" };
                lines.push(format!(
                    "  {} [{} / {}] {} ({state})",
                    d.device_label, d.surface_label, d.role_label, d.node_id_short
                ));
            }
        }
        if self.federation.is_empty() {
            lines.push("Federation: none".to_owned());
        } else {
            lines.push(format!("Federation ({}):", self.federation.len()));
            for f in &self.federation {
                let state = if f.revoked { "revoked" } else { "active" };
                lines.push(format!(
                    "  {} {} -> {} ({state})",
                    f.kind_label, f.issuer, f.subject
                ));
            }
        }
        if self.profiles.is_empty() {
            lines.push("Profiles: none".to_owned());
        } else {
            lines.push(format!("Profiles ({}):", self.profiles.len()));
            for p in &self.profiles {
                let mut tags = Vec::new();
                if p.active {
                    tags.push("active");
                }
                if p.is_default {
                    tags.push("default");
                }
                if tags.is_empty() {
                    lines.push(format!("  {}", p.slug));
                } else {
                    lines.push(format!("  {} ({})", p.slug, tags.join(", ")));
                }
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_status_view_badges_scrubbing_and_airgap_override() {
        let off = IdentityStatusView::inactive();
        assert_eq!(off.badge_label(), None);
        assert_eq!(off.detail_summary(), None);
        assert!(!off.is_airgap_paused());

        let resp = IdStatusResp {
            active: true,
            srx_id: Some("srx:id:abcdef0123456789".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 3,
            revoked_count: 1,
            vault_epochs: vec![VaultEpochSummary {
                vault_id: VaultId::AppearanceWallboard,
                current_epoch: 2,
                envelope_ver: 1,
            }],
        };
        let view = IdentityStatusView::from_status_resp(&resp, Some(EgressTier::LanVpnMesh));
        assert!(view.active);
        assert_eq!(view.srx_id_short.as_deref(), Some("srx:id:abcdef01"));
        assert_eq!(view.device_count, 3);
        assert_eq!(view.revoked_count, 1);
        assert_eq!(view.vault_count, 1);
        assert!(!view.pqc_xwing_active);
        assert_eq!(view.max_envelope_ver, 1);
        assert_eq!(view.badge_label().as_deref(), Some("ID:3D"));
        assert_eq!(view.detail_summary().as_deref(), Some("ID:3D"));
        assert!(!view.is_airgap_paused());

        let airgap = view.with_airgap_override();
        assert!(airgap.active);
        assert_eq!(airgap.badge_label().as_deref(), Some("ID:LOCAL-ONLY"));
        assert!(airgap.is_airgap_paused());

        let leaked = IdStatusResp {
            srx_id: Some("SRX-RK1-SECRET-DO-NOT-SHOW".to_owned()),
            ..resp
        };
        let scrubbed = IdentityStatusView::from_status_resp(&leaked, None);
        assert_eq!(scrubbed.srx_id_short, None);
        assert!(!scrubbed.is_airgap_paused());

        for obfuscated in [
            "srx-rk1-lowercase-secret",
            "Srx-Rk1-MixedCase-Secret",
            "SRX\u{E0001}-RK1-TAG-INJECTED",
            "SRX\u{3164}-RK1-HANGUL-FILLER",
        ] {
            let attempt = IdStatusResp {
                srx_id: Some(obfuscated.to_owned()),
                ..leaked.clone()
            };
            assert_eq!(
                IdentityStatusView::from_status_resp(&attempt, None).srx_id_short,
                None,
                "expected recovery kit redaction for {obfuscated:?}"
            );
        }

        let airgap_resp = IdStatusResp {
            egress_tier: EgressTier::AirgapLocal,
            srx_id: Some("srx:id:abcdef0123456789".to_owned()),
            ..leaked
        };
        let from_resp_airgap = IdentityStatusView::from_status_resp(&airgap_resp, None);
        assert!(from_resp_airgap.is_airgap_paused());
        assert_eq!(
            from_resp_airgap.badge_label().as_deref(),
            Some("ID:LOCAL-ONLY")
        );
    }

    #[test]
    fn identity_v040_pqc_federation_profile_views_and_scrubbing() {
        let resp = IdStatusResp {
            active: true,
            srx_id: Some("srx:id:0123456789abcdef".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 0,
            vault_epochs: vec![VaultEpochSummary {
                vault_id: VaultId::Secrets,
                current_epoch: 5,
                envelope_ver: 2,
            }],
        };
        let fed = IdFederationListResp {
            bindings: vec![
                FederatedAttestationRecord {
                    attestation_id_hex: "0123456789abcdef0123".to_owned(),
                    kind: FederationKind::OidcJwks,
                    issuer: "https://idp.example.com".to_owned(),
                    subject: "alice@example.com".to_owned(),
                    audience: "sharbh".to_owned(),
                    jwks_kid: "kid-1".to_owned(),
                    did_web: None,
                    issued_ns: 1,
                    expires_ns: 2,
                    revoked: false,
                },
                FederatedAttestationRecord {
                    attestation_id_hex: "abcdefabcdefabcdef00".to_owned(),
                    kind: FederationKind::DidWeb,
                    issuer: "did:web:example.com".to_owned(),
                    subject: "SRX-RK1-SHOULD-REDACT".to_owned(),
                    audience: "sharbh".to_owned(),
                    jwks_kid: "kid-2".to_owned(),
                    did_web: Some("did:web:example.com".to_owned()),
                    issued_ns: 1,
                    expires_ns: 2,
                    revoked: true,
                },
            ],
        };
        let profiles = IdProfileListResp {
            profiles: vec![
                IdentityProfileSummary {
                    slug: "default".to_owned(),
                    active: false,
                    is_default: true,
                },
                IdentityProfileSummary {
                    slug: "work-eu".to_owned(),
                    active: true,
                    is_default: false,
                },
            ],
        };

        let enriched = IdentityStatusView::from_status_resp(&resp, Some(EgressTier::LanVpnMesh))
            .with_v040_details(Some(&fed), Some(&profiles));
        assert!(enriched.pqc_xwing_active);
        assert_eq!(enriched.max_envelope_ver, 2);
        assert_eq!(enriched.federation_count, 1);
        assert_eq!(enriched.profile_count, 2);
        assert_eq!(enriched.active_profile.as_deref(), Some("work-eu"));
        assert_eq!(enriched.badge_label().as_deref(), Some("ID:2D+PQ"));
        assert_eq!(
            enriched.detail_summary().as_deref(),
            Some("ID:2D+PQ | 1 fed | 2 prof (work-eu)")
        );

        let airgap = enriched.with_airgap_override();
        assert_eq!(airgap.badge_label().as_deref(), Some("ID:LOCAL-ONLY"));
        assert_eq!(airgap.federation_count, 1);
        assert_eq!(airgap.profile_count, 2);
        assert!(airgap.pqc_xwing_active);
        assert_eq!(
            airgap.detail_summary().as_deref(),
            Some("ID:LOCAL-ONLY | 1 fed | 2 prof (work-eu)")
        );

        let kiosk = enriched.for_kiosk();
        assert!(kiosk.active);
        assert_eq!(kiosk.srx_id_short.as_deref(), Some("srx:id:01234567"));
        assert_eq!(kiosk.device_count, 2);
        assert!(kiosk.pqc_xwing_active);
        assert_eq!(kiosk.federation_count, 0);
        assert_eq!(kiosk.profile_count, 0);
        assert_eq!(kiosk.active_profile, None);
        assert_eq!(kiosk.badge_label().as_deref(), Some("ID:2D+PQ"));
        assert_eq!(kiosk.detail_summary().as_deref(), Some("ID:2D+PQ"));

        let item0 = IdentityFederationItemView::from_record(&fed.bindings[0]);
        assert_eq!(item0.attestation_id_short, "0123456789ab");
        assert_eq!(item0.kind_label, "OIDC/JWKS");
        assert_eq!(item0.subject, "alice@example.com");

        let item1 = IdentityFederationItemView::from_record(&fed.bindings[1]);
        assert_eq!(item1.subject, "[REDACTED]");
        assert!(item1.revoked);

        let bad_profile = IdentityProfileSummary {
            slug: "SRX-RK1-SECRET".to_owned(),
            active: true,
            is_default: false,
        };
        assert_eq!(IdentityProfileItemView::from_summary(&bad_profile), None);
        let good_profile = IdentityProfileItemView::from_summary(&profiles.profiles[1]);
        assert_eq!(
            good_profile,
            Some(IdentityProfileItemView {
                slug: "work-eu".to_owned(),
                active: true,
                is_default: false,
            })
        );
    }

    #[test]
    fn identity_detail_view_scrubbing_airgap_and_kiosk_filtering() {
        let inactive = IdentityDetailView::inactive();
        assert_eq!(
            inactive.plain_lines(),
            vec!["Sharbh Identity inactive. Run srx id init to create a local SrxId."]
        );

        let status = IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            egress_tier: EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 1,
            vault_epochs: vec![
                VaultEpochSummary {
                    vault_id: VaultId::AppearanceWallboard,
                    current_epoch: 1,
                    envelope_ver: 1,
                },
                VaultEpochSummary {
                    vault_id: VaultId::Secrets,
                    current_epoch: 4,
                    envelope_ver: 2,
                },
            ],
        };
        let devices = IdDeviceListResp {
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            devices: vec![
                IdDeviceRecord {
                    node_id_hex: "aabbccddeeff0011".to_owned(),
                    device_label: "workstation-mac".to_owned(),
                    surface_kind: SurfaceKind::DesktopGui,
                    vault_mask: 0b1_1111,
                    role: SignerRole::DeviceAdmin,
                    revoked: false,
                },
                IdDeviceRecord {
                    node_id_hex: "9988776655443322".to_owned(),
                    device_label: "SRX-RK1-LEAKED-LABEL".to_owned(),
                    surface_kind: SurfaceKind::Mobile,
                    vault_mask: 0b0_0011,
                    role: SignerRole::Operational,
                    revoked: true,
                },
            ],
        };
        let fed = IdFederationListResp {
            bindings: vec![FederatedAttestationRecord {
                attestation_id_hex: "fed1234567890000".to_owned(),
                kind: FederationKind::OidcJwks,
                issuer: "https://idp.example.com".to_owned(),
                subject: "alice@example.com".to_owned(),
                audience: "sharbh".to_owned(),
                jwks_kid: "kid-9".to_owned(),
                did_web: None,
                issued_ns: 1,
                expires_ns: 2,
                revoked: false,
            }],
        };
        let profiles = IdProfileListResp {
            profiles: vec![
                IdentityProfileSummary {
                    slug: "default".to_owned(),
                    active: true,
                    is_default: true,
                },
                IdentityProfileSummary {
                    slug: "client-eu".to_owned(),
                    active: false,
                    is_default: false,
                },
            ],
        };

        let detail = IdentityDetailView::from_responses(
            &status,
            Some(EgressTier::LanVpnMesh),
            Some(&devices),
            Some(&fed),
            Some(&profiles),
        );
        assert!(detail.status.pqc_xwing_active);
        assert_eq!(detail.vault_epochs.len(), 2);
        assert_eq!(detail.devices.len(), 2);
        assert_eq!(detail.devices[1].device_label, "[REDACTED]");
        assert!(!detail.kiosk_filtered);

        let lines = detail.plain_lines().join("\n");
        assert!(lines.contains("Status: ID:2D+PQ"));
        assert!(lines.contains("PQC X-Wing: Active (v2)"));
        assert!(lines.contains("Sync Posture: Active"));
        assert!(lines.contains("workstation-mac"));
        assert!(lines.contains("https://idp.example.com"));
        assert!(lines.contains("alice@example.com"));
        assert!(lines.contains("client-eu"));
        assert!(lines.contains("[REDACTED]"));
        assert!(!lines.contains("SRX-RK1-"));

        let airgap = detail.with_airgap_override();
        let airgap_lines = airgap.plain_lines().join("\n");
        assert!(airgap_lines.contains("Status: ID:LOCAL-ONLY"));
        assert!(airgap_lines.contains("Sync Posture: Airgap Local-Only"));

        let kiosk = detail.for_kiosk();
        assert!(kiosk.kiosk_filtered);
        assert!(kiosk.devices.is_empty());
        assert!(kiosk.federation.is_empty());
        assert!(kiosk.profiles.is_empty());
        assert_eq!(kiosk.vault_epochs.len(), 1);
        assert_eq!(kiosk.vault_epochs[0].vault_id, 0);
        assert_eq!(kiosk.status.federation_count, 0);
        assert_eq!(kiosk.status.profile_count, 0);
        assert_eq!(kiosk.status.active_profile, None);

        let kiosk_lines = kiosk.plain_lines().join("\n");
        assert!(kiosk_lines.contains("V0 Appearance & Wallboard"));
        assert!(kiosk_lines.contains("Kiosk mode: device, federation, and profile lists hidden."));
        assert!(!kiosk_lines.contains("workstation-mac"));
        assert!(!kiosk_lines.contains("Secrets"));
        assert!(!kiosk_lines.contains("idp.example.com"));
        assert!(!kiosk_lines.contains("client-eu"));

        // Lowercase recovery-kit markers must also be dropped/redacted.
        assert_eq!(sanitize_profile_slug("srx-rk1-secret"), None);
        assert_eq!(sanitize_fed_text("srx-rk1-secret", 64), "[REDACTED]");
        assert_eq!(sanitize_short_srx_id("Srx-Rk1-secret"), None);
        assert_eq!(sanitize_hex_id("AABBCC001122"), "aabbcc001122");
        assert_eq!(sanitize_hex_id("srx-rk1-deadbeef"), "");
        assert_eq!(sanitize_hex_id("SRX-RK1-DEADBEEF"), "");
        assert_eq!(sanitize_hex_id("not-hex!"), "");
        assert_eq!(sanitize_hex_id(&"a".repeat(65)), "");
        assert_eq!(sanitize_hex_id(&"A".repeat(64)), "a".repeat(64));
        assert_eq!(sanitize_hex_id(&"0".repeat(64)), "");
        let zero_dev = IdentityDeviceItemView::from_record(&IdDeviceRecord {
            node_id_hex: "00".repeat(32),
            device_label: "Zero".to_owned(),
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: 1,
            role: SignerRole::Operational,
            revoked: false,
        });
        assert_eq!(zero_dev.node_id_hex, "");
        assert_eq!(zero_dev.node_id_short, "");
        let zero_fed = IdentityFederationItemView::from_record(&FederatedAttestationRecord {
            attestation_id_hex: "00".repeat(32),
            kind: FederationKind::OidcJwks,
            issuer: "https://idp.example.com".to_owned(),
            subject: "bob".to_owned(),
            audience: "sharbh".to_owned(),
            jwks_kid: "kid-z".to_owned(),
            did_web: None,
            issued_ns: 1,
            expires_ns: 2,
            revoked: false,
        });
        assert_eq!(zero_fed.attestation_id_hex, "");
        assert_eq!(zero_fed.attestation_id_short, "");
        for bad_id in ["not-hex!", "ghp_1234567890abcdef1234567890abcdef1234"] {
            let bad_dev = IdentityDeviceItemView::from_record(&IdDeviceRecord {
                node_id_hex: bad_id.to_owned(),
                device_label: "Bad".to_owned(),
                surface_kind: SurfaceKind::DesktopGui,
                vault_mask: 1,
                role: SignerRole::Operational,
                revoked: false,
            });
            assert_eq!(bad_dev.node_id_hex, "");
            assert_eq!(bad_dev.node_id_short, "");
            let bad_fed = IdentityFederationItemView::from_record(&FederatedAttestationRecord {
                attestation_id_hex: bad_id.to_owned(),
                kind: FederationKind::OidcJwks,
                issuer: "https://idp.example.com".to_owned(),
                subject: "bob".to_owned(),
                audience: "sharbh".to_owned(),
                jwks_kid: "kid-bad".to_owned(),
                did_web: None,
                issued_ns: 1,
                expires_ns: 2,
                revoked: false,
            });
            assert_eq!(bad_fed.attestation_id_hex, "");
            assert_eq!(bad_fed.attestation_id_short, "");
        }
        assert_eq!(detail.devices[0].node_id_hex, "aabbccddeeff0011");
        assert_eq!(detail.federation[0].attestation_id_hex, "fed1234567890000");
    }

    #[test]
    fn recovery_key_obfuscation_and_airgap_derivation_are_hardened() {
        // Lowercase and mixed-case recovery keys are dropped/redacted.
        assert_eq!(sanitize_short_srx_id("srx-rk1-abcdef123456"), None);
        assert_eq!(sanitize_short_srx_id("SrX-rK1-abcdef123456"), None);
        assert_eq!(sanitize_profile_slug("SrX-rK1-profile"), None);
        assert_eq!(sanitize_fed_text("srx-rk1-token", 64), "[REDACTED]");
        assert_eq!(sanitize_hex_id("SrX-rK1-deadbeef"), "");

        // Unicode Tag, Hangul filler, and variation selectors around SRX-RK1- are stripped before check.
        let obf = "S\u{E0041}R\u{3164}X\u{FE0F}-\u{E0100}R\u{3164}K\u{FE0E}1\u{E0020}-secret";
        assert_eq!(sanitize_short_srx_id(obf), None);
        assert_eq!(sanitize_profile_slug(obf), None);
        assert_eq!(sanitize_fed_text(obf, 64), "[REDACTED]");
        assert_eq!(sanitize_hex_id(obf), "");

        // PQC secret markers (raw, mixed-case, and invisible-obfuscated) are rejected/redacted.
        let pqc_sk = "srx-pqc-sk1:abcdef";
        let pqc_wrap = "SRX-PQC-WRAP1:ABCDEF";
        let pqc_obf = "S\u{200B}RX-PQC-SK1:secret";
        for bad in [pqc_sk, pqc_wrap, pqc_obf, "work-srx-pqc-sk1:deadbeef"] {
            assert_eq!(sanitize_short_srx_id(bad), None);
            assert_eq!(sanitize_profile_slug(bad), None);
            assert_eq!(sanitize_fed_text(bad, 64), "[REDACTED]");
            assert_eq!(sanitize_hex_id(bad), "");
        }

        // Generic secrets caught by LinearSecretMatcher must be dropped, never returned as "[REDACTED:SRX]".
        for secret in [
            "ghp_1234567890abcdef1234567890abcdef1234",
            "sk-proj-1234567890abcdef1234567890",
            "work-sk-proj-1234567890abcdef1234567890",
        ] {
            assert_eq!(sanitize_short_srx_id(secret), None);
            assert_eq!(sanitize_profile_slug(secret), None);
        }
        assert_eq!(
            sanitize_fed_text("ghp_1234567890abcdef1234567890abcdef1234", 12),
            "[REDACTED]"
        );

        // Airgap derivation inherits resp.egress_tier when override is None, and respects explicit overrides.
        let airgap_resp = IdStatusResp {
            active: true,
            srx_id: Some("srx1alice".to_owned()),
            egress_tier: EgressTier::AirgapLocal,
            device_count: 1,
            revoked_count: 0,
            vault_epochs: Vec::new(),
        };
        assert!(IdentityStatusView::from_status_resp(&airgap_resp, None).sync_paused_airgap);
        assert!(
            IdentityStatusView::from_status_resp(&airgap_resp, Some(EgressTier::AirgapLocal))
                .sync_paused_airgap
        );
        assert!(
            !IdentityStatusView::from_status_resp(&airgap_resp, Some(EgressTier::LanVpnMesh))
                .sync_paused_airgap
        );

        let lan_resp = IdStatusResp {
            egress_tier: EgressTier::LanVpnMesh,
            ..airgap_resp
        };
        assert!(!IdentityStatusView::from_status_resp(&lan_resp, None).sync_paused_airgap);
        assert!(
            IdentityStatusView::from_status_resp(&lan_resp, Some(EgressTier::AirgapLocal))
                .sync_paused_airgap
        );
    }
}
