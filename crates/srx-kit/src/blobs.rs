#![forbid(unsafe_code)]

//! Headless `wasm32`-clean Shared Artifacts (`BlobSwarm`) UI view-model (`ADR-0016`, `design/blobs.md`).
//!
//! Keeps `iroh` and all network transport dependencies out of UI crates.

use serde::{Deserialize, Serialize};
use srx_proto::{
    BlobExplainResponse, BlobStageState, BlobStatusResponse, BlobSwarmSummary, BlobWorkerMode,
    EgressTier,
};

/// Maximum number of transfer rows materialized in a single surface snapshot.
pub const MAX_BLOB_SURFACE_ENTRIES: usize = 64;

/// Maximum UTF-8 byte length for sanitized artifact labels and digest strings.
pub const MAX_BLOB_LABEL_BYTES: usize = 128;

/// Maximum UTF-8 byte length for sanitized target and reason strings.
pub const MAX_BLOB_REASON_BYTES: usize = 256;

/// Strips ASCII control characters, general Unicode controls, and BiDi override characters,
/// trims outer whitespace, and truncates on a UTF-8 char boundary to `max_bytes`.
pub fn sanitize_blob_display(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        if matches!(ch, '\u{0000}'..='\u{001F}' | '\u{007F}')
            || ch.is_control()
            || crate::secret_compat::is_bidi_or_invisible_control(ch)
            || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
        {
            continue;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    trimmed[..end].to_owned()
}

/// Computes basis-point progress (`0..=10_000`) without overflow.
fn compute_progress_bps(state: BlobStageState, bytes_done: u64, total_bytes: u64) -> u16 {
    if matches!(state, BlobStageState::Committed | BlobStageState::Seeding) {
        return 10_000;
    }
    if total_bytes == 0 {
        return 0;
    }
    let clamped = bytes_done.min(total_bytes);
    let bps = (u128::from(clamped) * 10_000) / u128::from(total_bytes);
    bps.min(10_000) as u16
}

/// Returns whether a transfer in `state` accepts a stop request.
const fn is_stoppable_state(state: BlobStageState) -> bool {
    matches!(
        state,
        BlobStageState::Queued
            | BlobStageState::Staging
            | BlobStageState::Staged
            | BlobStageState::Verifying
            | BlobStageState::Seeding
    )
}

/// Sanitized single-row transfer summary rendered across desktop, TUI, web, and `Prangri`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobTransferRow {
    pub name: String,
    pub root_digest: String,
    pub root_short: String,
    pub mode: BlobWorkerMode,
    pub state: BlobStageState,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub progress_bps: u16,
    pub peers: u32,
    pub can_stop: bool,
}

impl BlobTransferRow {
    /// Builds a sanitized view row from an `srxd` `BlobSwarmSummary`.
    pub fn from_summary(summary: &BlobSwarmSummary) -> Self {
        let name = sanitize_blob_display(&summary.name, MAX_BLOB_LABEL_BYTES);
        let root_digest = sanitize_blob_display(&summary.root_digest, MAX_BLOB_LABEL_BYTES);
        let root_short: String = root_digest.chars().take(16).collect();
        let progress_bps =
            compute_progress_bps(summary.state, summary.bytes_done, summary.total_bytes);
        let can_stop = is_stoppable_state(summary.state);
        Self {
            name,
            root_digest,
            root_short,
            mode: summary.mode,
            state: summary.state,
            bytes_done: summary.bytes_done,
            total_bytes: summary.total_bytes,
            progress_bps,
            peers: summary.peers,
            can_stop,
        }
    }
}

/// Sanitized policy-explanation view for a blob pointer or transfer target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobExplainView {
    pub target: String,
    pub egress_tier: EgressTier,
    pub allowed: bool,
    pub reason: String,
    pub stripped_hints: u32,
}

impl BlobExplainView {
    /// Builds a sanitized view from an `srxd` `BlobExplainResponse`.
    pub fn from_response(resp: &BlobExplainResponse) -> Self {
        Self {
            target: sanitize_blob_display(&resp.target, MAX_BLOB_REASON_BYTES),
            egress_tier: resp.egress_tier,
            allowed: resp.allowed,
            reason: sanitize_blob_display(&resp.reason, MAX_BLOB_REASON_BYTES),
            stripped_hints: resp.stripped_hints,
        }
    }
}

/// Read-only Shared Artifacts surface snapshot driven by `srxd` `CMD_BLOB_STATUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobSurfaceView {
    pub egress_tier: EgressTier,
    pub active_count: usize,
    pub seeding_count: usize,
    pub transferring_count: usize,
    pub truncated: bool,
    pub entries: Vec<BlobTransferRow>,
}

impl Default for BlobSurfaceView {
    fn default() -> Self {
        Self::for_airgap_override()
    }
}

impl BlobSurfaceView {
    /// Returns an empty snapshot tagged with `egress_tier`.
    pub fn empty(egress_tier: EgressTier) -> Self {
        Self {
            egress_tier,
            active_count: 0,
            seeding_count: 0,
            transferring_count: 0,
            truncated: false,
            entries: Vec::new(),
        }
    }

    /// Returns the fail-closed empty snapshot for `EgressTier::AirgapLocal`.
    pub fn for_airgap_override() -> Self {
        Self::empty(EgressTier::AirgapLocal)
    }

    /// Builds a bounded, sanitized snapshot from an `srxd` `BlobStatusResponse`.
    pub fn from_status(egress_tier: EgressTier, status: &BlobStatusResponse) -> Self {
        if egress_tier == EgressTier::AirgapLocal {
            return Self::for_airgap_override();
        }
        let mut seeding_count = 0usize;
        let mut transferring_count = 0usize;
        for row in &status.active {
            match row.state {
                BlobStageState::Seeding => seeding_count += 1,
                BlobStageState::Queued
                | BlobStageState::Staging
                | BlobStageState::Staged
                | BlobStageState::Verifying => transferring_count += 1,
                BlobStageState::Committed | BlobStageState::Stopped | BlobStageState::Failed => {}
            }
        }
        let active_count = status.active.len();
        let truncated = active_count > MAX_BLOB_SURFACE_ENTRIES;
        let entries = status
            .active
            .iter()
            .take(MAX_BLOB_SURFACE_ENTRIES)
            .map(BlobTransferRow::from_summary)
            .collect();
        Self {
            egress_tier,
            active_count,
            seeding_count,
            transferring_count,
            truncated,
            entries,
        }
    }

    /// Returns a compact status badge label (`BLOB:2D/1S`, `BLOB:1D`, `BLOB:3S`, `BLOB:1`).
    pub fn badge_label(&self) -> Option<String> {
        if self.egress_tier == EgressTier::AirgapLocal || self.active_count == 0 {
            return None;
        }
        if self.transferring_count > 0 && self.seeding_count > 0 {
            return Some(format!(
                "BLOB:{}D/{}S",
                self.transferring_count, self.seeding_count
            ));
        }
        if self.transferring_count > 0 {
            return Some(format!("BLOB:{}D", self.transferring_count));
        }
        if self.seeding_count > 0 {
            return Some(format!("BLOB:{}S", self.seeding_count));
        }
        Some(format!("BLOB:{}", self.active_count))
    }
}

/// Headless UI intents emitted by Shared Artifacts controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobUiIntent {
    Refresh,
    StopTransfer { id: String },
    ExplainTarget { target: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_summary(
        name: &str,
        state: BlobStageState,
        bytes_done: u64,
        total_bytes: u64,
    ) -> BlobSwarmSummary {
        BlobSwarmSummary {
            name: name.to_owned(),
            root_digest: "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            mode: BlobWorkerMode::IrohPrivate,
            state,
            bytes_done,
            total_bytes,
            peers: 2,
        }
    }

    #[test]
    fn blob_surface_badges_cover_all_states() {
        let empty = BlobSurfaceView::empty(EgressTier::LanVpnMesh);
        assert_eq!(empty.badge_label(), None);

        let airgap = BlobSurfaceView::for_airgap_override();
        assert_eq!(airgap.egress_tier, EgressTier::AirgapLocal);
        assert_eq!(airgap.badge_label(), None);

        let downloading = BlobSurfaceView::from_status(
            EgressTier::InternetRelay,
            &BlobStatusResponse {
                active: vec![sample_summary("a", BlobStageState::Staging, 50, 100)],
            },
        );
        assert_eq!(downloading.badge_label().as_deref(), Some("BLOB:1D"));

        let seeding = BlobSurfaceView::from_status(
            EgressTier::LanVpnMesh,
            &BlobStatusResponse {
                active: vec![sample_summary("b", BlobStageState::Seeding, 100, 100)],
            },
        );
        assert_eq!(seeding.badge_label().as_deref(), Some("BLOB:1S"));

        let mixed = BlobSurfaceView::from_status(
            EgressTier::LanVpnMesh,
            &BlobStatusResponse {
                active: vec![
                    sample_summary("a", BlobStageState::Queued, 0, 100),
                    sample_summary("b", BlobStageState::Verifying, 90, 100),
                    sample_summary("c", BlobStageState::Seeding, 100, 100),
                ],
            },
        );
        assert_eq!(mixed.badge_label().as_deref(), Some("BLOB:2D/1S"));

        let terminal_only = BlobSurfaceView::from_status(
            EgressTier::LanVpnMesh,
            &BlobStatusResponse {
                active: vec![sample_summary("c", BlobStageState::Committed, 100, 100)],
            },
        );
        assert_eq!(terminal_only.badge_label().as_deref(), Some("BLOB:1"));
    }

    #[test]
    fn blob_progress_bps_and_can_stop_handle_edges() {
        let zero =
            BlobTransferRow::from_summary(&sample_summary("z", BlobStageState::Queued, 10, 0));
        assert_eq!(zero.progress_bps, 0);
        assert!(zero.can_stop);

        let partial =
            BlobTransferRow::from_summary(&sample_summary("p", BlobStageState::Staging, 250, 1000));
        assert_eq!(partial.progress_bps, 2500);
        assert!(partial.can_stop);

        let over =
            BlobTransferRow::from_summary(&sample_summary("o", BlobStageState::Staged, 500, 100));
        assert_eq!(over.progress_bps, 10_000);
        assert!(over.can_stop);

        let huge = BlobTransferRow::from_summary(&sample_summary(
            "h",
            BlobStageState::Verifying,
            u64::MAX / 2,
            u64::MAX,
        ));
        assert_eq!(huge.progress_bps, 4999);
        assert!(huge.can_stop);

        let committed =
            BlobTransferRow::from_summary(&sample_summary("c", BlobStageState::Committed, 0, 0));
        assert_eq!(committed.progress_bps, 10_000);
        assert!(!committed.can_stop);

        let seeding =
            BlobTransferRow::from_summary(&sample_summary("s", BlobStageState::Seeding, 0, 100));
        assert_eq!(seeding.progress_bps, 10_000);
        assert!(seeding.can_stop);

        let stopped =
            BlobTransferRow::from_summary(&sample_summary("x", BlobStageState::Stopped, 10, 100));
        assert!(!stopped.can_stop);

        let failed =
            BlobTransferRow::from_summary(&sample_summary("f", BlobStageState::Failed, 10, 100));
        assert!(!failed.can_stop);
    }

    #[test]
    fn blob_display_sanitizer_strips_controls_bidi_and_truncates_utf8() {
        let dirty = "  \u{001b}[31mmodel\u{202E}txt\u{200B}\u{3164}\u{E0001}\u{FE0F}\u{E0100}\u{0007}\u{2066}\nweights\u{007f}  ";
        assert_eq!(sanitize_blob_display(dirty, 64), "[31mmodeltxtweights");

        let multibyte = "ééééé";
        let cut = sanitize_blob_display(multibyte, 5);
        assert_eq!(cut, "éé");
        assert!(cut.len() <= 5);

        let row = BlobTransferRow::from_summary(&BlobSwarmSummary {
            name: "weights\u{202E}\u{0000}".to_owned(),
            root_digest: "abcdef0123456789ffff\u{200F}".to_owned(),
            mode: BlobWorkerMode::BtPublic,
            state: BlobStageState::Staging,
            bytes_done: 1,
            total_bytes: 4,
            peers: 3,
        });
        assert_eq!(row.name, "weights");
        assert_eq!(row.root_digest, "abcdef0123456789ffff");
        assert_eq!(row.root_short, "abcdef0123456789");

        let explain = BlobExplainView::from_response(&BlobExplainResponse {
            target: "model\u{202E}.toml".to_owned(),
            egress_tier: EgressTier::LanVpnMesh,
            allowed: false,
            reason: "blocked\u{0000} by tier".to_owned(),
            stripped_hints: 2,
        });
        assert_eq!(explain.target, "model.toml");
        assert_eq!(explain.reason, "blocked by tier");
        assert_eq!(explain.stripped_hints, 2);
    }

    #[test]
    fn blob_surface_truncates_at_max_entries() {
        let active: Vec<_> = (0..80)
            .map(|i| {
                let state = if i % 4 == 0 {
                    BlobStageState::Seeding
                } else {
                    BlobStageState::Staging
                };
                sample_summary(&format!("blob-{i}"), state, 1, 2)
            })
            .collect();
        let view =
            BlobSurfaceView::from_status(EgressTier::InternetRelay, &BlobStatusResponse { active });
        assert_eq!(view.active_count, 80);
        assert_eq!(view.seeding_count, 20);
        assert_eq!(view.transferring_count, 60);
        assert!(view.truncated);
        assert_eq!(view.entries.len(), MAX_BLOB_SURFACE_ENTRIES);
        assert_eq!(view.badge_label().as_deref(), Some("BLOB:60D/20S"));
    }

    #[test]
    fn blob_surface_view_enforces_airgap_override_in_from_status_and_badge_label() {
        let status = BlobStatusResponse {
            active: vec![sample_summary("weights", BlobStageState::Staging, 2, 4)],
        };
        let view = BlobSurfaceView::from_status(EgressTier::AirgapLocal, &status);
        assert_eq!(view.egress_tier, EgressTier::AirgapLocal);
        assert_eq!(view.active_count, 0);
        assert_eq!(view.seeding_count, 0);
        assert_eq!(view.transferring_count, 0);
        assert!(!view.truncated);
        assert!(view.entries.is_empty());
        assert_eq!(view.badge_label(), None);

        let mut active = BlobSurfaceView::from_status(EgressTier::LanVpnMesh, &status);
        assert_eq!(active.badge_label().as_deref(), Some("BLOB:1D"));
        active.egress_tier = EgressTier::AirgapLocal;
        assert_eq!(active.badge_label(), None);
    }
}
