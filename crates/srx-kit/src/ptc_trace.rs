//! Headless, `wasm32`-clean view model for Programmatic Tool Calling (`Code Mode`, `v0.2.0`).
//!
//! Drives Desktop (`MainStage`, `DiffDrawer`, `OverlayKind::ApprovalCard`, `OverlayKind::UndoToast`),
//! TUI, Web (including read-only `WEB_SHARE_READONLY_V1`), Mobile, and read-only TV `StatusBar`
//! pills (`INV-SURF-10`) from one canonical [`PtcRunRep`] projection.

use crate::secret_compat::{LinearSecretMatcher, SecretMatcher};
use crate::types::UndoToast;
use serde::{Deserialize, Serialize};
use srx_proto::{
    ActionRisk, ContentDigest, PtcRunRep, PtcScriptOutcome, SessionId, SurfaceKind, TrustRank,
    TurnRollbackHandle,
};
use std::collections::BTreeSet;

/// Maximum number of step rows retained in [`PtcTraceViewModel`].
pub const MAX_PTC_TRACE_STEPS: usize = 128;
/// Maximum preview byte length fetched lazily for one spilled `CAS` step output.
pub const MAX_PTC_SPAN_PREVIEW_BYTES: usize = 2_048;
/// Maximum byte length of sanitized display labels (tool names, paths, reasons).
pub const MAX_PTC_LABEL_BYTES: usize = 256;
/// Maximum byte length of sanitized script output or diagnostic summary preview.
pub const MAX_PTC_OUTPUT_PREVIEW_BYTES: usize = 2_048;
/// Default display duration in milliseconds for a PTC rollback `UndoToast`.
pub const DEFAULT_PTC_UNDO_TOAST_TTL_MS: u64 = 10_000;
/// Normative ASD-STE100 micro-hint shown when `Esc` hits a pending PTC approval card (`VER-SURF-27`).
pub const PTC_APPROVAL_ESC_MICRO_HINT: &str =
    "Approval pending. Press Alt+A to minimize, or choose Allow or Deny.";

/// High-level lifecycle state of a PTC execution trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PtcTraceStatus {
    Completed,
    Suspended,
    Failed,
    PolicyBlocked,
    BudgetExceeded,
    Cancelled,
}

impl PtcTraceStatus {
    /// Short uppercase status label for badges, pills, and logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Completed => "OK",
            Self::Suspended => "PAUSED",
            Self::Failed => "FAILED",
            Self::PolicyBlocked => "BLOCKED",
            Self::BudgetExceeded => "LIMIT",
            Self::Cancelled => "CANCELLED",
        }
    }
}

/// Lazy `read_cas_span` request emitted only when a user expands a spilled step row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcCasSpanRequest {
    pub exec_id: u64,
    pub slot_id: u32,
    pub offset: u64,
    pub max_bytes: u32,
}

/// One host tool call row inside a collapsible PTC execution timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcStepRow {
    pub index: u32,
    pub tool_name: String,
    pub ok: bool,
    pub byte_len: u64,
    pub trust_rank: TrustRank,
    pub spilled_slot_id: Option<u32>,
    pub expanded: bool,
    pub span_preview: Option<String>,
    pub span_truncated: bool,
}

/// Pending approval banner shown on interactive surfaces when a PTC script suspends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcApprovalBanner {
    pub checkpoint_id: [u8; 16],
    pub approval_nonce: [u8; 32],
    pub tool_name: String,
    pub server_id: Option<String>,
    pub resource_path: String,
    pub action_risk: ActionRisk,
    pub non_reversible: bool,
    pub taint_rank: TrustRank,
    pub reason: String,
    pub expires_ns: i64,
    pub esc_micro_hint: String,
    pub minimized: bool,
}

/// Reversible local-file rollback action mapped to `OverlayKind::UndoToast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcRollbackAction {
    pub exec_id: u64,
    pub session_id: SessionId,
    pub paths: Vec<String>,
    pub handle: TurnRollbackHandle,
    pub ttl_ms: u64,
    pub label: String,
}

/// Compact `StatusBar` pill safe for TV kiosks (`INV-SURF-10`) and constrained chrome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcStatusPill {
    pub status: PtcTraceStatus,
    pub completed_steps: u32,
    pub total_host_calls: u32,
    pub wall_ms: u64,
    pub taint_rank_out: TrustRank,
    pub badge_text: String,
    pub read_only_surface: bool,
}

/// Canonical headless trace projection shared across all five Sharbh UI surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcTraceViewModel {
    pub exec_id: u64,
    pub script_sha256: ContentDigest,
    pub surface: SurfaceKind,
    pub read_only_share: bool,
    pub status: PtcTraceStatus,
    pub status_pill: PtcStatusPill,
    pub steps: Vec<PtcStepRow>,
    pub taint_rank_in: TrustRank,
    pub taint_rank_out: TrustRank,
    pub vm_ops_used: u64,
    pub host_calls_used: u32,
    pub peak_heap_bytes: u64,
    pub wall_ms: u64,
    pub redacted_hits: u32,
    pub rule_id: Option<String>,
    pub rolled_back_paths: Vec<String>,
    pub output_preview: Option<String>,
    pub diagnostic_summary: Option<String>,
    pub approval_banner: Option<PtcApprovalBanner>,
    pub rollback_action: Option<PtcRollbackAction>,
}

const fn is_bidi_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn strip_ansi_osc_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut iter = input.chars().peekable();
    while let Some(ch) = iter.next() {
        if ch == '\x1b' {
            match iter.peek().copied() {
                // CSI: ESC [ params intermediates final(0x40..=0x7E)
                Some('[') => {
                    let _ = iter.next();
                    for c in iter.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... (BEL | ST)
                Some(']') => {
                    let _ = iter.next();
                    while let Some(c) = iter.next() {
                        if c == '\x07' || c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && iter.peek() == Some(&'\\') {
                            let _ = iter.next();
                            break;
                        }
                    }
                }
                // DCS / SOS / PM / APC: ESC (P | X | ^ | _) ... ST
                Some('P' | 'X' | '^' | '_') => {
                    let _ = iter.next();
                    while let Some(c) = iter.next() {
                        if c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && iter.peek() == Some(&'\\') {
                            let _ = iter.next();
                            break;
                        }
                    }
                }
                // 2-byte ESC sequence: ESC + 0x40..=0x7E
                Some(next) if ('@'..='~').contains(&next) => {
                    let _ = iter.next();
                }
                _ => {}
            }
            continue;
        }
        // 8-bit C1 CSI
        if ch == '\u{009B}' {
            for c in iter.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        // 8-bit C1 OSC
        if ch == '\u{009D}' {
            for c in iter.by_ref() {
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Redacts secrets, strips ANSI/OSC/control/bidi characters, and truncates to `max_bytes` UTF-8 boundary.
#[must_use]
pub fn sanitize_ptc_display(input: &str, max_bytes: usize) -> (String, u32) {
    let stripped = strip_ansi_osc_sequences(input);
    let mut cleaned = String::with_capacity(stripped.len().min(max_bytes));
    let mut prev_space = false;
    for ch in stripped.chars() {
        if ch == '\0' || is_bidi_or_invisible(ch) {
            continue;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        prev_space = ch == ' ';
        cleaned.push(ch);
    }
    let matcher = LinearSecretMatcher::default();
    let (redacted, hits) = matcher.redact(cleaned.trim());
    (truncate_utf8(redacted.trim(), max_bytes), hits)
}

/// Returns a short display label for a [`TrustRank`] value.
#[must_use]
pub const fn trust_rank_label(rank: TrustRank) -> &'static str {
    match rank {
        TrustRank::UntrustedExternal => "UntrustedExternal",
        TrustRank::RepoUnverified => "RepoUnverified",
        TrustRank::ToolOutput => "ToolOutput",
        TrustRank::VerifiedArtifact => "VerifiedArtifact",
        TrustRank::OperatorSigned => "OperatorSigned",
    }
}

/// Returns a short display label for an [`ActionRisk`] value.
#[must_use]
pub const fn action_risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::ReadOnly => "ReadOnly",
        ActionRisk::LocalReversible => "LocalReversible",
        ActionRisk::LocalStateWrite => "LocalStateWrite",
        ActionRisk::NetworkRead => "NetworkRead",
        ActionRisk::ExternalMutation => "ExternalMutation",
        ActionRisk::DestructiveOrPrivilege => "DestructiveOrPrivilege",
    }
}

fn outcome_status(outcome: &PtcScriptOutcome) -> PtcTraceStatus {
    match outcome {
        PtcScriptOutcome::Completed { .. } => PtcTraceStatus::Completed,
        PtcScriptOutcome::Suspended { .. } => PtcTraceStatus::Suspended,
        PtcScriptOutcome::Failed { .. } => PtcTraceStatus::Failed,
        PtcScriptOutcome::PolicyBlocked { .. } => PtcTraceStatus::PolicyBlocked,
        PtcScriptOutcome::BudgetExceeded { .. } => PtcTraceStatus::BudgetExceeded,
        PtcScriptOutcome::Cancelled { .. } => PtcTraceStatus::Cancelled,
    }
}

fn format_status_pill_badge(
    status: PtcTraceStatus,
    completed_steps: u32,
    is_tv: bool,
    read_only_share: bool,
) -> String {
    if is_tv {
        return match status {
            PtcTraceStatus::Suspended => "PTC PAUSED · Read-only TV".to_owned(),
            _ => format!(
                "PTC {} · {} calls · Read-only TV",
                status.label(),
                completed_steps
            ),
        };
    }
    if read_only_share {
        return format!(
            "PTC {} · {} calls · Read-only share",
            status.label(),
            completed_steps
        );
    }
    format!("PTC {} · {} calls", status.label(), completed_steps)
}

fn sanitize_dedup_paths(raw_paths: impl Iterator<Item = String>, hits: &mut u32) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in raw_paths {
        let (clean, h) = sanitize_ptc_display(&raw, MAX_PTC_LABEL_BYTES);
        *hits = hits.saturating_add(h);
        if !clean.is_empty() && seen.insert(clean.clone()) {
            out.push(clean);
        }
    }
    out
}

impl PtcTraceViewModel {
    /// Projects a [`PtcRunRep`] onto a surface-safe view model.
    ///
    /// Enforces `INV-SURF-10` on [`SurfaceKind::TvKiosk`] (pill only, zero steps/banners/rollback)
    /// and read-only guarantees for `WEB_SHARE_READONLY_V1` (`read_only_share == true`).
    #[must_use]
    pub fn from_run_rep(rep: &PtcRunRep, surface: SurfaceKind, read_only_share: bool) -> Self {
        let trace = &rep.trace;
        let status = outcome_status(&rep.outcome);
        let is_tv = matches!(surface, SurfaceKind::TvKiosk);
        let completed_steps = u32::try_from(trace.completed_calls.len()).unwrap_or(u32::MAX);
        let read_only_surface = is_tv || read_only_share;

        let badge_text = format_status_pill_badge(status, completed_steps, is_tv, read_only_share);
        let status_pill = PtcStatusPill {
            status,
            completed_steps,
            total_host_calls: trace.host_calls_used,
            wall_ms: trace.wall_ms,
            taint_rank_out: trace.taint_rank_out,
            badge_text,
            read_only_surface,
        };

        if is_tv {
            return Self {
                exec_id: trace.exec_id,
                script_sha256: trace.script_sha256,
                surface,
                read_only_share: true,
                status,
                status_pill,
                steps: Vec::new(),
                taint_rank_in: trace.taint_rank_in,
                taint_rank_out: trace.taint_rank_out,
                vm_ops_used: trace.vm_ops_used,
                host_calls_used: trace.host_calls_used,
                peak_heap_bytes: trace.peak_heap_bytes,
                wall_ms: trace.wall_ms,
                redacted_hits: trace.redacted_hits,
                rule_id: None,
                rolled_back_paths: Vec::new(),
                output_preview: None,
                diagnostic_summary: None,
                approval_banner: None,
                rollback_action: None,
            };
        }

        let mut redacted_hits = trace.redacted_hits;
        let steps = trace
            .completed_calls
            .iter()
            .take(MAX_PTC_TRACE_STEPS)
            .map(|call| {
                let (tool_name, h) = sanitize_ptc_display(&call.tool_name, MAX_PTC_LABEL_BYTES);
                redacted_hits = redacted_hits.saturating_add(h);
                PtcStepRow {
                    index: call.index,
                    tool_name,
                    ok: call.ok,
                    byte_len: call.byte_len,
                    trust_rank: call.trust_rank,
                    spilled_slot_id: None,
                    expanded: false,
                    span_preview: None,
                    span_truncated: false,
                }
            })
            .collect();

        let rule_id = trace.rule_id.as_deref().and_then(|raw| {
            let (clean, h) = sanitize_ptc_display(raw, MAX_PTC_LABEL_BYTES);
            redacted_hits = redacted_hits.saturating_add(h);
            (!clean.is_empty()).then_some(clean)
        });

        let rolled_back_paths =
            sanitize_dedup_paths(trace.rolled_back_paths.iter().cloned(), &mut redacted_hits);

        let (output_preview, diagnostic_summary) = match &rep.outcome {
            PtcScriptOutcome::Completed { output_json } => {
                let lossy = String::from_utf8_lossy(output_json);
                let (clean, h) = sanitize_ptc_display(&lossy, MAX_PTC_OUTPUT_PREVIEW_BYTES);
                redacted_hits = redacted_hits.saturating_add(h);
                ((!clean.is_empty()).then_some(clean), None)
            }
            PtcScriptOutcome::Failed { diagnostic }
            | PtcScriptOutcome::PolicyBlocked { diagnostic } => {
                let raw = format!("{}: {}", diagnostic.code.as_str(), diagnostic.message);
                let (clean, h) = sanitize_ptc_display(&raw, MAX_PTC_OUTPUT_PREVIEW_BYTES);
                redacted_hits = redacted_hits.saturating_add(h);
                (None, (!clean.is_empty()).then_some(clean))
            }
            PtcScriptOutcome::BudgetExceeded { kind } => {
                let raw = format!("Budget exceeded: {kind}");
                let (clean, h) = sanitize_ptc_display(&raw, MAX_PTC_OUTPUT_PREVIEW_BYTES);
                redacted_hits = redacted_hits.saturating_add(h);
                (None, (!clean.is_empty()).then_some(clean))
            }
            PtcScriptOutcome::Cancelled { reason } => {
                let raw = format!("Cancelled: {reason}");
                let (clean, h) = sanitize_ptc_display(&raw, MAX_PTC_OUTPUT_PREVIEW_BYTES);
                redacted_hits = redacted_hits.saturating_add(h);
                (None, (!clean.is_empty()).then_some(clean))
            }
            PtcScriptOutcome::Suspended { .. } => (None, None),
        };

        let approval_banner = if read_only_share {
            None
        } else if let PtcScriptOutcome::Suspended {
            checkpoint_id,
            approval_nonce,
            tool_name,
            server_id,
            resource_path,
            action_risk,
            non_reversible,
            reason,
            expires_ns,
        } = &rep.outcome
        {
            let (clean_tool, h1) = sanitize_ptc_display(tool_name, MAX_PTC_LABEL_BYTES);
            let clean_server = server_id.as_deref().and_then(|s| {
                let (cs, h) = sanitize_ptc_display(s, MAX_PTC_LABEL_BYTES);
                redacted_hits = redacted_hits.saturating_add(h);
                (!cs.is_empty()).then_some(cs)
            });
            let (clean_path, h2) = sanitize_ptc_display(resource_path, MAX_PTC_LABEL_BYTES);
            let (clean_reason, h3) = sanitize_ptc_display(reason, MAX_PTC_OUTPUT_PREVIEW_BYTES);
            redacted_hits = redacted_hits
                .saturating_add(h1)
                .saturating_add(h2)
                .saturating_add(h3);
            Some(PtcApprovalBanner {
                checkpoint_id: *checkpoint_id,
                approval_nonce: *approval_nonce,
                tool_name: clean_tool,
                server_id: clean_server,
                resource_path: clean_path,
                action_risk: *action_risk,
                non_reversible: *non_reversible,
                taint_rank: trace.taint_rank_out,
                reason: clean_reason,
                expires_ns: *expires_ns,
                esc_micro_hint: PTC_APPROVAL_ESC_MICRO_HINT.to_owned(),
                minimized: false,
            })
        } else {
            None
        };

        let rollback_action = if read_only_share {
            None
        } else if let Some(handle) = trace.rollback_handle.as_ref() {
            if handle.entries.is_empty() {
                None
            } else {
                let paths = sanitize_dedup_paths(
                    handle.entries.iter().map(|e| e.rel_path.clone()),
                    &mut redacted_hits,
                );
                let count = paths.len();
                let label = if count == 1 {
                    "Undo 1 changed file".to_owned()
                } else {
                    format!("Undo {count} changed files")
                };
                Some(PtcRollbackAction {
                    exec_id: handle.exec_id,
                    session_id: handle.session_id,
                    paths,
                    handle: handle.clone(),
                    ttl_ms: DEFAULT_PTC_UNDO_TOAST_TTL_MS,
                    label,
                })
            }
        } else {
            None
        };

        Self {
            exec_id: trace.exec_id,
            script_sha256: trace.script_sha256,
            surface,
            read_only_share,
            status,
            status_pill,
            steps,
            taint_rank_in: trace.taint_rank_in,
            taint_rank_out: trace.taint_rank_out,
            vm_ops_used: trace.vm_ops_used,
            host_calls_used: trace.host_calls_used,
            peak_heap_bytes: trace.peak_heap_bytes,
            wall_ms: trace.wall_ms,
            redacted_hits,
            rule_id,
            rolled_back_paths,
            output_preview,
            diagnostic_summary,
            approval_banner,
            rollback_action,
        }
    }

    /// Returns `true` when this view model targets a read-only TV kiosk (`INV-SURF-10`).
    #[must_use]
    pub const fn is_tv_readonly(&self) -> bool {
        matches!(self.surface, SurfaceKind::TvKiosk)
    }

    /// Returns `true` when this surface may present actionable approval controls.
    #[must_use]
    pub const fn can_approve(&self) -> bool {
        self.approval_banner.is_some() && !self.read_only_share && !self.is_tv_readonly()
    }

    /// Returns `true` when this surface may present a local-file rollback control.
    #[must_use]
    pub const fn can_rollback(&self) -> bool {
        self.rollback_action.is_some() && !self.read_only_share && !self.is_tv_readonly()
    }

    /// Builds a `CMD_PTC_RESUME` request when this surface can approve the pending checkpoint.
    #[must_use]
    pub fn build_resume_request(
        &self,
        session_id: SessionId,
        approved: bool,
    ) -> Option<srx_proto::PtcResumeReq> {
        if !self.can_approve() || session_id.0 == [0u8; 16] {
            return None;
        }
        let banner = self.approval_banner.as_ref()?;
        Some(srx_proto::PtcResumeReq {
            checkpoint_id: banner.checkpoint_id,
            session_id,
            approval_nonce: banner.approval_nonce,
            approved,
            approval_receipt: None,
            declassification: None,
        })
    }

    /// Builds a `CMD_PTC_ROLLBACK` request when this surface can undo local file writes.
    #[must_use]
    pub fn build_rollback_request(&self) -> Option<srx_proto::PtcRollbackReq> {
        if !self.can_rollback() {
            return None;
        }
        let action = self.rollback_action.as_ref()?;
        Some(srx_proto::PtcRollbackReq {
            handle: action.handle.clone(),
        })
    }

    /// Builds a `CMD_PTC_READ_SPAN` request for a spilled step row (disabled on `TvKiosk`).
    #[must_use]
    pub fn build_read_span_request(
        &self,
        session_id: SessionId,
        step_index: u32,
    ) -> Option<srx_proto::PtcReadSpanReq> {
        if self.is_tv_readonly() || session_id.0 == [0u8; 16] {
            return None;
        }
        let step = self.steps.iter().find(|s| s.index == step_index)?;
        let slot_id = step.spilled_slot_id?;
        Some(srx_proto::PtcReadSpanReq {
            session_id,
            exec_id: self.exec_id,
            slot_id,
            offset: 0,
            max_bytes: MAX_PTC_SPAN_PREVIEW_BYTES as u32,
        })
    }

    /// Associates a spilled `CAS` slot identifier with a step row (no-op on `TvKiosk`).
    pub fn attach_spilled_slot(&mut self, step_index: u32, slot_id: u32) {
        if self.is_tv_readonly() {
            return;
        }
        if let Some(step) = self.steps.iter_mut().find(|s| s.index == step_index) {
            step.spilled_slot_id = Some(slot_id);
        }
    }

    /// Toggles expansion for `step_index`, returning a lazy `read_cas_span` request when needed.
    pub fn toggle_step_expanded(&mut self, step_index: u32) -> Option<PtcCasSpanRequest> {
        if self.is_tv_readonly() {
            return None;
        }
        let step = self.steps.iter_mut().find(|s| s.index == step_index)?;
        step.expanded = !step.expanded;
        if step.expanded && step.span_preview.is_none() {
            let slot_id = step.spilled_slot_id?;
            return Some(PtcCasSpanRequest {
                exec_id: self.exec_id,
                slot_id,
                offset: 0,
                max_bytes: u32::try_from(MAX_PTC_SPAN_PREVIEW_BYTES).unwrap_or(u32::MAX),
            });
        }
        None
    }

    /// Stores a scrubbed, truncated `read_cas_span` chunk for steps bound to `slot_id`.
    pub fn apply_cas_span(&mut self, slot_id: u32, raw_text: &str, truncated: bool) {
        if self.is_tv_readonly() {
            return;
        }
        let (clean, hits) = sanitize_ptc_display(raw_text, MAX_PTC_SPAN_PREVIEW_BYTES);
        let was_clipped = truncated || raw_text.len() > MAX_PTC_SPAN_PREVIEW_BYTES;
        let mut applied = false;
        for step in &mut self.steps {
            if step.spilled_slot_id == Some(slot_id) {
                step.span_preview = Some(clean.clone());
                step.span_truncated = was_clipped;
                applied = true;
            }
        }
        if applied {
            self.redacted_hits = self.redacted_hits.saturating_add(hits);
        }
    }

    /// Minimizes the pending approval banner (`Alt+A`) without dismissing or denying it.
    pub fn minimize_approval(&mut self) {
        if let Some(banner) = self.approval_banner.as_mut() {
            banner.minimized = true;
        }
    }

    /// Restores a minimized approval banner back to expanded view.
    pub fn expand_approval(&mut self) {
        if let Some(banner) = self.approval_banner.as_mut() {
            banner.minimized = false;
        }
    }

    /// Converts an active [`PtcRollbackAction`] into a headless [`UndoToast`].
    #[must_use]
    pub fn to_undo_toast(&self) -> Option<UndoToast> {
        let action = self.rollback_action.as_ref()?;
        if !self.can_rollback() {
            return None;
        }
        let mut toast_id = [0u8; 16];
        let exec_bytes = action.exec_id.to_le_bytes();
        toast_id[..8].copy_from_slice(&exec_bytes);
        toast_id[8..16].copy_from_slice(&self.script_sha256.0[..8]);
        Some(UndoToast {
            toast_id,
            ttl_ms: action.ttl_ms,
            checkpoint_ref: self.script_sha256,
            paused: false,
            remaining_ms: action.ttl_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::{
        PtcCallSummary, PtcDiagCode, PtcDiagnostic, PtcExecutionTrace, PtcPreimageEntry,
    };

    fn sample_digest() -> ContentDigest {
        ContentDigest([0x42; 32])
    }

    fn sample_trace(with_rollback: bool) -> PtcExecutionTrace {
        let rollback_handle = with_rollback.then(|| TurnRollbackHandle {
            exec_id: 7,
            session_id: SessionId([0x11; 16]),
            entries: vec![
                PtcPreimageEntry {
                    rel_path: "src/lib.rs".to_owned(),
                    pre_digest: Some(ContentDigest([0x01; 32])),
                    post_digest: Some(ContentDigest([0x02; 32])),
                },
                PtcPreimageEntry {
                    rel_path: "src/main.rs".to_owned(),
                    pre_digest: None,
                    post_digest: Some(ContentDigest([0x03; 32])),
                },
            ],
        });
        PtcExecutionTrace {
            exec_id: 7,
            script_sha256: sample_digest(),
            vm_ops_used: 420,
            host_calls_used: 2,
            peak_heap_bytes: 8_192,
            wall_ms: 15,
            taint_rank_in: TrustRank::VerifiedArtifact,
            taint_rank_out: TrustRank::ToolOutput,
            rule_id: Some("ptc-allow".to_owned()),
            redacted_hits: 0,
            completed_calls: vec![
                PtcCallSummary {
                    index: 0,
                    tool_name: "read_file".to_owned(),
                    ok: true,
                    byte_len: 4_096,
                    trust_rank: TrustRank::ToolOutput,
                },
                PtcCallSummary {
                    index: 1,
                    tool_name: "write_file".to_owned(),
                    ok: true,
                    byte_len: 128,
                    trust_rank: TrustRank::ToolOutput,
                },
            ],
            rolled_back_paths: Vec::new(),
            rollback_handle,
        }
    }

    fn sample_suspended_rep() -> PtcRunRep {
        PtcRunRep {
            outcome: PtcScriptOutcome::Suspended {
                checkpoint_id: [0xAA; 16],
                approval_nonce: [0xBB; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("external-api".to_owned()),
                resource_path: "https://example.test/deploy".to_owned(),
                action_risk: ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Token sk-ant-secretvalue123456789012345\u{202E}blocked".to_owned(),
                expires_ns: 999_000,
            },
            log_utf8: Vec::new(),
            trace: sample_trace(false),
        }
    }

    #[test]
    fn projects_all_five_surfaces_and_enforces_tv_and_share_readonly() {
        let suspended = sample_suspended_rep();

        for surface in [
            SurfaceKind::DesktopGui,
            SurfaceKind::Tui,
            SurfaceKind::Web,
            SurfaceKind::Mobile,
        ] {
            let vm = PtcTraceViewModel::from_run_rep(&suspended, surface, false);
            assert!(vm.can_approve());
            assert!(!vm.is_tv_readonly());
            assert!(!vm.status_pill.read_only_surface);
            assert_eq!(vm.steps.len(), 2);
            let banner = match vm.approval_banner.as_ref() {
                Some(b) => b,
                None => panic!("expected approval banner on {surface:?}"),
            };
            assert!(banner.non_reversible);
            assert_eq!(banner.esc_micro_hint, PTC_APPROVAL_ESC_MICRO_HINT);
            assert!(!banner.reason.contains("sk-ant-secretvalue"));
            assert!(!banner.reason.contains('\u{202E}'));
            assert!(vm.redacted_hits >= 1);
        }

        let share = PtcTraceViewModel::from_run_rep(&suspended, SurfaceKind::Web, true);
        assert!(!share.can_approve());
        assert!(!share.can_rollback());
        assert!(share.approval_banner.is_none());
        assert!(share.rollback_action.is_none());
        assert!(share.status_pill.read_only_surface);
        assert_eq!(share.steps.len(), 2);
        assert!(share.status_pill.badge_text.contains("Read-only share"));

        let tv = PtcTraceViewModel::from_run_rep(&suspended, SurfaceKind::TvKiosk, false);
        assert!(tv.is_tv_readonly());
        assert!(!tv.can_approve());
        assert!(!tv.can_rollback());
        assert!(tv.approval_banner.is_none());
        assert!(tv.rollback_action.is_none());
        assert!(tv.steps.is_empty());
        assert!(tv.output_preview.is_none());
        assert!(tv.diagnostic_summary.is_none());
        assert!(tv.status_pill.read_only_surface);
        assert_eq!(tv.status_pill.badge_text, "PTC PAUSED · Read-only TV");
    }

    #[test]
    fn lazy_cas_span_loads_on_expand_scrubs_secrets_and_truncates() {
        let rep = PtcRunRep {
            outcome: PtcScriptOutcome::Completed {
                output_json: br#"{"token":"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"}"#.to_vec(),
            },
            log_utf8: Vec::new(),
            trace: sample_trace(true),
        };
        let mut vm = PtcTraceViewModel::from_run_rep(&rep, SurfaceKind::DesktopGui, false);
        let out = vm.output_preview.as_deref().unwrap_or("");
        assert!(!out.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        assert!(vm.can_rollback());
        let toast = match vm.to_undo_toast() {
            Some(t) => t,
            None => panic!("expected undo toast"),
        };
        assert_eq!(toast.checkpoint_ref, sample_digest());
        assert_eq!(toast.ttl_ms, DEFAULT_PTC_UNDO_TOAST_TTL_MS);

        vm.attach_spilled_slot(0, 9);
        let req = match vm.toggle_step_expanded(0) {
            Some(r) => r,
            None => panic!("expected lazy cas span request"),
        };
        assert_eq!(
            req,
            PtcCasSpanRequest {
                exec_id: 7,
                slot_id: 9,
                offset: 0,
                max_bytes: MAX_PTC_SPAN_PREVIEW_BYTES as u32,
            }
        );

        let long_secret = format!(
            "ok ghp_123456789012345678901234567890123456 {}",
            "a".repeat(MAX_PTC_SPAN_PREVIEW_BYTES + 200)
        );
        vm.apply_cas_span(9, &long_secret, false);
        let step0 = &vm.steps[0];
        assert!(step0.expanded);
        assert!(step0.span_truncated);
        let preview = step0.span_preview.as_deref().unwrap_or("");
        assert!(preview.len() <= MAX_PTC_SPAN_PREVIEW_BYTES);
        assert!(!preview.contains("ghp_123456789012345678901234567890123456"));

        // Second collapse/expand does not re-fetch already cached preview.
        assert!(vm.toggle_step_expanded(0).is_none());
        assert!(vm.toggle_step_expanded(0).is_none());
    }

    #[test]
    fn diagnostic_summary_scrubs_secrets_and_minimize_preserves_approval() {
        let rep = PtcRunRep {
            outcome: PtcScriptOutcome::PolicyBlocked {
                diagnostic: PtcDiagnostic {
                    code: PtcDiagCode::E009PolicyBlocked,
                    line: 3,
                    col: 5,
                    span_len: 10,
                    message: "blocked token sk-proj-ABCDEF12345678901234567890".to_owned(),
                    fix_hint: "remove secret".to_owned(),
                    batch_errors: Vec::new(),
                    completed_calls: Vec::new(),
                    retryable: false,
                },
            },
            log_utf8: Vec::new(),
            trace: sample_trace(false),
        };
        let vm = PtcTraceViewModel::from_run_rep(&rep, SurfaceKind::Tui, false);
        let summary = vm.diagnostic_summary.as_deref().unwrap_or("");
        assert!(summary.contains("PTC_E009_POLICY_BLOCKED"));
        assert!(!summary.contains("sk-proj-ABCDEF12345678901234567890"));

        let mut suspended =
            PtcTraceViewModel::from_run_rep(&sample_suspended_rep(), SurfaceKind::Tui, false);
        suspended.minimize_approval();
        assert!(suspended.can_approve());
        assert!(
            suspended
                .approval_banner
                .as_ref()
                .is_some_and(|b| b.minimized)
        );
        suspended.expand_approval();
        assert!(
            suspended
                .approval_banner
                .as_ref()
                .is_some_and(|b| !b.minimized)
        );
    }

    #[cfg(feature = "editor")]
    #[test]
    fn approval_hint_matches_overlay_and_escape_is_blocked() {
        assert_eq!(
            PTC_APPROVAL_ESC_MICRO_HINT,
            crate::overlay::APPROVAL_ESC_MICRO_HINT
        );
        assert!(crate::overlay::OverlayKind::ApprovalCard.ignores_escape());
        assert!(crate::overlay::OverlayKind::UndoToast.ignores_escape());
    }

    #[test]
    fn sanitizes_ansi_csi_osc52_bidi_and_secrets_across_trace_fields() {
        let mut trace = sample_trace(false);
        trace.completed_calls[0].tool_name =
            "read\x1b[31m\x1b]52;c;c2VjcmV0\x07\u{202E}_file".to_owned();
        let completed = PtcRunRep {
            outcome: PtcScriptOutcome::Completed {
                output_json:
                    "{\"msg\":\"\x1b]52;c;c2VjcmV0\x07\x1b[32msk-ant-secretvalue123456789012345\u{202E} ok\"}"
                        .as_bytes()
                        .to_vec(),
            },
            log_utf8: Vec::new(),
            trace: trace.clone(),
        };
        let vm = PtcTraceViewModel::from_run_rep(&completed, SurfaceKind::Tui, false);
        assert_eq!(vm.steps[0].tool_name, "read_file");
        let out = vm.output_preview.as_deref().unwrap_or("");
        assert!(!out.contains("52;c;c2VjcmV0"));
        assert!(!out.contains("[32m"));
        assert!(!out.contains("sk-ant-secretvalue"));
        assert!(!out.contains('\u{202E}'));
        assert!(out.contains("ok"));

        let mut suspended = sample_suspended_rep();
        if let PtcScriptOutcome::Suspended { reason, .. } = &mut suspended.outcome {
            *reason =
                "\x1b]52;c;c2VjcmV0\x07\x1b[31mghp_abcdefghijklmnopqrstuvwxyz1234567890\u{202E} wait"
                    .to_owned();
        }
        let sus_vm = PtcTraceViewModel::from_run_rep(&suspended, SurfaceKind::DesktopGui, false);
        let banner = match sus_vm.approval_banner.as_ref() {
            Some(b) => b,
            None => panic!("expected approval banner"),
        };
        assert!(!banner.reason.contains("52;c;c2VjcmV0"));
        assert!(!banner.reason.contains("[31m"));
        assert!(!banner.reason.contains("ghp_abcdefghijklmnopqrstuvwxyz"));
        assert!(!banner.reason.contains('\u{202E}'));
        assert!(banner.reason.contains("wait"));

        let tv_vm = PtcTraceViewModel::from_run_rep(&suspended, SurfaceKind::TvKiosk, false);
        assert!(tv_vm.is_tv_readonly());
        assert!(tv_vm.steps.is_empty());
        assert!(tv_vm.approval_banner.is_none());
    }

    #[test]
    fn action_request_builders_honor_interactive_share_and_tv_guards() {
        let sid = SessionId([0x77; 16]);
        let suspended = sample_suspended_rep();
        let completed = PtcRunRep {
            outcome: PtcScriptOutcome::Completed {
                output_json: br#"{"ok":true}"#.to_vec(),
            },
            log_utf8: Vec::new(),
            trace: sample_trace(true),
        };

        for surface in [
            SurfaceKind::DesktopGui,
            SurfaceKind::Tui,
            SurfaceKind::Web,
            SurfaceKind::Mobile,
        ] {
            let sus_vm = PtcTraceViewModel::from_run_rep(&suspended, surface, false);
            assert!(sus_vm.build_resume_request(sid, true).is_some());
            assert!(
                sus_vm
                    .build_resume_request(SessionId([0; 16]), true)
                    .is_none()
            );

            let mut ok_vm = PtcTraceViewModel::from_run_rep(&completed, surface, false);
            assert!(ok_vm.build_rollback_request().is_some());
            assert!(ok_vm.build_read_span_request(sid, 0).is_none());
            ok_vm.attach_spilled_slot(0, 12);
            let span_req = match ok_vm.build_read_span_request(sid, 0) {
                Some(r) => r,
                None => panic!("expected read span request on {surface:?}"),
            };
            assert_eq!(span_req.slot_id, 12);
            assert_eq!(span_req.session_id, sid);
        }

        let share = PtcTraceViewModel::from_run_rep(&suspended, SurfaceKind::Web, true);
        assert!(share.build_resume_request(sid, true).is_none());
        let share_ok = PtcTraceViewModel::from_run_rep(&completed, SurfaceKind::Web, true);
        assert!(share_ok.build_rollback_request().is_none());

        let mut tv = PtcTraceViewModel::from_run_rep(&suspended, SurfaceKind::TvKiosk, false);
        assert!(tv.build_resume_request(sid, true).is_none());
        assert!(tv.build_rollback_request().is_none());
        tv.attach_spilled_slot(0, 12);
        assert!(tv.build_read_span_request(sid, 0).is_none());
    }
}
