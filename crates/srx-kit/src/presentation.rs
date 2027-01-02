//! Data-only typed presentations, whole-agent inspector view model, and `TurnCondition`
//! restart projection (`design/grounding.md`, `INV-SURF-02`, `INV-SURF-10`, `K-INV-12`).

use crate::grounding::truncate_utf8_bytes;
use crate::ref_uri::{SrxRefUri, SrxRefUriError};
use crate::secret_compat::{
    LinearSecretMatcher, is_bidi_or_invisible_control, scrub_ui_text_csi_safe,
};
use serde::{Deserialize, Serialize};
use srx_proto::{
    AgentInspectorSnapshot, ContentDigest, MAX_INSPECTOR_EDGES, MAX_INSPECTOR_FILES,
    MAX_PRESENTATION_SPAN_BYTES, PresentationSpan, RestartOption, SurfaceKind, TrustRank,
    TurnConditionDto, TurnConditionKind, TurnConditionState,
};
use thiserror::Error;

/// Validation errors for data-only [`PresentationSpan`] values (`INV-SURF-02`).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PresentationError {
    #[error("presentation span exceeds {limit} bytes")]
    TooLarge { limit: usize },
    #[error("presentation span contains a forbidden control or invisible character: {field}")]
    ForbiddenCharacter { field: &'static str },
    #[error("presentation span field `{field}` must not be empty")]
    EmptyField { field: &'static str },
    #[error("invalid internal jump URI derived from presentation span: {0}")]
    InvalidRefUri(#[from] SrxRefUriError),
}

fn check_clean_field(raw: &str, field: &'static str) -> Result<(), PresentationError> {
    if raw.is_empty() {
        return Err(PresentationError::EmptyField { field });
    }
    if raw
        .chars()
        .any(|ch| ch.is_control() || is_bidi_or_invisible_control(ch))
    {
        return Err(PresentationError::ForbiddenCharacter { field });
    }
    Ok(())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validates a [`PresentationSpan`] against size, Unicode hygiene, and `srx-ref://` rules
/// (`INV-SURF-02`).
pub fn validate_presentation_span(span: &PresentationSpan) -> Result<(), PresentationError> {
    let encoded_len = match span {
        PresentationSpan::FileSpan {
            worktree_id,
            rel_path,
            line,
            col,
        } => {
            check_clean_field(worktree_id, "worktree_id")?;
            check_clean_field(rel_path, "rel_path")?;
            let uri = format_file_span_uri(worktree_id, rel_path, *line, *col);
            SrxRefUri::parse(&uri)?;
            worktree_id
                .len()
                .saturating_add(rel_path.len())
                .saturating_add(16)
        }
        PresentationSpan::SymbolRef {
            lang,
            qualified_name,
        } => {
            check_clean_field(lang, "lang")?;
            check_clean_field(qualified_name, "qualified_name")?;
            lang.len().saturating_add(qualified_name.len())
        }
        PresentationSpan::CasDigest { .. } => 64,
        PresentationSpan::AgentId { .. } => 32,
        PresentationSpan::ToolCallId { call_id, .. } => {
            check_clean_field(call_id, "call_id")?;
            call_id.len().saturating_add(32)
        }
        PresentationSpan::PolicyReceipt { .. } => 32,
    };
    if encoded_len > MAX_PRESENTATION_SPAN_BYTES {
        return Err(PresentationError::TooLarge {
            limit: MAX_PRESENTATION_SPAN_BYTES,
        });
    }
    Ok(())
}

fn format_file_span_uri(
    worktree_id: &str,
    rel_path: &str,
    line: Option<u32>,
    col: Option<u32>,
) -> String {
    match (line, col) {
        (Some(l), Some(c)) => format!("srx-ref://file/{worktree_id}/{rel_path}:{l}:{c}"),
        (Some(l), None) => format!("srx-ref://file/{worktree_id}/{rel_path}:{l}"),
        (None, _) => format!("srx-ref://file/{worktree_id}/{rel_path}"),
    }
}

/// Converts navigable [`PresentationSpan`] variants into validated [`SrxRefUri`] jump targets.
///
/// Returns `Ok(None)` for non-jump inspector variants (`SymbolRef`, `CasDigest`, `ToolCallId`,
/// `PolicyReceipt`).
pub fn presentation_to_ref_uri(
    span: &PresentationSpan,
) -> Result<Option<SrxRefUri>, PresentationError> {
    validate_presentation_span(span)?;
    match span {
        PresentationSpan::FileSpan {
            worktree_id,
            rel_path,
            line,
            col,
        } => {
            let uri = format_file_span_uri(worktree_id, rel_path, *line, *col);
            Ok(Some(SrxRefUri::parse(&uri)?))
        }
        PresentationSpan::AgentId { session_id } => {
            let hex = encode_hex_lower(&session_id.0);
            let uri = format!("srx-ref://thread/{hex}");
            Ok(Some(SrxRefUri::parse(&uri)?))
        }
        PresentationSpan::SymbolRef { .. }
        | PresentationSpan::CasDigest { .. }
        | PresentationSpan::ToolCallId { .. }
        | PresentationSpan::PolicyReceipt { .. } => Ok(None),
    }
}

fn trust_rank_label(rank: TrustRank) -> &'static str {
    match rank {
        TrustRank::UntrustedExternal => "untrusted_external",
        TrustRank::RepoUnverified => "repo_unverified",
        TrustRank::ToolOutput => "tool_output",
        TrustRank::VerifiedArtifact => "verified_artifact",
        TrustRank::OperatorSigned => "operator_signed",
    }
}

fn scrub_bounded(matcher: &LinearSecretMatcher, raw: &str, max_bytes: usize) -> String {
    let scrubbed = scrub_ui_text_csi_safe(matcher, raw);
    truncate_utf8_bytes(&scrubbed, max_bytes).to_owned()
}

/// Headless view model for one read-only wait-graph edge in [`AgentInspectorViewModel`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectorEdgeRow {
    pub from_session_hex: String,
    pub to_session_hex: String,
    pub relation: String,
}

/// Headless, `wasm32`-clean view model for `CMD_AGENT_INSPECT` (`0x0385`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInspectorViewModel {
    pub session_hex: String,
    pub role: String,
    pub policy_ceiling: String,
    pub trust_rank_label: &'static str,
    pub active_leases: Vec<String>,
    pub pending_approvals: u32,
    pub wait_edges: Vec<InspectorEdgeRow>,
    pub touched_files: Vec<(String, ContentDigest)>,
    pub pinned_tools_digest: ContentDigest,
    pub read_only: bool,
}

impl AgentInspectorViewModel {
    /// Projects a daemon [`AgentInspectorSnapshot`] for `surface`, enforcing `INV-SURF-10`
    /// and `K-INV-12` scrubbing across all text fields.
    #[must_use]
    pub fn from_snapshot(snapshot: &AgentInspectorSnapshot, surface: SurfaceKind) -> Self {
        let matcher = LinearSecretMatcher::new();
        let active_leases = snapshot
            .active_leases
            .iter()
            .take(MAX_INSPECTOR_EDGES)
            .map(|l| scrub_bounded(&matcher, l, 128))
            .collect();
        let wait_edges = snapshot
            .wait_edges
            .iter()
            .take(MAX_INSPECTOR_EDGES)
            .map(|e| InspectorEdgeRow {
                from_session_hex: encode_hex_lower(&e.from_session.0),
                to_session_hex: encode_hex_lower(&e.to_session.0),
                relation: scrub_bounded(&matcher, &e.relation, 64),
            })
            .collect();
        let touched_files = snapshot
            .touched_files
            .iter()
            .take(MAX_INSPECTOR_FILES)
            .map(|(p, d)| (scrub_bounded(&matcher, p, 256), *d))
            .collect();
        Self {
            session_hex: encode_hex_lower(&snapshot.session_id.0),
            role: scrub_bounded(&matcher, &snapshot.role, 128),
            policy_ceiling: scrub_bounded(&matcher, &snapshot.policy_ceiling, 128),
            trust_rank_label: trust_rank_label(snapshot.trust_rank),
            active_leases,
            pending_approvals: snapshot.pending_approvals,
            wait_edges,
            touched_files,
            pinned_tools_digest: snapshot.pinned_tools_digest,
            read_only: matches!(surface, SurfaceKind::TvKiosk),
        }
    }
}

/// Headless, `wasm32`-clean view model for one `TurnCondition` and its allowed restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnConditionViewModel {
    pub condition_id_hex: String,
    pub session_hex: String,
    pub turn_seq: u64,
    pub kind: TurnConditionKind,
    pub detail_redacted: String,
    pub state: TurnConditionState,
    pub available_restarts: Vec<RestartOption>,
    pub chosen_restart: Option<RestartOption>,
    pub read_only: bool,
}

impl TurnConditionViewModel {
    /// Projects a [`TurnConditionDto`] for `surface`.
    ///
    /// Double-enforces `PolicyBlocked` non-bypass by intersecting the DTO mask with
    /// [`TurnConditionKind::allowed_restarts_mask`], empties interactive restarts on read-only
    /// `--kiosk-tv` (`INV-SURF-10`), and scrubs `detail_redacted` (`K-INV-12`).
    #[must_use]
    pub fn from_dto(dto: &TurnConditionDto, surface: SurfaceKind) -> Self {
        let matcher = LinearSecretMatcher::new();
        let read_only = matches!(surface, SurfaceKind::TvKiosk);
        let safe_mask = dto.allowed_restarts_mask & dto.kind.allowed_restarts_mask();
        let available_restarts = if read_only || dto.state != TurnConditionState::Waiting {
            Vec::new()
        } else {
            RestartOption::ALL
                .into_iter()
                .filter(|opt| (safe_mask & opt.bit_mask()) != 0)
                .collect()
        };
        Self {
            condition_id_hex: encode_hex_lower(&dto.condition_id),
            session_hex: encode_hex_lower(&dto.session_id.0),
            turn_seq: dto.turn_seq,
            kind: dto.kind,
            detail_redacted: scrub_bounded(&matcher, &dto.detail_redacted, 512),
            state: dto.state,
            available_restarts,
            chosen_restart: dto.chosen_restart,
            read_only,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::{AgentWaitEdge, SessionId};

    #[test]
    fn presentation_span_validates_bounds_hygiene_and_traversal() {
        let valid = PresentationSpan::FileSpan {
            worktree_id: "wt-main".to_owned(),
            rel_path: "crates/srx-kit/src/lib.rs".to_owned(),
            line: Some(10),
            col: Some(2),
        };
        let uri = presentation_to_ref_uri(&valid)
            .expect("valid span")
            .expect("navigable");
        assert_eq!(
            uri.to_uri(),
            "srx-ref://file/wt-main/crates/srx-kit/src/lib.rs:10:2"
        );

        let agent = PresentationSpan::AgentId {
            session_id: SessionId([0xab; 16]),
        };
        assert_eq!(
            presentation_to_ref_uri(&agent)
                .expect("valid agent")
                .expect("navigable")
                .to_uri(),
            format!("srx-ref://thread/{}", "ab".repeat(16))
        );

        let cas = PresentationSpan::CasDigest {
            digest: ContentDigest([0x11; 32]),
        };
        assert_eq!(presentation_to_ref_uri(&cas).expect("valid cas"), None);

        let traversal = PresentationSpan::FileSpan {
            worktree_id: "wt-main".to_owned(),
            rel_path: "../etc/passwd".to_owned(),
            line: None,
            col: None,
        };
        assert!(validate_presentation_span(&traversal).is_err());

        let bidi = PresentationSpan::SymbolRef {
            lang: "rust".to_owned(),
            qualified_name: "foo\u{202E}::bar".to_owned(),
        };
        assert!(matches!(
            validate_presentation_span(&bidi),
            Err(PresentationError::ForbiddenCharacter { .. })
        ));

        let huge = PresentationSpan::SymbolRef {
            lang: "rust".to_owned(),
            qualified_name: "a".repeat(MAX_PRESENTATION_SPAN_BYTES + 1),
        };
        assert!(matches!(
            validate_presentation_span(&huge),
            Err(PresentationError::TooLarge { .. })
        ));
    }

    #[test]
    fn turn_condition_view_blocks_bypass_bits_and_tv_mutations() {
        let dto = TurnConditionDto {
            condition_id: [1u8; 16],
            session_id: SessionId([2u8; 16]),
            turn_seq: 3,
            kind: TurnConditionKind::PolicyBlocked,
            detail_redacted: "leak ghp_1234567890abcdefghij1234567890123456".to_owned(),
            // Corrupted DTO attempting to set every restart bit, including bypasses.
            allowed_restarts_mask: u32::MAX,
            state: TurnConditionState::Waiting,
            chosen_restart: None,
            created_ns: 99,
            resolved_ns: None,
        };
        let desktop = TurnConditionViewModel::from_dto(&dto, SurfaceKind::DesktopGui);
        assert!(!desktop.read_only);
        assert!(!desktop.detail_redacted.contains("ghp_1234567890"));
        assert!(
            !desktop
                .available_restarts
                .contains(&RestartOption::RetryWithBackoff)
        );
        assert!(
            !desktop
                .available_restarts
                .contains(&RestartOption::SubstituteValue)
        );
        assert!(
            !desktop
                .available_restarts
                .contains(&RestartOption::SkipToolCall)
        );
        assert!(
            desktop
                .available_restarts
                .contains(&RestartOption::AbortTurn)
        );

        let tv = TurnConditionViewModel::from_dto(&dto, SurfaceKind::TvKiosk);
        assert!(tv.read_only);
        assert!(tv.available_restarts.is_empty());
    }

    #[test]
    fn inspector_view_bounds_rows_scrubs_secrets_and_locks_tv() {
        let snap = AgentInspectorSnapshot {
            session_id: SessionId([0xaa; 16]),
            role: "builder ghp_1234567890abcdefghij1234567890123456".to_owned(),
            policy_ceiling: "airgap-local".to_owned(),
            trust_rank: TrustRank::OperatorSigned,
            active_leases: vec!["lease-1".to_owned(); MAX_INSPECTOR_EDGES + 5],
            pending_approvals: 1,
            wait_edges: vec![
                AgentWaitEdge {
                    from_session: SessionId([1u8; 16]),
                    to_session: SessionId([2u8; 16]),
                    relation: "awaits".to_owned(),
                };
                MAX_INSPECTOR_EDGES + 5
            ],
            touched_files: vec![
                ("src/main.rs".to_owned(), ContentDigest([0u8; 32]));
                MAX_INSPECTOR_FILES + 5
            ],
            pinned_tools_digest: ContentDigest([0x99; 32]),
        };
        let vm = AgentInspectorViewModel::from_snapshot(&snap, SurfaceKind::TvKiosk);
        assert!(vm.read_only);
        assert!(!vm.role.contains("ghp_1234567890"));
        assert_eq!(vm.active_leases.len(), MAX_INSPECTOR_EDGES);
        assert_eq!(vm.wait_edges.len(), MAX_INSPECTOR_EDGES);
        assert_eq!(vm.touched_files.len(), MAX_INSPECTOR_FILES);
    }
}
