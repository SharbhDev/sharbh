//! Clean-room Wave 2 Zed AI workbench controllers: Edit Prediction, Inline Assistant,
//! and Cedar-gated Agent Panel profiles (`FF-160`, `FF-161`, `FF-165`).

use serde::{Deserialize, Serialize};
use srx_editor::{RopeBuffer, TextBuffer, TextEdit};
use srx_kit::SurfaceError;
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, LinearSecretMatcher,
    PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict, SandboxTier, ScrubStatus,
    SecretMatcher, SessionId, SurfaceKind, TrustRank,
};
use srx_proto::{BufferRev, ByteOffset};
use std::collections::VecDeque;

/// Maximum retained edit prediction history entries.
pub const MAX_PREDICTION_HISTORY: usize = 64;
/// Maximum retained Agent Panel transcript messages.
pub const MAX_AGENT_TRANSCRIPT_MESSAGES: usize = 256;

/// Display posture for Zed-style Edit Prediction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EditPredictionMode {
    #[default]
    Subtle,
    Eager,
}

/// One pending edit prediction proposal anchored to a `BufferRev`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditPredictionProposal {
    pub id: u64,
    pub buffer_rev: BufferRev,
    pub rel_path: String,
    pub byte_offset: usize,
    pub replacement: String,
    pub reason: String,
}

/// Controller for live edit predictions with stale-revision rejection and partial accepts.
#[derive(Debug, Default)]
pub struct EditPredictionController {
    pub mode: EditPredictionMode,
    active: Option<EditPredictionProposal>,
    next_id: u64,
    history: VecDeque<u64>,
}

impl EditPredictionController {
    pub fn new(mode: EditPredictionMode) -> Self {
        Self {
            mode,
            active: None,
            next_id: 1,
            history: VecDeque::new(),
        }
    }

    pub fn active(&self) -> Option<&EditPredictionProposal> {
        self.active.as_ref()
    }

    pub fn propose(
        &mut self,
        buffer_rev: BufferRev,
        rel_path: impl Into<String>,
        byte_offset: usize,
        replacement: impl Into<String>,
        reason: impl Into<String>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.active = Some(EditPredictionProposal {
            id,
            buffer_rev,
            rel_path: rel_path.into(),
            byte_offset,
            replacement: replacement.into(),
            reason: reason.into(),
        });
        if self.history.len() >= MAX_PREDICTION_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(id);
        id
    }

    pub fn dismiss(&mut self) {
        self.active = None;
    }

    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    /// Accepts the entire active prediction onto `buf` if `BufferRev` still matches.
    pub fn accept_full(
        &mut self,
        buf: &mut RopeBuffer,
        kiosk_tv: bool,
    ) -> Result<Option<String>, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(prop) = self.active.take() else {
            return Ok(None);
        };
        if buf.rev() != prop.buffer_rev {
            return Err(SurfaceError::Platform(
                "stale prediction revision".to_owned(),
            ));
        }
        let pos = prop.byte_offset.min(buf.len_bytes().0 as usize);
        let edit = TextEdit {
            range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
            replacement: prop.replacement.clone(),
        };
        buf.apply_batch(prop.buffer_rev, &[edit])
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        Ok(Some(prop.replacement))
    }

    /// Accepts only the first word (or whitespace + word) of the active prediction.
    pub fn accept_next_word(
        &mut self,
        buf: &mut RopeBuffer,
        kiosk_tv: bool,
    ) -> Result<Option<String>, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(prop) = self.active.as_mut() else {
            return Ok(None);
        };
        if buf.rev() != prop.buffer_rev {
            self.active = None;
            return Err(SurfaceError::Platform(
                "stale prediction revision".to_owned(),
            ));
        }
        let split_at = next_word_boundary(&prop.replacement);
        let chunk = prop.replacement[..split_at].to_owned();
        let rest = prop.replacement[split_at..].to_owned();
        let pos = prop.byte_offset.min(buf.len_bytes().0 as usize);
        let rev = buf
            .apply_batch(
                prop.buffer_rev,
                &[TextEdit {
                    range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
                    replacement: chunk.clone(),
                }],
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if rest.is_empty() {
            self.active = None;
        } else {
            prop.buffer_rev = rev;
            prop.byte_offset = pos.saturating_add(chunk.len());
            prop.replacement = rest;
        }
        Ok(Some(chunk))
    }

    /// Accepts up to and including the first newline of the active prediction.
    pub fn accept_next_line(
        &mut self,
        buf: &mut RopeBuffer,
        kiosk_tv: bool,
    ) -> Result<Option<String>, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(prop) = self.active.as_mut() else {
            return Ok(None);
        };
        if buf.rev() != prop.buffer_rev {
            self.active = None;
            return Err(SurfaceError::Platform(
                "stale prediction revision".to_owned(),
            ));
        }
        let split_at = prop
            .replacement
            .find('\n')
            .map(|i| i + 1)
            .unwrap_or(prop.replacement.len());
        let chunk = prop.replacement[..split_at].to_owned();
        let rest = prop.replacement[split_at..].to_owned();
        let pos = prop.byte_offset.min(buf.len_bytes().0 as usize);
        let rev = buf
            .apply_batch(
                prop.buffer_rev,
                &[TextEdit {
                    range: ByteOffset(pos as u64)..ByteOffset(pos as u64),
                    replacement: chunk.clone(),
                }],
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if rest.is_empty() {
            self.active = None;
        } else {
            prop.buffer_rev = rev;
            prop.byte_offset = pos.saturating_add(chunk.len());
            prop.replacement = rest;
        }
        Ok(Some(chunk))
    }
}

fn next_word_boundary(s: &str) -> usize {
    let mut seen_word = false;
    for (idx, ch) in s.char_indices() {
        if ch.is_alphanumeric() || ch == '_' {
            seen_word = true;
        } else if seen_word {
            return idx;
        } else if !ch.is_whitespace() {
            return idx + ch.len_utf8();
        }
    }
    s.len()
}

/// One pending selection-scoped Inline Assistant diff preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineAssistantDraft {
    pub prompt: String,
    pub buffer_rev: BufferRev,
    pub start_byte: usize,
    pub end_byte: usize,
    pub proposed_text: String,
    pub generation: u32,
}

/// Controller for selection-scoped Inline Assistant transform previews.
#[derive(Debug, Default)]
pub struct InlineAssistantController {
    draft: Option<InlineAssistantDraft>,
}

impl InlineAssistantController {
    pub fn draft(&self) -> Option<&InlineAssistantDraft> {
        self.draft.as_ref()
    }

    pub fn start(
        &mut self,
        prompt: impl Into<String>,
        buffer_rev: BufferRev,
        start_byte: usize,
        end_byte: usize,
        proposed_text: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if start_byte > end_byte {
            return Err(SurfaceError::Platform("invalid selection range".to_owned()));
        }
        self.draft = Some(InlineAssistantDraft {
            prompt: prompt.into(),
            buffer_rev,
            start_byte,
            end_byte,
            proposed_text: proposed_text.into(),
            generation: 1,
        });
        Ok(())
    }

    pub fn regenerate(
        &mut self,
        next_text: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(draft) = self.draft.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active inline assistant draft".to_owned(),
            ));
        };
        draft.proposed_text = next_text.into();
        draft.generation = draft.generation.saturating_add(1);
        Ok(())
    }

    pub fn reject(&mut self) {
        self.draft = None;
    }

    pub fn accept(&mut self, buf: &mut RopeBuffer, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(draft) = self.draft.take() else {
            return Err(SurfaceError::Platform(
                "no active inline assistant draft".to_owned(),
            ));
        };
        if buf.rev() != draft.buffer_rev {
            return Err(SurfaceError::Platform(
                "stale inline assistant revision".to_owned(),
            ));
        }
        let len = buf.len_bytes().0 as usize;
        let start = draft.start_byte.min(len);
        let end = draft.end_byte.min(len).max(start);
        buf.apply_batch(
            draft.buffer_rev,
            &[TextEdit {
                range: ByteOffset(start as u64)..ByteOffset(end as u64),
                replacement: draft.proposed_text,
            }],
        )
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        Ok(())
    }
}

/// Agent Panel profile matching Zed's `write`, `ask`, and `minimal` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AgentProfileKind {
    #[default]
    Write,
    Ask,
    Minimal,
}

impl AgentProfileKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Write => "Write",
            Self::Ask => "Ask",
            Self::Minimal => "Minimal",
        }
    }

    pub const fn cycle(self) -> Self {
        match self {
            Self::Write => Self::Ask,
            Self::Ask => Self::Minimal,
            Self::Minimal => Self::Write,
        }
    }
}

/// Structured context mention attached to an Agent Panel prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextMention {
    File(String),
    Symbol(String),
    Diagnostics,
    Diff,
    Rules(String),
}

/// One message in the Agent Panel transcript ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPanelMessage {
    pub role: String,
    pub text: String,
    pub mentions: Vec<ContextMention>,
}

/// Cedar-gated Agent Panel controller for Zed parity (`Write`, `Ask`, `Minimal`).
#[derive(Debug)]
pub struct AgentPanelController {
    pub profile: AgentProfileKind,
    transcript: VecDeque<AgentPanelMessage>,
}

impl Default for AgentPanelController {
    fn default() -> Self {
        Self {
            profile: AgentProfileKind::Write,
            transcript: VecDeque::new(),
        }
    }
}

impl AgentPanelController {
    pub fn new(profile: AgentProfileKind) -> Self {
        Self {
            profile,
            transcript: VecDeque::new(),
        }
    }

    pub fn cycle_profile(&mut self, kiosk_tv: bool) -> Result<AgentProfileKind, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.profile = self.profile.cycle();
        Ok(self.profile)
    }

    pub fn transcript(&self) -> &VecDeque<AgentPanelMessage> {
        &self.transcript
    }

    pub fn push_message(
        &mut self,
        role: impl Into<String>,
        text: impl Into<String>,
        mentions: Vec<ContextMention>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.transcript.len() >= MAX_AGENT_TRANSCRIPT_MESSAGES {
            self.transcript.pop_front();
        }
        self.transcript.push_back(AgentPanelMessage {
            role: role.into(),
            text: text.into(),
            mentions,
        });
        Ok(())
    }

    /// Evaluates whether a tool call is permitted under the active profile and Cedar policy.
    pub fn authorize_tool_call(
        &self,
        tool_name: &str,
        mutating: bool,
        kiosk_tv: bool,
    ) -> Result<PolicyVerdict, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        match self.profile {
            AgentProfileKind::Minimal => {
                return Ok(PolicyVerdict::Forbid {
                    rule_id: "profile-minimal-no-tools".to_owned(),
                });
            }
            AgentProfileKind::Ask if mutating => {
                return Ok(PolicyVerdict::Forbid {
                    rule_id: "profile-ask-read-only".to_owned(),
                });
            }
            _ => {}
        }
        let matcher = LinearSecretMatcher::new();
        let scrubbed_clean = matcher.scan(tool_name.as_bytes()) == ScrubStatus::Clean
            && self
                .transcript
                .iter()
                .all(|m| matcher.scan(m.text.as_bytes()) == ScrubStatus::Clean);
        if !scrubbed_clean {
            return Ok(PolicyVerdict::Forbid {
                rule_id: "agent-unscrubbed-secret".to_owned(),
            });
        }
        let engine =
            CedarPolicyEngine::new([0u8; 32]).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let action_risk = if mutating {
            ActionRisk::LocalStateWrite
        } else {
            ActionRisk::ReadOnly
        };
        let agent_mode = match self.profile {
            AgentProfileKind::Write => AgentMode::Build,
            AgentProfileKind::Ask | AgentProfileKind::Minimal => AgentMode::Plan,
        };
        let req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: "agent-panel".to_owned(),
            action: if mutating {
                "WriteFile".to_owned()
            } else {
                "ReadFile".to_owned()
            },
            resource_type: "File".to_owned(),
            resource_id: tool_name.to_owned(),
            context: PolicyContext {
                session_id: SessionId([1u8; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                agent_mode,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::VerifiedArtifact,
                action_risk,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean,
                surface_kind: SurfaceKind::DesktopGui,
                peer_role: "owner".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let decision = engine
            .evaluate(&req, now_ns)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        Ok(decision.verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_panel_forbids_unscrubbed_secrets_in_tool_or_transcript() {
        let panel = AgentPanelController::new(AgentProfileKind::Write);
        assert_eq!(
            panel
                .authorize_tool_call("sk-live-secret-token", false, false)
                .ok(),
            Some(PolicyVerdict::Forbid {
                rule_id: "agent-unscrubbed-secret".to_owned(),
            })
        );

        let mut dirty = AgentPanelController::new(AgentProfileKind::Write);
        assert!(
            dirty
                .push_message("user", "use Authorization: Bearer my-jwt-secret", Vec::new(), false)
                .is_ok()
        );
        assert_eq!(
            dirty.authorize_tool_call("src/lib.rs", false, false).ok(),
            Some(PolicyVerdict::Forbid {
                rule_id: "agent-unscrubbed-secret".to_owned(),
            })
        );
    }
}
