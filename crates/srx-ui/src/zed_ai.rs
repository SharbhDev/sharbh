//! Clean-room Wave 2 Zed AI workbench controllers: Edit Prediction, Inline Assistant,
//! and Cedar-gated Agent Panel profiles (`FF-160`, `FF-161`, `FF-165`).

use serde::{Deserialize, Serialize};
use srx_editor::{RopeBuffer, TextBuffer, TextEdit};
use srx_kit::SurfaceError;
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext,
    PolicyEngine, PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_proto::{BufferRev, ByteOffset};
use std::collections::VecDeque;

/// Maximum retained edit prediction history entries.
pub const MAX_PREDICTION_HISTORY: usize = 64;
/// Maximum retained Agent Panel transcript messages.
pub const MAX_AGENT_TRANSCRIPT_MESSAGES: usize = 256;
/// Maximum UTF-8 byte length for an Agent Panel tool name.
pub const MAX_TOOL_NAME_BYTES: usize = 256;
/// Maximum UTF-8 byte length for an Agent Panel role label.
pub const MAX_AGENT_ROLE_BYTES: usize = 64;
/// Maximum UTF-8 byte length for one Agent Panel message body.
pub const MAX_AGENT_MESSAGE_BYTES: usize = 64 * 1024;
/// Maximum context mentions attached to one Agent Panel message.
pub const MAX_AGENT_MENTIONS: usize = 64;
/// Maximum UTF-8 byte length for an Inline Assistant prompt.
pub const MAX_INLINE_PROMPT_BYTES: usize = 16 * 1024;
/// Maximum UTF-8 byte length for an Inline Assistant proposed replacement.
pub const MAX_INLINE_PROPOSED_BYTES: usize = 256 * 1024;

fn has_unsafe_ui_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'
                    | '\u{1160}'
                    | '\u{17B4}'
                    | '\u{17B5}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    })
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_TOOL_NAME_BYTES
        && name.trim() == name
        && !has_unsafe_ui_chars(name)
        && !name.split(['/', '\\']).any(|seg| seg == "..")
}

fn is_valid_context_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1_024
        && path.trim() == path
        && !has_unsafe_ui_chars(path)
        && !path.split(['/', '\\']).any(|seg| seg == "..")
}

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
        if prop.replacement.is_empty() {
            return Ok(None);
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
        if prop.replacement.is_empty() {
            self.active = None;
            return Ok(None);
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
        if prop.replacement.is_empty() {
            self.active = None;
            return Ok(None);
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
        let prompt = prompt.into();
        if prompt.trim().is_empty() || prompt.len() > MAX_INLINE_PROMPT_BYTES {
            return Err(SurfaceError::Platform("invalid inline prompt".to_owned()));
        }
        let proposed_text = proposed_text.into();
        if proposed_text.len() > MAX_INLINE_PROPOSED_BYTES {
            return Err(SurfaceError::Platform(
                "inline proposed text exceeds size cap".to_owned(),
            ));
        }
        self.draft = Some(InlineAssistantDraft {
            prompt,
            buffer_rev,
            start_byte,
            end_byte,
            proposed_text,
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
        let next_text = next_text.into();
        if next_text.len() > MAX_INLINE_PROPOSED_BYTES {
            return Err(SurfaceError::Platform(
                "inline proposed text exceeds size cap".to_owned(),
            ));
        }
        let Some(draft) = self.draft.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active inline assistant draft".to_owned(),
            ));
        };
        draft.proposed_text = next_text;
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
        let role = role.into();
        if role.is_empty()
            || role.len() > MAX_AGENT_ROLE_BYTES
            || role.trim() != role
            || has_unsafe_ui_chars(&role)
        {
            return Err(SurfaceError::Platform("invalid agent role".to_owned()));
        }
        let text = text.into();
        if text.len() > MAX_AGENT_MESSAGE_BYTES {
            return Err(SurfaceError::Platform(
                "agent message exceeds size cap".to_owned(),
            ));
        }
        if mentions.len() > MAX_AGENT_MENTIONS {
            return Err(SurfaceError::Platform(
                "agent message exceeds mention cap".to_owned(),
            ));
        }
        for mention in &mentions {
            match mention {
                ContextMention::File(path) | ContextMention::Rules(path) => {
                    if !is_valid_context_path(path) {
                        return Err(SurfaceError::Platform(
                            "invalid context mention path".to_owned(),
                        ));
                    }
                }
                ContextMention::Symbol(sym) => {
                    if sym.is_empty()
                        || sym.len() > MAX_TOOL_NAME_BYTES
                        || sym.trim() != sym
                        || has_unsafe_ui_chars(sym)
                    {
                        return Err(SurfaceError::Platform(
                            "invalid context mention symbol".to_owned(),
                        ));
                    }
                }
                ContextMention::Diagnostics | ContextMention::Diff => {}
            }
        }
        if self.transcript.len() >= MAX_AGENT_TRANSCRIPT_MESSAGES {
            self.transcript.pop_front();
        }
        self.transcript.push_back(AgentPanelMessage {
            role,
            text,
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
        if !is_valid_tool_name(tool_name) {
            return Ok(PolicyVerdict::Forbid {
                rule_id: "invalid-tool-name".to_owned(),
            });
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
                scrubbed_clean: true,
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
    fn authorize_tool_call_forbids_invalid_traversal_and_invisible_names()
    -> Result<(), SurfaceError> {
        let panel = AgentPanelController::new(AgentProfileKind::Write);
        for bad in [
            "",
            " edit_file",
            "../etc/passwd",
            "edit\x1b[31m_file",
            "edit\u{202E}file",
            "edit\u{E0001}file",
        ] {
            let verdict = panel.authorize_tool_call(bad, false, false)?;
            assert!(matches!(
                verdict,
                PolicyVerdict::Forbid { ref rule_id } if rule_id == "invalid-tool-name"
            ));
        }
        Ok(())
    }

    #[test]
    fn empty_prediction_does_not_bump_buffer_revision() -> Result<(), SurfaceError> {
        let mut buf = RopeBuffer::from_str("hello");
        let rev = buf.rev();
        let mut ctrl = EditPredictionController::new(EditPredictionMode::Subtle);
        ctrl.propose(rev, "a.rs", 0, "", "empty");
        assert_eq!(ctrl.accept_next_word(&mut buf, false)?, None);
        assert_eq!(buf.rev(), rev);
        assert!(ctrl.active().is_none());
        Ok(())
    }

    #[test]
    fn push_message_and_inline_assistant_enforce_bounds_and_safe_mentions() {
        let mut panel = AgentPanelController::new(AgentProfileKind::Write);
        assert!(
            panel
                .push_message("user\x1b[0m", "hi", vec![], false)
                .is_err()
        );
        assert!(
            panel
                .push_message(
                    "user",
                    "hi",
                    vec![ContextMention::File("../secret.txt".to_owned())],
                    false,
                )
                .is_err()
        );
        assert!(
            panel
                .push_message(
                    "user",
                    "x".repeat(MAX_AGENT_MESSAGE_BYTES + 1),
                    vec![],
                    false,
                )
                .is_err()
        );

        let mut ia = InlineAssistantController::default();
        let buf = RopeBuffer::from_str("abc");
        assert!(ia.start("   ", buf.rev(), 0, 1, "x", false).is_err());
        assert!(
            ia.start(
                "fix",
                buf.rev(),
                0,
                1,
                "x".repeat(MAX_INLINE_PROPOSED_BYTES + 1),
                false,
            )
            .is_err()
        );
    }
}
