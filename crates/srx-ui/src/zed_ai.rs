//! Clean-room Wave 2 Zed AI workbench controllers: Edit Prediction, Inline Assistant,
//! and Cedar-gated Agent Panel profiles (`FF-160`, `FF-161`, `FF-165`).

use serde::{Deserialize, Serialize};
use srx_editor::{BufferRev, ByteOffset, RopeBuffer, TextBuffer, TextEdit};
use srx_kit::SurfaceError;
use srx_kit::hooks::EngineClock;

struct SystemUiClock;

impl EngineClock for SystemUiClock {
    fn now_ns(&self) -> u64 {
        use srx_sys::OsClock;
        u64::try_from(srx_sys::SystemClock.now_ns()).unwrap_or(0)
    }
}
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, LinearSecretMatcher,
    PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict, SandboxTier, ScrubStatus,
    SecretMatcher, SessionId, SurfaceKind, TrustRank,
};
use std::collections::VecDeque;

/// Maximum retained edit prediction history entries.
pub const MAX_PREDICTION_HISTORY: usize = 64;
/// Maximum document prefix scanned for local typing-triggered predictions (`64 KiB`).
pub const MAX_LOCAL_PREDICTION_SCAN_BYTES: usize = 64 * 1024;
/// Maximum suffix length proposed by local typing-triggered predictions (`256 B`).
pub const MAX_LOCAL_PREDICTION_SUFFIX_BYTES: usize = 256;
/// Maximum retained Agent Panel transcript messages.
pub const MAX_AGENT_TRANSCRIPT_MESSAGES: usize = 256;
/// Maximum UTF-8 bytes allowed in a tool name passed to [`AgentPanelController::authorize_tool_call`].
pub const MAX_TOOL_NAME_BYTES: usize = 256;
/// Maximum UTF-8 bytes allowed in an edit prediction replacement.
pub const MAX_PREDICTION_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes allowed in a single Agent Panel message body.
pub const MAX_AGENT_MESSAGE_BYTES: usize = 32 * 1024;
/// Maximum context mentions attached to a single Agent Panel message.
pub const MAX_AGENT_MESSAGE_MENTIONS: usize = 64;
/// Maximum cumulative UTF-8 bytes retained in the Agent Panel transcript ring.
pub const MAX_AGENT_TRANSCRIPT_TOTAL_BYTES: usize = 2 * 1024 * 1024;

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Computes a fast, pure-Rust local edit prediction suffix for the active cursor prefix.
///
/// Strategy 1 completes the trailing identifier (`len >= 3`) from the shortest longer
/// matching identifier in `full_doc_text` (capped at `64 KiB`).
/// Strategy 2 proposes idiomatic Rust/TS structural suffixes when applicable.
pub fn suggest_local_prediction(
    line_prefix: &str,
    full_doc_text: &str,
    rel_path: &str,
) -> Option<(&'static str, String)> {
    let scan_end = if full_doc_text.len() > MAX_LOCAL_PREDICTION_SCAN_BYTES {
        let mut cut = MAX_LOCAL_PREDICTION_SCAN_BYTES;
        while !full_doc_text.is_char_boundary(cut) {
            cut -= 1;
        }
        cut
    } else {
        full_doc_text.len()
    };
    let doc = &full_doc_text[..scan_end];

    let bytes = line_prefix.as_bytes();
    let mut tok_start = bytes.len();
    while tok_start > 0 && is_ident_byte(bytes[tok_start - 1]) {
        tok_start -= 1;
    }
    let prefix = &line_prefix[tok_start..];
    if prefix.len() >= 3 && is_ident_start_byte(prefix.as_bytes()[0]) {
        let mut best: Option<&str> = None;
        let doc_bytes = doc.as_bytes();
        let mut i = 0usize;
        while i < doc_bytes.len() {
            if is_ident_start_byte(doc_bytes[i]) {
                let start = i;
                while i < doc_bytes.len() && is_ident_byte(doc_bytes[i]) {
                    i += 1;
                }
                let tok = &doc[start..i];
                if tok.len() > prefix.len()
                    && tok.starts_with(prefix)
                    && best.is_none_or(|b| tok.len() < b.len())
                {
                    best = Some(tok);
                }
            } else {
                i += 1;
            }
        }
        if let Some(full) = best {
            let suffix = &full[prefix.len()..];
            if !suffix.is_empty() && suffix.len() <= MAX_LOCAL_PREDICTION_SUFFIX_BYTES {
                return Some(("local-symbol", suffix.to_owned()));
            }
        }
    }

    let is_code = rel_path.ends_with(".rs")
        || rel_path.ends_with(".ts")
        || rel_path.ends_with(".tsx")
        || rel_path.ends_with(".js");
    if is_code {
        let trimmed = line_prefix.trim_end();
        if trimmed.ends_with("if let Some(") {
            return Some(("syntax-snippet", "val) {}".to_owned()));
        }
        if let Some(after_fn) = trimmed.strip_prefix("fn ")
            && let Some(ident) = after_fn.strip_suffix('(')
            && !ident.is_empty()
            && ident.bytes().all(is_ident_byte)
        {
            return Some(("syntax-snippet", ") {}".to_owned()));
        }
    }

    None
}

/// Display posture for Zed-style Edit Prediction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EditPredictionMode {
    #[default]
    Subtle,
    Eager,
}

impl EditPredictionMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Subtle => "Subtle",
            Self::Eager => "Eager",
        }
    }

    pub const fn toggle(self) -> Self {
        match self {
            Self::Subtle => Self::Eager,
            Self::Eager => Self::Subtle,
        }
    }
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
#[derive(Debug)]
pub struct EditPredictionController {
    pub mode: EditPredictionMode,
    active: Option<EditPredictionProposal>,
    next_id: u64,
    history: VecDeque<u64>,
}

impl Default for EditPredictionController {
    fn default() -> Self {
        Self::new(EditPredictionMode::default())
    }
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
        let rel_path = rel_path.into();
        let replacement = replacement.into();
        if replacement.is_empty()
            || replacement.len() > MAX_PREDICTION_BYTES
            || rel_path.trim().is_empty()
            || rel_path
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return 0;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.active = Some(EditPredictionProposal {
            id,
            buffer_rev,
            rel_path,
            byte_offset,
            replacement,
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
        if prop.replacement.is_empty() {
            return Ok(None);
        }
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
        if prop.replacement.is_empty() {
            self.active = None;
            return Ok(None);
        }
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
        if prop.replacement.is_empty() {
            self.active = None;
            return Ok(None);
        }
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

    pub fn parse_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "write" => Some(Self::Write),
            "ask" => Some(Self::Ask),
            "minimal" => Some(Self::Minimal),
            _ => None,
        }
    }
}

fn is_valid_mention_rel_path(path: &str) -> bool {
    use std::path::{Component, Path};
    if path.is_empty()
        || path.len() > 1_024
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return false;
    }
    !Path::new(path).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn is_valid_mention_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
}

/// Parses safe `@file:<path>`, `@symbol:<name>`, `@rules:<name>`, `@diagnostics`, and `@diff`
/// mentions from an Agent Panel note, deduplicating while preserving first-seen order.
pub fn parse_context_mentions(text: &str) -> Vec<ContextMention> {
    let mut out = Vec::new();
    for raw in text.split_ascii_whitespace() {
        if out.len() >= MAX_AGENT_MESSAGE_MENTIONS {
            break;
        }
        let token = raw.trim_end_matches([',', ';', ')', ']']);
        let mention = if token == "@diagnostics" {
            Some(ContextMention::Diagnostics)
        } else if token == "@diff" {
            Some(ContextMention::Diff)
        } else if let Some(path) = token.strip_prefix("@file:") {
            is_valid_mention_rel_path(path).then(|| ContextMention::File(path.to_owned()))
        } else if let Some(name) = token.strip_prefix("@symbol:") {
            is_valid_mention_token(name).then(|| ContextMention::Symbol(name.to_owned()))
        } else if let Some(name) = token.strip_prefix("@rules:") {
            is_valid_mention_token(name).then(|| ContextMention::Rules(name.to_owned()))
        } else {
            None
        };
        if let Some(m) = mention
            && !out.contains(&m)
        {
            out.push(m);
        }
    }
    out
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

    pub fn set_profile(
        &mut self,
        profile: AgentProfileKind,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.profile = profile;
        Ok(())
    }

    pub fn clear_transcript(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.transcript.clear();
        Ok(())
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
        let text = text.into();
        if role.trim().is_empty()
            || role.len() > 64
            || role
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return Err(SurfaceError::Platform(
                "invalid agent message role".to_owned(),
            ));
        }
        if text.len() > MAX_AGENT_MESSAGE_BYTES {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("agent message exceeds {MAX_AGENT_MESSAGE_BYTES} bytes"),
            });
        }
        if mentions.len() > MAX_AGENT_MESSAGE_MENTIONS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("agent message mentions exceed {MAX_AGENT_MESSAGE_MENTIONS}"),
            });
        }
        let msg_bytes = role.len().saturating_add(text.len());
        let mut total_bytes: usize = self.transcript.iter().fold(0usize, |acc, m| {
            acc.saturating_add(m.role.len())
                .saturating_add(m.text.len())
        });
        while self.transcript.len() >= MAX_AGENT_TRANSCRIPT_MESSAGES
            || (total_bytes.saturating_add(msg_bytes) > MAX_AGENT_TRANSCRIPT_TOTAL_BYTES
                && !self.transcript.is_empty())
        {
            if let Some(evicted) = self.transcript.pop_front() {
                total_bytes = total_bytes
                    .saturating_sub(evicted.role.len().saturating_add(evicted.text.len()));
            }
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
        self.authorize_tool_call_with_clock(tool_name, mutating, kiosk_tv, &SystemUiClock)
    }

    /// Evaluates whether a tool call is permitted using an injected [`EngineClock`].
    pub fn authorize_tool_call_with_clock(
        &self,
        tool_name: &str,
        mutating: bool,
        kiosk_tv: bool,
        clock: &dyn EngineClock,
    ) -> Result<PolicyVerdict, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if tool_name.trim().is_empty()
            || tool_name.len() > MAX_TOOL_NAME_BYTES
            || tool_name
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return Err(SurfaceError::Platform(
                "invalid tool name: empty, oversized, or contains control/invisible characters"
                    .to_owned(),
            ));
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
        let now_ns = i64::try_from(clock.now_ns()).unwrap_or(i64::MAX);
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
                .authorize_tool_call_with_clock(
                    "sk-live-secret-token",
                    false,
                    false,
                    &srx_kit::hooks::StaticClock(1_700_000_000_000_000_000),
                )
                .ok(),
            Some(PolicyVerdict::Forbid {
                rule_id: "agent-unscrubbed-secret".to_owned(),
            })
        );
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
                .push_message(
                    "user",
                    "use Authorization: Bearer my-jwt-secret",
                    Vec::new(),
                    false
                )
                .is_ok()
        );
        assert_eq!(
            dirty.authorize_tool_call("src/lib.rs", false, false).ok(),
            Some(PolicyVerdict::Forbid {
                rule_id: "agent-unscrubbed-secret".to_owned(),
            })
        );
    }

    #[test]
    fn validates_tool_names_rejects_empty_predictions_and_bounds_transcript() {
        let panel = AgentPanelController::new(AgentProfileKind::Write);
        let huge_tool = "t".repeat(MAX_TOOL_NAME_BYTES + 1);
        for bad in [
            "",
            "   ",
            huge_tool.as_str(),
            "tool\nname",
            "tool\x1b[31m",
            "tool\u{202E}",
            "tool\u{200B}",
            "tool\u{E0041}",
        ] {
            assert!(
                panel.authorize_tool_call(bad, false, false).is_err(),
                "expected tool name rejection for {bad:?}"
            );
        }

        let buf = RopeBuffer::from_str("fn main() {}");
        let mut pred = EditPredictionController::default();
        assert_eq!(pred.propose(buf.rev(), "src/main.rs", 0, "", "empty"), 0);
        assert!(pred.active().is_none());
        assert_eq!(pred.history_len(), 0);
        let huge_pred = "a".repeat(MAX_PREDICTION_BYTES + 1);
        assert_eq!(
            pred.propose(buf.rev(), "src/main.rs", 0, huge_pred, "huge"),
            0
        );
        assert_eq!(
            pred.propose(buf.rev(), "src/\u{E0041}.rs", 0, "ok", "tag"),
            0
        );

        let mut bounded = AgentPanelController::new(AgentProfileKind::Write);
        assert!(
            bounded
                .push_message("user\u{200B}", "hi", Vec::new(), false)
                .is_err()
        );
        let huge_msg = "x".repeat(MAX_AGENT_MESSAGE_BYTES + 1);
        assert!(matches!(
            bounded.push_message("user", huge_msg, Vec::new(), false),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));
        let many_mentions = vec![ContextMention::Diff; MAX_AGENT_MESSAGE_MENTIONS + 1];
        assert!(matches!(
            bounded.push_message("user", "hi", many_mentions, false),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));

        let big_chunk = "b".repeat(MAX_AGENT_MESSAGE_BYTES);
        let fit_count = MAX_AGENT_TRANSCRIPT_TOTAL_BYTES / (4 + MAX_AGENT_MESSAGE_BYTES);
        for _ in 0..(fit_count + 5) {
            assert!(
                bounded
                    .push_message("user", &big_chunk, Vec::new(), false)
                    .is_ok()
            );
        }
        let total: usize = bounded
            .transcript()
            .iter()
            .map(|m| m.role.len() + m.text.len())
            .sum();
        assert!(total <= MAX_AGENT_TRANSCRIPT_TOTAL_BYTES);
        assert!(bounded.transcript().len() <= MAX_AGENT_TRANSCRIPT_MESSAGES);
    }
}
