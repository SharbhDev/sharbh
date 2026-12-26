//! Compaction guard, inbox steer/queue, tool journal, `/goal`, loop thrash, forge, and `/report`.

use crate::{
    AgentError, ForgeKind, InboxMode, MemoryCasStore, PreCompressHook, PreCompressSnapshot,
    SwarmRoleId, SwarmRoleRegistry, ToolExecRecord, ToolExecState, goal::digest_hex,
    prompt::cached_secret_matcher,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{ScrubStatus, SecretMatcher};
use srx_proto::{ContentDigest, EgressTier, IdempotencyKey, ReportDraft, SessionId, Sha256Digest};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Shrink factors for overflow retries (`V-AGT-15`).
pub const OVERFLOW_RETRY_FACTORS: [f64; 4] = [0.85, 0.70, 0.50, 0.35];
/// Default maximum rounds for `/goal` in `v0.1.0` (`V-AGT-22`).
pub const V01_GOAL_MAX_ROUNDS: u32 = 10;
/// Maximum generations for unified `/loop` in `v0.2.0` (`FF-023`, `FF-135`).
pub const V02_LOOP_MAX_GENERATIONS: u32 = srx_kernel::MAX_LOOP_GENERATIONS;
/// Default maximum consecutive stalls for `/goal` in `v0.1.0` (`V-AGT-22`).
pub const V01_GOAL_MAX_STALLS: u32 = 3;
/// Identical error threshold before [`LoopThrashGuard`] halts (`V-AGT-25`).
pub const MAX_IDENTICAL_ERRORS: u32 = 3;
/// Edit-revert cycle threshold before [`LoopThrashGuard`] halts (`V-AGT-25`).
pub const MAX_EDIT_REVERT_CYCLES: u32 = 4;

/// Provider-ceiling guard and proportional anti-spiral breaker (`U-06`, `V-AGT-12, 15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionGuard {
    pub provider_context_limit: u32,
    pub safety_margin_tokens: u32,
    pub trigger_tokens: u32,
    pub max_compactions_per_turn: u8,
    pub turn_compaction_count: u8,
}

impl CompactionGuard {
    /// Computes the proportional compaction lead `clamp(round(effective * 0.20), 4_096, 60_000)`.
    pub fn proportional_trigger(effective_window: u32) -> u32 {
        let raw = ((u64::from(effective_window) * 20 + 50) / 100) as u32;
        raw.clamp(4_096, 60_000)
    }

    /// Creates a guard clamped below `provider_context_limit`.
    pub fn for_window(provider_context_limit: u32, safety_margin_tokens: u32) -> Self {
        let effective = provider_context_limit.saturating_sub(safety_margin_tokens);
        let raw_trigger = Self::proportional_trigger(effective);
        let trigger_tokens = raw_trigger.min(effective.max(1));
        Self {
            provider_context_limit,
            safety_margin_tokens,
            trigger_tokens,
            max_compactions_per_turn: 2,
            turn_compaction_count: 0,
        }
    }

    /// Resets the per-turn compaction counter at the start of a new turn.
    pub fn reset_turn(&mut self) {
        self.turn_compaction_count = 0;
    }

    /// Returns the usable token budget minus the safety margin.
    pub fn effective_window(&self) -> u32 {
        self.provider_context_limit
            .saturating_sub(self.safety_margin_tokens)
            .max(1)
    }

    /// Returns the token count at which background compaction starts before saturation.
    pub fn saturation_threshold_tokens(&self) -> u32 {
        self.effective_window()
            .saturating_sub(self.trigger_tokens)
            .max(1)
    }

    /// Computes the target token count for reactive overflow retry `attempt_idx`.
    pub fn overflow_target_tokens(&self, current_tokens: u32, attempt_idx: usize) -> Option<u32> {
        let factor = *OVERFLOW_RETRY_FACTORS.get(attempt_idx)?;
        let base = current_tokens.min(self.effective_window());
        Some(((base as f64) * factor).round().max(1.0) as u32)
    }

    /// Executes `hook` if `current_tokens >= trigger_tokens` and checks the anti-spiral breaker.
    pub async fn try_compact<H: PreCompressHook + ?Sized>(
        &mut self,
        hook: &H,
        session_id: SessionId,
        current_tokens: u32,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<Option<PreCompressSnapshot>, AgentError> {
        if current_tokens < self.trigger_tokens {
            return Ok(None);
        }
        self.invoke_with_breaker(hook, session_id, invariants, open_task_ids)
            .await
    }

    /// Executes `hook` when `current_tokens` reaches [`Self::saturation_threshold_tokens`].
    pub async fn try_compact_at_saturation<H: PreCompressHook + ?Sized>(
        &mut self,
        hook: &H,
        session_id: SessionId,
        current_tokens: u32,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<Option<PreCompressSnapshot>, AgentError> {
        if current_tokens < self.saturation_threshold_tokens() {
            return Ok(None);
        }
        self.invoke_with_breaker(hook, session_id, invariants, open_task_ids)
            .await
    }

    async fn invoke_with_breaker<H: PreCompressHook + ?Sized>(
        &mut self,
        hook: &H,
        session_id: SessionId,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<Option<PreCompressSnapshot>, AgentError> {
        if self.turn_compaction_count >= self.max_compactions_per_turn {
            return Err(AgentError::CompactionSpiral {
                count: self.turn_compaction_count,
            });
        }
        self.turn_compaction_count = self.turn_compaction_count.saturating_add(1);
        let snap = hook
            .snapshot_before_compress(session_id, invariants, open_task_ids)
            .await?;
        Ok(Some(snap))
    }
}

/// One `Steer` or `Queue` operator message (`V-AGT-07, 16`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxMessage {
    pub mode: InboxMode,
    pub text: String,
}

/// Session inbox that separates `Steer` interrupts from `Queue` appends.
#[derive(Debug, Default)]
pub struct SessionInbox {
    steer: VecDeque<InboxMessage>,
    queue: VecDeque<InboxMessage>,
}

impl SessionInbox {
    /// Creates an empty session inbox.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a message according to its [`InboxMode`].
    pub fn push(&mut self, mode: InboxMode, text: impl Into<String>) {
        let msg = InboxMessage {
            mode,
            text: text.into(),
        };
        match mode {
            InboxMode::Steer => self.steer.push_back(msg),
            InboxMode::Queue => self.queue.push_back(msg),
        }
    }

    /// Drains the next `Steer` interrupt at a safe tool boundary before queued items.
    pub fn pop_next(&mut self) -> Option<InboxMessage> {
        self.steer.pop_front().or_else(|| self.queue.pop_front())
    }

    /// Returns `true` when an active `Steer` interrupt awaits safe ingestion.
    pub fn has_pending_steer(&self) -> bool {
        !self.steer.is_empty()
    }
}

/// Crash-recovery journal that prevents duplicate side effects (`V-AGT-20`).
#[derive(Debug, Default)]
pub struct ToolExecJournal {
    rows: BTreeMap<[u8; 16], ToolExecRecord>,
}

impl ToolExecJournal {
    /// Creates an empty execution journal.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records tool dispatch before side-effect execution.
    pub fn mark_dispatched(&mut self, key: IdempotencyKey, tool_name: impl Into<String>) {
        self.rows.entry(key.0).or_insert(ToolExecRecord {
            idempotency_key: key,
            tool_name: tool_name.into(),
            state: ToolExecState::Dispatched,
        });
    }

    /// Marks one dispatched entry completed with its output digest.
    pub fn mark_completed(&mut self, key: IdempotencyKey, digest: ContentDigest) {
        if let Some(row) = self.rows.get_mut(&key.0) {
            row.state = ToolExecState::Completed { digest };
        }
    }

    /// Reconciles all open `Dispatched` entries during crash recovery and does not run them again.
    pub fn reconcile_open(&mut self) -> usize {
        let mut count = 0usize;
        for row in self.rows.values_mut() {
            if matches!(row.state, ToolExecState::Dispatched) {
                row.state = ToolExecState::Reconciled {
                    note: "recovered after crash; manual verification required".to_owned(),
                };
                count += 1;
            }
        }
        count
    }

    /// Returns one journal entry by idempotency key.
    pub fn get(&self, key: &IdempotencyKey) -> Option<&ToolExecRecord> {
        self.rows.get(&key.0)
    }

    /// Returns `true` when `key` already exists in any journal state.
    pub fn has_record(&self, key: &IdempotencyKey) -> bool {
        self.rows.contains_key(&key.0)
    }

    /// Returns all journal records in deterministic key order.
    pub fn records(&self) -> Vec<ToolExecRecord> {
        self.rows.values().cloned().collect()
    }

    /// Restores a journal from persisted records without overwriting duplicate keys.
    pub fn from_records(records: Vec<ToolExecRecord>) -> Self {
        let mut rows = BTreeMap::new();
        for rec in records {
            rows.entry(rec.idempotency_key.0).or_insert(rec);
        }
        Self { rows }
    }
}

/// `/goal` autonomous loop guard (`V-AGT-22`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalLoopGuard {
    pub max_rounds: u32,
    pub max_stalls: u32,
    pub rounds: u32,
    pub consecutive_stalls: u32,
}

impl Default for GoalLoopGuard {
    fn default() -> Self {
        Self {
            max_rounds: V01_GOAL_MAX_ROUNDS,
            max_stalls: V01_GOAL_MAX_STALLS,
            rounds: 0,
            consecutive_stalls: 0,
        }
    }
}

impl GoalLoopGuard {
    /// Returns a durable snapshot for daemon restarts.
    pub fn snapshot(&self) -> Self {
        self.clone()
    }

    /// Restores a durable [`GoalLoopGuard`] snapshot for `/goal` clamped to `v0.1.0` caps.
    pub fn from_snapshot(snap: Self) -> Self {
        Self::from_snapshot_with_cap(snap, V01_GOAL_MAX_ROUNDS)
    }

    /// Restores a durable [`GoalLoopGuard`] snapshot clamped to `1..=max_rounds_cap`.
    pub fn from_snapshot_with_cap(mut snap: Self, max_rounds_cap: u32) -> Self {
        snap.max_rounds = snap.max_rounds.clamp(1, max_rounds_cap.max(1));
        snap.max_stalls = snap.max_stalls.clamp(1, V01_GOAL_MAX_STALLS);
        snap
    }

    /// Advances one loop round and halts on round cap or stall cap.
    pub fn record_round(&mut self, made_progress: bool) -> Result<(), AgentError> {
        self.rounds = self.rounds.saturating_add(1);
        if self.rounds > self.max_rounds {
            return Err(AgentError::GoalHalted {
                reason: format!("round cap {} exceeded", self.max_rounds),
            });
        }
        if made_progress {
            self.consecutive_stalls = 0;
        } else {
            self.consecutive_stalls = self.consecutive_stalls.saturating_add(1);
            if self.consecutive_stalls >= self.max_stalls {
                return Err(AgentError::GoalHalted {
                    reason: format!("stalled for {} turns", self.consecutive_stalls),
                });
            }
        }
        Ok(())
    }
}

/// Maximum consecutive `PTC` syntax/static/unknown-tool diagnostics before direct-tool fallback.
pub const MAX_PTC_SYNTAX_STREAK: u32 = 2;

/// Durable snapshot for [`LoopThrashGuard`] persisted across restarts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopThrashSnapshot {
    pub last_error_hash: Option<[u8; 32]>,
    pub identical_error_count: u32,
    pub edit_revert_cycles: u32,
    #[serde(default)]
    pub ptc_syntax_error_streak: u32,
}

/// Intra-task loop-thrash detector (`V-AGT-25`).
#[derive(Debug, Default)]
pub struct LoopThrashGuard {
    last_error_hash: Option<[u8; 32]>,
    identical_error_count: u32,
    edit_revert_cycles: u32,
    ptc_syntax_error_streak: u32,
}

impl LoopThrashGuard {
    /// Creates an empty loop-thrash detector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures a durable snapshot of error and edit-revert counters.
    pub fn snapshot(&self) -> LoopThrashSnapshot {
        LoopThrashSnapshot {
            last_error_hash: self.last_error_hash,
            identical_error_count: self.identical_error_count,
            edit_revert_cycles: self.edit_revert_cycles,
            ptc_syntax_error_streak: self.ptc_syntax_error_streak,
        }
    }

    /// Restores a [`LoopThrashGuard`] from a persisted snapshot.
    pub fn from_snapshot(snap: LoopThrashSnapshot) -> Self {
        Self {
            last_error_hash: snap.last_error_hash,
            identical_error_count: snap.identical_error_count,
            edit_revert_cycles: snap.edit_revert_cycles,
            ptc_syntax_error_streak: snap.ptc_syntax_error_streak,
        }
    }

    /// Records one `PTC` diagnostic and returns `true` when `2` consecutive syntax/static/unknown-tool
    /// errors activate direct core tool fallback.
    pub fn record_ptc_syntax_error(&mut self, code: srx_proto::ptc::PtcDiagCode) -> bool {
        if matches!(
            code,
            srx_proto::ptc::PtcDiagCode::E001UnsupportedSyntax
                | srx_proto::ptc::PtcDiagCode::E002DynamicToolLookup
                | srx_proto::ptc::PtcDiagCode::E003UnknownTool
        ) {
            self.ptc_syntax_error_streak = self.ptc_syntax_error_streak.saturating_add(1);
            return self.ptc_syntax_error_streak >= MAX_PTC_SYNTAX_STREAK;
        }
        false
    }

    /// Resets the consecutive `PTC` syntax/static/unknown-tool error streak after a clean run.
    pub fn reset_ptc_syntax_streak(&mut self) {
        self.ptc_syntax_error_streak = 0;
    }

    /// Returns `true` when direct core tool fallback is active due to repeated `PTC` errors.
    pub fn ptc_fallback_active(&self) -> bool {
        self.ptc_syntax_error_streak >= MAX_PTC_SYNTAX_STREAK
    }

    /// Records one error digest and halts after `3` consecutive identical hashes.
    pub fn record_error(&mut self, error_hash: [u8; 32]) -> Result<(), AgentError> {
        if self.last_error_hash == Some(error_hash) {
            self.identical_error_count = self.identical_error_count.saturating_add(1);
        } else {
            self.last_error_hash = Some(error_hash);
            self.identical_error_count = 1;
        }
        if self.identical_error_count >= MAX_IDENTICAL_ERRORS {
            return Err(AgentError::LoopThrash {
                reason: format!("{} identical error hashes", self.identical_error_count),
            });
        }
        Ok(())
    }

    /// Records one edit-revert cycle and halts after `4` cycles.
    pub fn record_edit_revert(&mut self) -> Result<(), AgentError> {
        self.edit_revert_cycles = self.edit_revert_cycles.saturating_add(1);
        if self.edit_revert_cycles >= MAX_EDIT_REVERT_CYCLES {
            return Err(AgentError::LoopThrash {
                reason: format!("{} edit-revert cycles", self.edit_revert_cycles),
            });
        }
        Ok(())
    }
}

/// Policy for origin pins and Azure API version fallback (`V-AGT-23`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeOriginPolicy {
    pub kind: ForgeKind,
    pub pinned_origin: String,
    pub api_version: String,
}

impl ForgeOriginPolicy {
    /// Rejects redirects that leave `pinned_origin`.
    pub fn check_redirect(&self, target_url: &str) -> Result<(), AgentError> {
        let Some(pinned) = parse_origin(&self.pinned_origin) else {
            return Err(AgentError::OriginMismatch {
                target: target_url.to_owned(),
            });
        };
        let Some(target) = parse_origin(target_url) else {
            return Err(AgentError::OriginMismatch {
                target: target_url.to_owned(),
            });
        };
        if pinned != target {
            return Err(AgentError::OriginMismatch {
                target: target_url.to_owned(),
            });
        }
        Ok(())
    }

    /// Returns fallback versions for the Azure DevOps API (`7.1 -> 6.1 -> 5.1`).
    pub fn azure_fallback_version(current: &str) -> Option<&'static str> {
        match current {
            "7.1" => Some("6.1"),
            "6.1" => Some("5.1"),
            _ => None,
        }
    }
}

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn parse_strict_origin_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn is_valid_origin_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
        || host.contains(':')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_origin(url: &str) -> Option<(String, String, u16)> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c == '\0' || c.is_whitespace() || c.is_control() || is_bidi_or_invisible(c))
    {
        return None;
    }
    let (scheme_raw, rest) = url.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return None,
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let (host_raw, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        let ip = ipv6.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_str = tail.strip_prefix(':')?;
            parse_strict_origin_port(port_str)?
        };
        (format!("[{ip}]"), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if !is_valid_origin_host(h) {
            return None;
        }
        let p = parse_strict_origin_port(port_str)?;
        (h.to_owned(), p)
    } else {
        if !is_valid_origin_host(authority) {
            return None;
        }
        (authority.to_owned(), default_port)
    };
    Some((scheme, host_raw.to_ascii_lowercase(), port))
}

/// Validation outcome for a `/report` draft (`V-AGT-27`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportRoute {
    OfflineBundle { body_sha256: Sha256Digest },
    ReadyToSubmit { body_sha256: Sha256Digest },
}

/// Guards `/report` payloads against secret leakage, unconfirmed bodies, and airgap egress (`V-AGT-27`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ReportDraftGuard;

impl ReportDraftGuard {
    /// Computes canonical SHA-256 digest of a report body.
    pub fn body_digest(body: &str) -> Sha256Digest {
        let digest = Sha256::digest(body.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Sha256Digest(out)
    }

    /// Validates secret redaction, digest confirmation, and egress mode.
    pub fn validate(
        draft: &ReportDraft,
        confirmed_sha256: &Sha256Digest,
        egress_tier: EgressTier,
    ) -> Result<ReportRoute, AgentError> {
        let matcher = cached_secret_matcher();
        if matches!(
            matcher.scan(draft.rendered_body.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || matches!(
            matcher.scan(draft.title.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || draft
            .crate_scope
            .as_deref()
            .is_some_and(|s| matches!(matcher.scan(s.as_bytes()), ScrubStatus::SecretFound { .. }))
            || draft
                .labels
                .iter()
                .any(|l| matches!(matcher.scan(l.as_bytes()), ScrubStatus::SecretFound { .. }))
        {
            return Err(AgentError::SecretBlocked);
        }

        let actual = draft.body_sha256();
        if &actual != confirmed_sha256 {
            return Err(AgentError::DigestMismatch);
        }

        if egress_tier == EgressTier::AirgapLocal {
            Ok(ReportRoute::OfflineBundle {
                body_sha256: actual,
            })
        } else {
            Ok(ReportRoute::ReadyToSubmit {
                body_sha256: actual,
            })
        }
    }
}

/// Input specification for one `v0.1.0` two-stage blind `/hyperplan` run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyperplanRequest {
    pub topic: String,
    pub epic: Option<String>,
    pub egress_tier: EgressTier,
    pub private_repo_snippets: Vec<String>,
    pub external_query: Option<String>,
    pub dry_run: bool,
}

/// Stage 1 scout output that pairs a raw transcript with a sanitized Stage 1b brief.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoutArtifact {
    pub scout_id: String,
    pub external: bool,
    pub raw_transcript: String,
    pub sanitized_brief: String,
}

/// Blind Stage 2 cold audit input constructed strictly from sanitized briefs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage2AuditInput {
    pub topic: String,
    pub brief_cas_digests: Vec<ContentDigest>,
    pub sanitized_briefs: Vec<String>,
}

/// Deterministic output produced by [`HyperplanRuntime::execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyperplanOutcome {
    pub stage1_raw_cas_digests: Vec<ContentDigest>,
    pub stage1b_brief_cas_digests: Vec<ContentDigest>,
    pub stage2_prompt: String,
    pub verify_receipt_ext_jcs: String,
    pub availability_hold: bool,
    pub systemic_fault_increment: bool,
    pub tainted_sources: Vec<ContentDigest>,
}

/// Clean-room two-stage blind `/hyperplan` runtime (`V-SWM-02`, `V-SWM-04`, `V-SWM-06`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HyperplanRuntime;

impl HyperplanRuntime {
    /// Builds an outbound query for External Scouts with no private repository context.
    pub fn build_external_scout_prompt(req: &HyperplanRequest) -> Result<String, AgentError> {
        let query = req
            .external_query
            .as_deref()
            .unwrap_or(req.topic.as_str())
            .trim();
        let matcher = cached_secret_matcher();
        if matcher.scan(query.as_bytes()) != ScrubStatus::Clean {
            return Err(AgentError::SecretBlocked);
        }
        let norm_query = normalize_snippet(query);
        for snippet in &req.private_repo_snippets {
            let norm_snip = normalize_snippet(snippet);
            if !norm_snip.is_empty() && norm_query.contains(&norm_snip) {
                return Err(AgentError::PolicyDenied {
                    reason: "private repo snippet leaked into external scout query".to_owned(),
                });
            }
        }
        Ok(format!(
            "Public literature and specification research query (zero private repo context): {query}"
        ))
    }

    /// Executes the two-stage blind firewall pipeline and stores raw transcripts only in CAS.
    pub fn execute(
        req: &HyperplanRequest,
        cas: &MemoryCasStore,
        scouts: &[ScoutArtifact],
    ) -> Result<HyperplanOutcome, AgentError> {
        let matcher = cached_secret_matcher();
        let airgap = req.egress_tier == EgressTier::AirgapLocal;
        let mut availability_hold = airgap;

        if matcher.scan(req.topic.as_bytes()) != ScrubStatus::Clean {
            return Err(AgentError::SecretBlocked);
        }
        if !airgap && scouts.iter().any(|s| s.external) {
            let _ = Self::build_external_scout_prompt(req)?;
        }

        // Validate scout IDs, secret scans, and private snippet isolation before CAS writes.
        let norm_snippets: Vec<String> = req
            .private_repo_snippets
            .iter()
            .map(|s| normalize_snippet(s))
            .filter(|s| !s.is_empty())
            .collect();
        for scout in scouts {
            if airgap && scout.external {
                continue;
            }
            if matcher.scan(scout.scout_id.as_bytes()) != ScrubStatus::Clean
                || matcher.scan(scout.sanitized_brief.as_bytes()) != ScrubStatus::Clean
            {
                return Err(AgentError::SecretBlocked);
            }
            if scout.external {
                let norm_brief = normalize_snippet(&scout.sanitized_brief);
                if norm_snippets
                    .iter()
                    .any(|s| norm_brief.contains(s.as_str()))
                {
                    return Err(AgentError::PolicyDenied {
                        reason: "private repo snippet leaked into external scout brief".to_owned(),
                    });
                }
            }
        }

        let mut stage1_raw_cas_digests = Vec::new();
        let mut stage1b_brief_cas_digests = Vec::new();
        let mut sanitized_briefs = Vec::new();
        let mut tainted_sources = Vec::new();

        for scout in scouts {
            if airgap && scout.external {
                availability_hold = true;
                continue;
            }
            let raw_digest = cas.put_sync(scout.raw_transcript.as_bytes())?.0;
            stage1_raw_cas_digests.push(raw_digest);

            let brief_digest = cas.put_sync(scout.sanitized_brief.as_bytes())?.0;
            stage1b_brief_cas_digests.push(brief_digest);
            if scout.external {
                tainted_sources.push(brief_digest);
            }
            sanitized_briefs.push(format!("[{}] {}", scout.scout_id, scout.sanitized_brief));
        }

        let audit_input = Stage2AuditInput {
            topic: req.topic.clone(),
            brief_cas_digests: stage1b_brief_cas_digests.clone(),
            sanitized_briefs,
        };

        let mut stage2_prompt = format!(
            "Stage 2 blind cold audit\nTopic: {}\nBriefs:\n",
            audit_input.topic
        );
        for brief in &audit_input.sanitized_briefs {
            stage2_prompt.push_str("- ");
            stage2_prompt.push_str(brief);
            stage2_prompt.push('\n');
        }

        let brief_hex: Vec<String> = audit_input
            .brief_cas_digests
            .iter()
            .map(|d| digest_hex(&d.0))
            .collect();
        let verify_receipt_ext_jcs = srx_kernel::to_jcs(&serde_json::json!({
            "stage": "stage2",
            "blind_firewall": true,
            "input_cas_digests": brief_hex,
            "availability_hold": availability_hold,
        }))
        .map_err(|e| AgentError::PolicyDenied {
            reason: format!("jcs serialize failed: {e}"),
        })?;

        Ok(HyperplanOutcome {
            stage1_raw_cas_digests,
            stage1b_brief_cas_digests,
            stage2_prompt,
            verify_receipt_ext_jcs,
            availability_hold,
            systemic_fault_increment: false,
            tainted_sources,
        })
    }

    /// Verifies that no raw Stage 1 transcript or raw CAS digest leaked into Stage 2 outputs.
    pub fn assert_blind_firewall_intact(
        outcome: &HyperplanOutcome,
        raw_transcripts: &[&str],
    ) -> Result<(), AgentError> {
        for raw in raw_transcripts {
            if !raw.is_empty()
                && (outcome.stage2_prompt.contains(raw)
                    || outcome.verify_receipt_ext_jcs.contains(raw))
            {
                return Err(AgentError::PolicyDenied {
                    reason: "raw stage1 transcript leaked into stage2".to_owned(),
                });
            }
        }
        for raw_digest in &outcome.stage1_raw_cas_digests {
            let hex = digest_hex(&raw_digest.0);
            if outcome.verify_receipt_ext_jcs.contains(&hex) || outcome.stage2_prompt.contains(&hex)
            {
                return Err(AgentError::PolicyDenied {
                    reason: "raw stage1 CAS digest leaked into stage2 output".to_owned(),
                });
            }
        }
        Ok(())
    }
}

fn normalize_snippet(input: &str) -> String {
    input
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

fn derive_worker_plan_key(topic: &str, existing_keys: &[String]) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in topic.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            slug.push(lower);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 20 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    let base = if trimmed.is_empty() {
        "t-proposal".to_owned()
    } else {
        format!("t-{trimmed}")
    };
    let base_valid = if srx_kernel::is_valid_plan_key(&base) {
        base
    } else {
        "t-proposal".to_owned()
    };
    if !existing_keys.iter().any(|k| k == &base_valid) {
        return base_valid;
    }
    for suffix in 2u32..=999 {
        let suffix_s = format!("-{suffix}");
        let mut prefix = base_valid.clone();
        let max_base = 32usize.saturating_sub(suffix_s.len());
        while prefix.len() > max_base {
            prefix.pop();
        }
        let candidate = format!("{}{}", prefix.trim_end_matches('-'), suffix_s);
        if srx_kernel::is_valid_plan_key(&candidate)
            && !existing_keys.iter().any(|k| k == &candidate)
        {
            return candidate;
        }
    }
    base_valid
}

fn derive_uuidv7_id(topic: &str, key: &str, now_ns: i64) -> srx_proto::PlanItemId {
    let ms = if now_ns <= 0 {
        1u64
    } else {
        (now_ns as u64) / 1_000_000
    };
    let mut hasher = Sha256::new();
    hasher.update(b"srx.hyperplan.uuidv7.v1");
    hasher.update(now_ns.to_le_bytes());
    hasher.update(key.as_bytes());
    hasher.update(topic.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    let ts_bytes = ms.to_be_bytes();
    bytes[..6].copy_from_slice(&ts_bytes[2..8]);
    bytes[6..16].copy_from_slice(&digest[..10]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70; // RFC 9562 version 7
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 9562 variant 10
    srx_proto::PlanItemId(bytes)
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Runs the two-stage blind `/hyperplan` worker pipeline and synthesizes a validated [`srx_proto::PlanProposalBatch`].
pub fn execute_hyperplan_worker(
    req: &srx_proto::HyperplanWorkerRequest,
    now_ns: i64,
) -> Result<srx_proto::HyperplanWorkerResponse, AgentError> {
    let topic_trimmed = req.topic.trim();
    let topic = if topic_trimmed.is_empty() {
        "Hyperplan proposal"
    } else {
        topic_trimmed
    };

    let mut private_repo_snippets = Vec::new();
    for node in req.map_nodes.iter().take(16) {
        let path = node.file_path.trim();
        if !path.is_empty() && path.contains('/') {
            private_repo_snippets.push(path.to_owned());
        }
    }
    private_repo_snippets.sort();
    private_repo_snippets.dedup();

    let hp_req = HyperplanRequest {
        topic: topic.to_owned(),
        epic: req.epic.clone(),
        egress_tier: req.egress_tier,
        private_repo_snippets,
        external_query: Some(topic.to_owned()),
        dry_run: req.dry_run,
    };

    let mut arch_raw = format!("stage1_raw_local_arch topic={topic}\n");
    let mut arch_paths = Vec::new();
    for node in req.map_nodes.iter().take(8) {
        let entry = format!("{}:{}", node.file_path, node.line.max(1));
        arch_raw.push_str("raw_node=");
        arch_raw.push_str(&entry);
        arch_raw.push('\n');
        arch_paths.push(entry);
    }
    let arch_brief = if arch_paths.is_empty() {
        format!("Scoped architecture brief for topic: {topic}.")
    } else {
        format!(
            "Scoped architecture brief for topic: {topic}. Relevant paths: {}.",
            arch_paths.join(", ")
        )
    };

    let key = derive_worker_plan_key(topic, &req.existing_keys);
    let verify_raw = format!(
        "stage1_raw_local_verify existing_count={} candidate_key={key}\n",
        req.existing_keys.len()
    );
    let verify_brief = format!(
        "Validation brief: derived non-colliding key {key} across {} existing items.",
        req.existing_keys.len()
    );

    let mut scouts = vec![
        ScoutArtifact {
            scout_id: "local-arch-scout".to_owned(),
            external: false,
            raw_transcript: arch_raw,
            sanitized_brief: arch_brief,
        },
        ScoutArtifact {
            scout_id: "local-verify-scout".to_owned(),
            external: false,
            raw_transcript: verify_raw,
            sanitized_brief: verify_brief,
        },
    ];

    let ext_raw = if req.egress_tier == EgressTier::AirgapLocal {
        "stage1_raw_external_skipped_airgap".to_owned()
    } else {
        let ext_prompt = HyperplanRuntime::build_external_scout_prompt(&hp_req)?;
        format!("stage1_raw_external_query={ext_prompt}")
    };
    scouts.push(ScoutArtifact {
        scout_id: "external-spec-scout".to_owned(),
        external: true,
        raw_transcript: ext_raw,
        sanitized_brief: format!("Public spec research summary for topic: {topic}."),
    });

    let cas = MemoryCasStore::new();
    let outcome = HyperplanRuntime::execute(&hp_req, &cas, &scouts)?;
    let raw_refs: Vec<&str> = scouts.iter().map(|s| s.raw_transcript.as_str()).collect();
    HyperplanRuntime::assert_blind_firewall_intact(&outcome, &raw_refs)?;

    let verify_receipt_ext_jcs = if req.council {
        let arch_claim = scouts[0].sanitized_brief.clone();
        let verify_claim = scouts[1].sanitized_brief.clone();
        let drafts = vec![
            CouncilSeatDraft {
                speaker_id: "seat_arch".to_owned(),
                round: 1,
                raw_debate_transcript: format!("council_raw_debate_r1 seat_arch reviewed {topic}"),
                artifact_claims: vec![arch_claim],
            },
            CouncilSeatDraft {
                speaker_id: "seat_verify".to_owned(),
                round: 2,
                raw_debate_transcript: format!("council_raw_debate_r2 seat_verify audited {topic}"),
                artifact_claims: vec![verify_claim],
            },
        ];
        let council_cfg = CouncilConfig {
            rounds: 2,
            local_private: req.egress_tier == EgressTier::AirgapLocal,
            egm_lenses: 4,
            total_budget_micro_usd: 1_000,
            total_time_ms: 10_000,
            debate_spent_micro_usd: 600,
            debate_elapsed_ms: 6_000,
        };
        let council_outcome = CouncilRuntime::execute(
            &SwarmRoleRegistry::with_toggles(false, true),
            &council_cfg,
            topic,
            &cas,
            &drafts,
        )?;
        let debate_refs: Vec<&str> = drafts
            .iter()
            .map(|d| d.raw_debate_transcript.as_str())
            .collect();
        CouncilRuntime::assert_debate_firewall_intact(
            &council_outcome,
            &["seat_arch", "seat_verify"],
            &debate_refs,
        )?;
        council_outcome.verify_receipt_ext_jcs
    } else {
        outcome.verify_receipt_ext_jcs
    };

    let title = truncate_utf8_bytes(topic, srx_kernel::MAX_TITLE_BYTES);
    let epic = req
        .epic
        .as_deref()
        .filter(|ep| srx_kernel::is_valid_plan_key(ep))
        .map(str::to_owned);
    let id = derive_uuidv7_id(topic, &key, now_ns);
    let entries = vec![srx_proto::PlanProposalEntry {
        expected_blake3: None,
        op: srx_proto::PlanOp::CreateTask {
            id,
            key,
            kind: srx_proto::PlanKind::Task,
            title,
            priority: Some(srx_proto::PlanPriority::P2),
            epic,
            depends_on: Vec::new(),
            labels: vec!["hyperplan".to_owned()],
            body_cas: outcome.stage1b_brief_cas_digests.first().copied(),
        },
    }];
    let bundle_blake3 =
        srx_kernel::DefaultPlanEngine::compute_bundle_blake3(&entries, &outcome.tainted_sources)
            .map_err(|e| AgentError::PolicyDenied {
                reason: format!("compute_bundle_blake3 failed: {e}"),
            })?;
    let batch = srx_proto::PlanProposalBatch {
        entries,
        tainted_sources: outcome.tainted_sources.clone(),
        bundle_blake3,
    };
    srx_kernel::DefaultPlanEngine
        .validate_proposal_batch(&batch, &[], &BTreeMap::new())
        .map_err(|conflicts| AgentError::PolicyDenied {
            reason: format!(
                "synthesized batch failed validation ({} conflicts)",
                conflicts.len()
            ),
        })?;

    Ok(srx_proto::HyperplanWorkerResponse {
        batch,
        stage1_raw_cas_digests: outcome.stage1_raw_cas_digests,
        stage1b_brief_cas_digests: outcome.stage1b_brief_cas_digests,
        verify_receipt_ext_jcs,
        availability_hold: outcome.availability_hold,
        systemic_fault_increment: outcome.systemic_fault_increment,
    })
}

/// Dispatches an inference intent stream to `srxd` over `worker.sock` without linking `srx-llm`.
pub async fn dispatch_intent(
    client: &crate::ipc::AgentIpcClient,
    req: srx_proto::LlmInferRequest,
    trace_ctx: Option<(srx_proto::TraceId, srx_proto::SpanId)>,
) -> Result<tokio::sync::mpsc::Receiver<Result<srx_proto::LlmInferChunk, AgentError>>, AgentError> {
    client.infer_stream(req, trace_ctx).await
}

/// Maximum byte length persisted in [`srx_proto::FailureDigestHandoff::summary`] (`FF-135`).
pub const MAX_FAILURE_DIGEST_SUMMARY_BYTES: usize = 512;

/// Durable snapshot for [`UnifiedLoopDriver`] across daemon restarts and worktree reverts (`FF-135`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedLoopSnapshot {
    pub task_key: String,
    pub config: srx_proto::LoopConfigDto,
    pub generation: u32,
    pub attempt: u32,
    pub current_session: SessionId,
    pub spent_micro_usd: u64,
    pub goal_guard: GoalLoopGuard,
    pub thrash_guard: LoopThrashSnapshot,
    pub terminal: bool,
}

/// Outcome returned by [`UnifiedLoopDriver::record_verify_result`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedLoopStepOutcome {
    Converged {
        generation: u32,
        exit_code: i32,
    },
    RetryInnerAttempt {
        generation: u32,
        attempt: u32,
    },
    NextGeneration {
        next_generation: u32,
        fresh_session_id: SessionId,
        handoff: srx_proto::FailureDigestHandoff,
    },
    Halted {
        reason: String,
    },
}

impl UnifiedLoopStepOutcome {
    /// Returns `true` strictly for terminal outcomes eligible for `rolling_clean_window`.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Converged { .. } | Self::Halted { .. })
    }
}

/// Unified persistent `/loop` convergence driver merging `FF-023` `/goal` (`FF-135`).
#[derive(Debug)]
pub struct UnifiedLoopDriver {
    task_key: String,
    config: srx_proto::LoopConfigDto,
    generation: u32,
    attempt: u32,
    current_session: SessionId,
    spent_micro_usd: u64,
    goal_guard: GoalLoopGuard,
    thrash_guard: LoopThrashGuard,
    terminal: bool,
}

impl UnifiedLoopDriver {
    /// Creates a new driver and requires a non-empty deterministic `Bucket D` `--verify` command.
    pub fn new(
        task_key: impl Into<String>,
        mut config: srx_proto::LoopConfigDto,
        initial_session: SessionId,
    ) -> Result<Self, AgentError> {
        if config.verify_cmd.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "unified /loop requires non-empty --verify command".to_owned(),
            });
        }
        config.max_generations = config
            .max_generations
            .clamp(1, srx_kernel::MAX_LOOP_GENERATIONS);
        config.max_attempts_per_generation = config
            .max_attempts_per_generation
            .clamp(1, srx_kernel::WORK_ATTEMPT_CAP);
        config.max_stalls = config.max_stalls.clamp(1, V01_GOAL_MAX_STALLS);
        let goal_guard = GoalLoopGuard {
            max_rounds: config.max_generations,
            max_stalls: config.max_stalls,
            rounds: 0,
            consecutive_stalls: 0,
        };
        Ok(Self {
            task_key: task_key.into(),
            config,
            generation: 1,
            attempt: 0,
            current_session: initial_session,
            spent_micro_usd: 0,
            goal_guard,
            thrash_guard: LoopThrashGuard::new(),
            terminal: false,
        })
    }

    /// Captures a durable snapshot for persistence in `srx-kernel.db`.
    pub fn snapshot(&self) -> UnifiedLoopSnapshot {
        UnifiedLoopSnapshot {
            task_key: self.task_key.clone(),
            config: self.config.clone(),
            generation: self.generation,
            attempt: self.attempt,
            current_session: self.current_session,
            spent_micro_usd: self.spent_micro_usd,
            goal_guard: self.goal_guard.snapshot(),
            thrash_guard: self.thrash_guard.snapshot(),
            terminal: self.terminal,
        }
    }

    /// Restores a [`UnifiedLoopDriver`] from a persisted snapshot with caps re-enforced.
    pub fn from_snapshot(mut snap: UnifiedLoopSnapshot) -> Result<Self, AgentError> {
        if snap.config.verify_cmd.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "unified /loop snapshot missing verify_cmd".to_owned(),
            });
        }
        snap.config.max_generations = snap
            .config
            .max_generations
            .clamp(1, srx_kernel::MAX_LOOP_GENERATIONS);
        snap.config.max_attempts_per_generation = snap
            .config
            .max_attempts_per_generation
            .clamp(1, srx_kernel::WORK_ATTEMPT_CAP);
        snap.config.max_stalls = snap.config.max_stalls.clamp(1, V01_GOAL_MAX_STALLS);
        let mut goal_guard =
            GoalLoopGuard::from_snapshot_with_cap(snap.goal_guard, snap.config.max_generations);
        goal_guard.max_stalls = snap.config.max_stalls;
        Ok(Self {
            task_key: snap.task_key,
            config: snap.config,
            generation: snap.generation.max(1),
            attempt: snap.attempt,
            current_session: snap.current_session,
            spent_micro_usd: snap.spent_micro_usd,
            goal_guard,
            thrash_guard: LoopThrashGuard::from_snapshot(snap.thrash_guard),
            terminal: snap.terminal,
        })
    }

    /// Records one edit-revert cycle and halts after `MAX_EDIT_REVERT_CYCLES` (`4`).
    pub fn record_edit_revert(&mut self) -> Result<(), AgentError> {
        if let Err(err) = self.thrash_guard.record_edit_revert() {
            self.terminal = true;
            return Err(err);
        }
        Ok(())
    }

    /// Processes one deterministic `--verify` command outcome and advances retry/generation state.
    pub fn record_verify_result(
        &mut self,
        exit_code: i32,
        made_progress: bool,
        error_summary: &str,
        failing_paths: Vec<String>,
        step_cost_micro_usd: u64,
    ) -> Result<UnifiedLoopStepOutcome, AgentError> {
        if self.terminal {
            return Ok(UnifiedLoopStepOutcome::Halted {
                reason: "loop already reached terminal state".to_owned(),
            });
        }
        self.spent_micro_usd = self.spent_micro_usd.saturating_add(step_cost_micro_usd);
        if self.spent_micro_usd > self.config.task_usd_cap_micros {
            self.terminal = true;
            return Ok(UnifiedLoopStepOutcome::Halted {
                reason: format!(
                    "TaskUsdCap exceeded ({} > {} micro-USD)",
                    self.spent_micro_usd, self.config.task_usd_cap_micros
                ),
            });
        }
        if exit_code == 0 {
            self.terminal = true;
            return Ok(UnifiedLoopStepOutcome::Converged {
                generation: self.generation,
                exit_code: 0,
            });
        }
        if cached_secret_matcher().scan(error_summary.as_bytes()) != ScrubStatus::Clean {
            return Err(AgentError::SecretBlocked);
        }

        let err_digest = Sha256::digest(error_summary.as_bytes());
        let mut error_hash = [0u8; 32];
        error_hash.copy_from_slice(&err_digest);
        if let Err(err) = self.thrash_guard.record_error(error_hash) {
            self.terminal = true;
            return Ok(UnifiedLoopStepOutcome::Halted {
                reason: err.to_string(),
            });
        }

        self.attempt = self.attempt.saturating_add(1);
        if self.attempt < self.config.max_attempts_per_generation {
            return Ok(UnifiedLoopStepOutcome::RetryInnerAttempt {
                generation: self.generation,
                attempt: self.attempt,
            });
        }

        if let Err(err) = self.goal_guard.record_round(made_progress) {
            self.terminal = true;
            return Ok(UnifiedLoopStepOutcome::Halted {
                reason: err.to_string(),
            });
        }
        let prev_gen = self.generation;
        let prev_attempt = self.attempt;
        if prev_gen >= self.config.max_generations {
            self.terminal = true;
            return Ok(UnifiedLoopStepOutcome::Halted {
                reason: format!("generation cap {} reached", self.config.max_generations),
            });
        }

        let next_generation = prev_gen.saturating_add(1);
        let mut hasher = Sha256::new();
        hasher.update(b"srx.loop.session.v1");
        hasher.update(self.task_key.as_bytes());
        hasher.update(next_generation.to_le_bytes());
        hasher.update(self.current_session.0);
        let sess_digest = hasher.finalize();
        let mut sess_bytes = [0u8; 16];
        sess_bytes.copy_from_slice(&sess_digest[..16]);
        let fresh_session_id = SessionId(sess_bytes);

        let handoff = srx_proto::FailureDigestHandoff {
            task_key: self.task_key.clone(),
            generation: prev_gen,
            attempt: prev_attempt,
            exit_code,
            error_hash,
            summary: truncate_utf8_bytes(error_summary, MAX_FAILURE_DIGEST_SUMMARY_BYTES),
            failing_paths,
        };
        self.generation = next_generation;
        self.attempt = 0;
        self.current_session = fresh_session_id;
        Ok(UnifiedLoopStepOutcome::NextGeneration {
            next_generation,
            fresh_session_id,
            handoff,
        })
    }
}

/// Hard ceiling for opt-in `--council` Stage 1b debate rounds (`FF-136`).
pub const COUNCIL_MAX_ROUNDS: u8 = 2;
/// Hard seat cap under `LocalPrivate` routing (`FF-136`).
pub const COUNCIL_LOCAL_MAX_SEATS: usize = 2;
/// Hard `egm_lenses` cap under `LocalPrivate` routing (`FF-136`).
pub const COUNCIL_LOCAL_MAX_LENSES: usize = 4;
/// Mandatory minimum budget and wall-time share reserved for Stage 2 Cold Audit (`FF-136`).
pub const COUNCIL_COLD_AUDIT_RESERVE_PCT: u64 = 30;

/// Configuration for opt-in `--council` Stage 1b Debate-to-Artifact Firewall (`FF-136`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilConfig {
    pub rounds: u8,
    pub local_private: bool,
    pub egm_lenses: usize,
    pub total_budget_micro_usd: u64,
    pub total_time_ms: u64,
    pub debate_spent_micro_usd: u64,
    pub debate_elapsed_ms: u64,
}

/// One seat draft produced during opt-in `--council` debate (`FF-136`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilSeatDraft {
    pub speaker_id: String,
    pub round: u8,
    pub raw_debate_transcript: String,
    pub artifact_claims: Vec<String>,
}

/// Output emitted by the deterministic zero-LLM Debate-to-Artifact Firewall (`FF-136`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilFirewallOutcome {
    pub input_cas_digests: Vec<ContentDigest>,
    pub excluded_debate_digests: Vec<ContentDigest>,
    pub stage2_prompt: String,
    pub verify_receipt_ext_jcs: String,
    pub stage2_budget_reserve_micro_usd: u64,
    pub stage2_time_reserve_ms: u64,
}

/// Deterministic zero-LLM Debate-to-Artifact Firewall for opt-in `--council` (`FF-136`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CouncilRuntime;

impl CouncilRuntime {
    /// Enforces role toggle, round/seat/lens caps, 30% cold-audit reserve, and speaker stripping.
    pub fn execute(
        roles: &SwarmRoleRegistry,
        cfg: &CouncilConfig,
        topic: &str,
        cas: &MemoryCasStore,
        drafts: &[CouncilSeatDraft],
    ) -> Result<CouncilFirewallOutcome, AgentError> {
        if !roles.get(SwarmRoleId::Council).is_some_and(|r| r.enabled) {
            return Err(AgentError::PolicyDenied {
                reason: "Council role is disabled by default; opt in via UserGlobal config"
                    .to_owned(),
            });
        }
        if cfg.rounds == 0 || cfg.rounds > COUNCIL_MAX_ROUNDS {
            return Err(AgentError::PolicyDenied {
                reason: format!(
                    "council rounds {} out of allowed range 1..={COUNCIL_MAX_ROUNDS}",
                    cfg.rounds
                ),
            });
        }

        let mut distinct_speakers = BTreeSet::new();
        for draft in drafts {
            if draft.round == 0 || draft.round > cfg.rounds {
                return Err(AgentError::PolicyDenied {
                    reason: format!("draft round {} exceeds council round cap", draft.round),
                });
            }
            if draft.speaker_id.trim().is_empty() {
                return Err(AgentError::PolicyDenied {
                    reason: "council draft missing speaker_id".to_owned(),
                });
            }
            distinct_speakers.insert(draft.speaker_id.to_ascii_lowercase());
        }
        if cfg.local_private {
            if distinct_speakers.len() > COUNCIL_LOCAL_MAX_SEATS {
                return Err(AgentError::PolicyDenied {
                    reason: format!(
                        "LocalPrivate council caps seats at {COUNCIL_LOCAL_MAX_SEATS} (got {})",
                        distinct_speakers.len()
                    ),
                });
            }
            if cfg.egm_lenses > COUNCIL_LOCAL_MAX_LENSES {
                return Err(AgentError::PolicyDenied {
                    reason: format!(
                        "LocalPrivate council caps egm_lenses at {COUNCIL_LOCAL_MAX_LENSES} (got {})",
                        cfg.egm_lenses
                    ),
                });
            }
        }

        let stage2_budget_reserve_micro_usd = cfg
            .total_budget_micro_usd
            .saturating_mul(COUNCIL_COLD_AUDIT_RESERVE_PCT)
            .div_ceil(100);
        let stage2_time_reserve_ms = cfg
            .total_time_ms
            .saturating_mul(COUNCIL_COLD_AUDIT_RESERVE_PCT)
            .div_ceil(100);
        let max_debate_budget = cfg
            .total_budget_micro_usd
            .saturating_sub(stage2_budget_reserve_micro_usd);
        let max_debate_time = cfg.total_time_ms.saturating_sub(stage2_time_reserve_ms);
        if cfg.debate_spent_micro_usd > max_debate_budget {
            return Err(AgentError::PolicyDenied {
                reason: "council debate violated 30% Stage 2 cold-audit budget reserve".to_owned(),
            });
        }
        if cfg.debate_elapsed_ms > max_debate_time {
            return Err(AgentError::PolicyDenied {
                reason: "council debate violated 30% Stage 2 cold-audit time reserve".to_owned(),
            });
        }

        let matcher = cached_secret_matcher();
        if matcher.scan(topic.as_bytes()) != ScrubStatus::Clean {
            return Err(AgentError::SecretBlocked);
        }

        let speaker_lowers: Vec<String> = distinct_speakers.into_iter().collect();
        let mut clean_claims: BTreeSet<String> = BTreeSet::new();
        for draft in drafts {
            for raw_claim in &draft.artifact_claims {
                let claim = raw_claim.trim();
                if claim.is_empty() {
                    continue;
                }
                if matcher.scan(claim.as_bytes()) != ScrubStatus::Clean {
                    return Err(AgentError::SecretBlocked);
                }
                let claim_lower = claim.to_ascii_lowercase();
                if speaker_lowers.iter().any(|sp| claim_lower.contains(sp)) {
                    return Err(AgentError::PolicyDenied {
                        reason: "council artifact claim retains speaker identity".to_owned(),
                    });
                }
                clean_claims.insert(claim.to_owned());
            }
        }

        let mut excluded_debate_digests = Vec::new();
        for draft in drafts {
            let digest = cas.put_sync(draft.raw_debate_transcript.as_bytes())?.0;
            excluded_debate_digests.push(digest);
        }

        let mut input_cas_digests = Vec::new();
        let mut stage2_prompt = format!("Stage 2 blind cold audit\nTopic: {topic}\nClaims:\n");
        for claim in &clean_claims {
            let digest = cas.put_sync(claim.as_bytes())?.0;
            input_cas_digests.push(digest);
            stage2_prompt.push_str("- ");
            stage2_prompt.push_str(claim);
            stage2_prompt.push('\n');
        }

        let input_hex: Vec<String> = input_cas_digests.iter().map(|d| digest_hex(&d.0)).collect();
        let excluded_hex: Vec<String> = excluded_debate_digests
            .iter()
            .map(|d| digest_hex(&d.0))
            .collect();
        let verify_receipt_ext_jcs = srx_kernel::to_jcs(&serde_json::json!({
            "stage": "stage2",
            "debate_firewall": true,
            "cold_audit_reserve_pct": COUNCIL_COLD_AUDIT_RESERVE_PCT,
            "input_cas_digests": input_hex,
            "excluded_debate_digests": excluded_hex,
        }))
        .map_err(|e| AgentError::PolicyDenied {
            reason: format!("jcs serialize failed: {e}"),
        })?;

        Ok(CouncilFirewallOutcome {
            input_cas_digests,
            excluded_debate_digests,
            stage2_prompt,
            verify_receipt_ext_jcs,
            stage2_budget_reserve_micro_usd,
            stage2_time_reserve_ms,
        })
    }

    /// Asserts zero speaker IDs, raw debate transcripts, or excluded digests leaked to Stage 2.
    pub fn assert_debate_firewall_intact(
        outcome: &CouncilFirewallOutcome,
        speaker_ids: &[&str],
        raw_debates: &[&str],
    ) -> Result<(), AgentError> {
        let prompt_lower = outcome.stage2_prompt.to_ascii_lowercase();
        for sp in speaker_ids {
            if !sp.trim().is_empty() && prompt_lower.contains(&sp.to_ascii_lowercase()) {
                return Err(AgentError::PolicyDenied {
                    reason: "speaker identity leaked into Stage 2 prompt".to_owned(),
                });
            }
        }
        for raw in raw_debates {
            if !raw.is_empty() && outcome.stage2_prompt.contains(raw) {
                return Err(AgentError::PolicyDenied {
                    reason: "raw debate transcript leaked into Stage 2 prompt".to_owned(),
                });
            }
        }
        for excl in &outcome.excluded_debate_digests {
            if outcome.input_cas_digests.contains(excl) {
                return Err(AgentError::PolicyDenied {
                    reason: "excluded debate digest leaked into input_cas_digests".to_owned(),
                });
            }
            let hex = digest_hex(&excl.0);
            if outcome.stage2_prompt.contains(&hex) {
                return Err(AgentError::PolicyDenied {
                    reason: "excluded debate digest leaked into Stage 2 prompt".to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Read-only visual or UI inspection request gated by opt-in `Observer` role (`FF-136`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObserverInspectionRequest {
    pub artifact_label: String,
    pub caption: String,
    pub cas_digest: ContentDigest,
}

/// Fail-closed read-only guard for the disabled-by-default `Observer` role (`FF-136`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ObserverInspectionGuard;

impl ObserverInspectionGuard {
    /// Validates `Observer` opt-in enablement, read-only posture, and `SecretMatcher` scrubbing.
    pub fn validate_read_only(
        roles: &SwarmRoleRegistry,
        req: &ObserverInspectionRequest,
    ) -> Result<String, AgentError> {
        if !roles
            .get(SwarmRoleId::Observer)
            .is_some_and(|r| r.enabled && r.read_only)
        {
            return Err(AgentError::PolicyDenied {
                reason: "Observer role is disabled by default; opt in via UserGlobal config"
                    .to_owned(),
            });
        }
        let matcher = cached_secret_matcher();
        if matcher.scan(req.artifact_label.as_bytes()) != ScrubStatus::Clean
            || matcher.scan(req.caption.as_bytes()) != ScrubStatus::Clean
        {
            return Err(AgentError::SecretBlocked);
        }
        let label = truncate_utf8_bytes(req.artifact_label.trim(), 96);
        let caption = truncate_utf8_bytes(req.caption.trim(), 256);
        Ok(format!(
            "observer[{}] cas={}: {}",
            label,
            digest_hex(&req.cas_digest.0),
            caption
        ))
    }
}

/// Maximum wall-clock timeout for one `Bucket D` `--verify` subprocess invocation.
const WORKER_VERIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Maximum stdout or stderr bytes captured from one `Bucket D` `--verify` subprocess (`64 KiB`).
const MAX_VERIFY_STREAM_BYTES: u64 = 64 * 1024;
/// Maximum ticks executed by one `srx-agent loop-tick` worker invocation.
const MAX_WORKER_LOOP_TICKS: u32 = 32;
/// Maximum UTF-8 length of a `Bucket D` `verify_cmd`.
const MAX_VERIFY_CMD_BYTES: usize = 4_096;
/// Maximum parsed `argv` entries in one `Bucket D` `verify_cmd`.
const MAX_VERIFY_ARGS: usize = 64;
/// Maximum UTF-8 length of a worker `workspace_root` path.
const MAX_WORKSPACE_ROOT_BYTES: usize = 4_096;
const MAX_OWNED_GLOB_BYTES: usize = 256;

const FORBIDDEN_VERIFY_EXECUTABLES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "ash",
    "mksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "env",
    "sudo",
    "su",
    "doas",
    "eval",
    "exec",
    "nohup",
    "xargs",
];

fn validate_workspace_root_syntax(raw: &str) -> Result<&std::path::Path, AgentError> {
    if raw.trim().is_empty()
        || raw.len() > MAX_WORKSPACE_ROOT_BYTES
        || raw.chars().any(char::is_control)
    {
        return Err(AgentError::PolicyDenied {
            reason: "workspace_root is empty, oversized, or contains control characters".to_owned(),
        });
    }
    let path = std::path::Path::new(raw);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(AgentError::PolicyDenied {
            reason: "workspace_root must not contain parent traversal".to_owned(),
        });
    }
    Ok(path)
}

fn validate_workspace_root(raw: &str) -> Result<std::path::PathBuf, AgentError> {
    let path = validate_workspace_root_syntax(raw)?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| AgentError::PolicyDenied {
        reason: format!("workspace_root unavailable: {e}"),
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AgentError::PolicyDenied {
            reason: "workspace_root must be a non-symlink directory".to_owned(),
        });
    }
    Ok(path.to_path_buf())
}

/// Splits a deterministic `Bucket D` `--verify` command into `argv` without invoking a shell.
fn parse_verify_argv(cmd: &str) -> Result<Vec<String>, AgentError> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err(AgentError::PolicyDenied {
            reason: "verify_cmd must not be empty".to_owned(),
        });
    }
    if trimmed.len() > MAX_VERIFY_CMD_BYTES {
        return Err(AgentError::PolicyDenied {
            reason: format!("verify_cmd exceeds {MAX_VERIFY_CMD_BYTES} bytes"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AgentError::PolicyDenied {
            reason: "verify_cmd contains forbidden control characters".to_owned(),
        });
    }

    let mut argv = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = trimmed.chars().peekable();
    let mut had_token = false;

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err(AgentError::PolicyDenied {
                            reason: "verify_cmd has trailing escape inside double quotes"
                                .to_owned(),
                        });
                    }
                }
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                had_token = true;
            }
            '"' => {
                in_double = true;
                had_token = true;
            }
            ';' | '|' | '&' | '`' | '>' | '<' => {
                return Err(AgentError::PolicyDenied {
                    reason: format!("verify_cmd contains forbidden shell metacharacter '{ch}'"),
                });
            }
            '$' if chars.peek() == Some(&'(') => {
                return Err(AgentError::PolicyDenied {
                    reason: "verify_cmd contains forbidden command substitution '$('".to_owned(),
                });
            }
            c if c.is_ascii_whitespace() => {
                if had_token {
                    argv.push(std::mem::take(&mut current));
                    had_token = false;
                }
            }
            _ => {
                current.push(ch);
                had_token = true;
            }
        }
    }

    if in_single || in_double {
        return Err(AgentError::PolicyDenied {
            reason: "verify_cmd contains unclosed quote".to_owned(),
        });
    }
    if had_token {
        argv.push(current);
    }
    if argv.is_empty() || argv[0].is_empty() {
        return Err(AgentError::PolicyDenied {
            reason: "verify_cmd resolved to empty executable".to_owned(),
        });
    }
    if argv.len() > MAX_VERIFY_ARGS {
        return Err(AgentError::PolicyDenied {
            reason: format!("verify_cmd exceeds {MAX_VERIFY_ARGS} arguments"),
        });
    }
    if std::path::Path::new(&argv[0])
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(AgentError::PolicyDenied {
            reason: "verify_cmd executable must not contain parent traversal".to_owned(),
        });
    }
    let basename = argv[0]
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if FORBIDDEN_VERIFY_EXECUTABLES.contains(&basename.as_str()) {
        return Err(AgentError::PolicyDenied {
            reason: format!("verify_cmd executable '{basename}' is forbidden"),
        });
    }
    Ok(argv)
}

fn strip_ansi_bidi_and_controls(raw: &str) -> String {
    fn is_bidi_control(ch: char) -> bool {
        matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    }

    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_bidi_control(ch) {
            continue;
        }
        if matches!(ch, '\n' | '\r' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

fn scrub_and_truncate_verify_output(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if cached_secret_matcher().scan(trimmed.as_bytes()) != ScrubStatus::Clean {
        return "[REDACTED_SECRET]".to_owned();
    }
    let cleaned = strip_ansi_bidi_and_controls(trimmed);
    truncate_utf8_bytes(&cleaned, MAX_FAILURE_DIGEST_SUMMARY_BYTES)
}

/// Captures at most `cap` bytes from a child pipe and then drains the rest to a sink.
///
/// The pipe stays open until the child closes it. A child that writes more than `cap`
/// bytes does not receive `SIGPIPE` or `EPIPE`, so its exit status stays real.
fn capture_capped_stream<R: std::io::Read>(mut reader: R, cap: u64) -> Vec<u8> {
    use std::io::Read;
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(cap).read_to_end(&mut buf);
    let _ = std::io::copy(&mut reader, &mut std::io::sink());
    buf
}

fn run_bucket_d_verify(
    workspace_root: &std::path::Path,
    verify_cmd: &str,
    timeout: std::time::Duration,
) -> Result<(i32, String, String, u64), AgentError> {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let validated_root = validate_workspace_root(&workspace_root.to_string_lossy())?;
    let argv = parse_verify_argv(verify_cmd)?;
    let start = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(&validated_root)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "CARGO_HOME",
        "RUSTUP_HOME",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    let mut child = cmd.spawn().map_err(|e| AgentError::PolicyDenied {
        reason: format!("spawn verify command '{}': {e}", argv[0]),
    })?;

    let stdout_handle = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || capture_capped_stream(stdout, MAX_VERIFY_STREAM_BYTES))
    });
    let stderr_handle = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || capture_capped_stream(stderr, MAX_VERIFY_STREAM_BYTES))
    });

    let deadline = start + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(AgentError::PolicyDenied {
                        reason: format!("verify command '{}' timed out", argv[0]),
                    });
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(AgentError::PolicyDenied {
                    reason: format!("wait verify command '{}': {e}", argv[0]),
                });
            }
        }
    };

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let exit_code = status.code().unwrap_or(-1);
    Ok((
        exit_code,
        scrub_and_truncate_verify_output(&stdout_bytes),
        scrub_and_truncate_verify_output(&stderr_bytes),
        duration_ms,
    ))
}

fn wildcard_matches_literal(pattern: &[u8], text: &[u8]) -> bool {
    let mut dp = vec![false; text.len() + 1];
    dp[0] = true;
    for &p in pattern {
        match p {
            b'*' => {
                for j in 1..=text.len() {
                    dp[j] = dp[j] || dp[j - 1];
                }
            }
            b'?' => {
                for j in (1..=text.len()).rev() {
                    dp[j] = dp[j - 1];
                }
                dp[0] = false;
            }
            _ => {
                for j in (1..=text.len()).rev() {
                    dp[j] = dp[j - 1] && text[j - 1] == p;
                }
                dp[0] = false;
            }
        }
    }
    dp[text.len()]
}

fn is_forbidden_plan_glob(glob: &str) -> bool {
    let trimmed = glob.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_OWNED_GLOB_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return true;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let norm = trimmed.replace('\\', "/");
    let mut first_seg: Option<String> = None;
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return true;
        }
        if first_seg.is_none() {
            first_seg = Some(seg.to_ascii_lowercase());
        }
    }
    let Some(first) = first_seg else {
        return true;
    };
    if first == "plan" || first == "**" || first.contains('[') {
        return true;
    }
    wildcard_matches_literal(first.as_bytes(), b"plan")
}

/// Runs one `/work` DAG task verification command out-of-process with secret scrubbing.
pub fn execute_work_wave_worker(
    req: &srx_proto::WorkWaveWorkerRequest,
) -> Result<srx_proto::WorkWaveWorkerResponse, AgentError> {
    if req.task.key.trim().is_empty() {
        return Err(AgentError::PolicyDenied {
            reason: "work task key must not be empty".to_owned(),
        });
    }
    if req
        .task
        .owned_globs
        .iter()
        .any(|g| is_forbidden_plan_glob(g))
    {
        return Ok(srx_proto::WorkWaveWorkerResponse {
            task_key: req.task.key.clone(),
            wave_index: req.wave_index,
            exit_code: -1,
            stdout_summary: String::new(),
            stderr_summary: String::new(),
            duration_ms: 0,
            passed: false,
            error: Some("owned_globs must not target plan/**".to_owned()),
        });
    }
    if let Err(err) = parse_verify_argv(&req.task.verify_cmd) {
        return Ok(srx_proto::WorkWaveWorkerResponse {
            task_key: req.task.key.clone(),
            wave_index: req.wave_index,
            exit_code: -1,
            stdout_summary: String::new(),
            stderr_summary: String::new(),
            duration_ms: 0,
            passed: false,
            error: Some(err.to_string()),
        });
    }
    if let Err(err) = validate_workspace_root_syntax(&req.workspace_root) {
        return Ok(srx_proto::WorkWaveWorkerResponse {
            task_key: req.task.key.clone(),
            wave_index: req.wave_index,
            exit_code: -1,
            stdout_summary: String::new(),
            stderr_summary: String::new(),
            duration_ms: 0,
            passed: false,
            error: Some(err.to_string()),
        });
    }
    if req.dry_run {
        return Ok(srx_proto::WorkWaveWorkerResponse {
            task_key: req.task.key.clone(),
            wave_index: req.wave_index,
            exit_code: 0,
            stdout_summary: "dry-run skipped".to_owned(),
            stderr_summary: String::new(),
            duration_ms: 0,
            passed: true,
            error: None,
        });
    }
    let workspace_root = match validate_workspace_root(&req.workspace_root) {
        Ok(p) => p,
        Err(err) => {
            return Ok(srx_proto::WorkWaveWorkerResponse {
                task_key: req.task.key.clone(),
                wave_index: req.wave_index,
                exit_code: -1,
                stdout_summary: String::new(),
                stderr_summary: String::new(),
                duration_ms: 0,
                passed: false,
                error: Some(err.to_string()),
            });
        }
    };
    match run_bucket_d_verify(&workspace_root, &req.task.verify_cmd, WORKER_VERIFY_TIMEOUT) {
        Ok((exit_code, stdout_summary, stderr_summary, duration_ms)) => {
            let passed = exit_code == 0;
            let error = (!passed).then(|| {
                if !stderr_summary.is_empty() {
                    stderr_summary.clone()
                } else {
                    format!("verify command failed with exit code {exit_code}")
                }
            });
            Ok(srx_proto::WorkWaveWorkerResponse {
                task_key: req.task.key.clone(),
                wave_index: req.wave_index,
                exit_code,
                stdout_summary,
                stderr_summary,
                duration_ms,
                passed,
                error,
            })
        }
        Err(err) => Ok(srx_proto::WorkWaveWorkerResponse {
            task_key: req.task.key.clone(),
            wave_index: req.wave_index,
            exit_code: -1,
            stdout_summary: String::new(),
            stderr_summary: String::new(),
            duration_ms: 0,
            passed: false,
            error: Some(err.to_string()),
        }),
    }
}

/// Runs bounded deterministic `/loop --verify` ticks inside [`UnifiedLoopDriver`].
pub fn execute_loop_tick_worker(
    req: &srx_proto::LoopTickWorkerRequest,
) -> Result<srx_proto::LoopTickWorkerResponse, AgentError> {
    validate_workspace_root_syntax(&req.workspace_root)?;
    parse_verify_argv(&req.config.verify_cmd)?;
    let mut driver =
        UnifiedLoopDriver::new(&req.task_key, req.config.clone(), SessionId(req.session_id))?;
    if req.dry_run {
        let snap = driver.snapshot();
        return Ok(srx_proto::LoopTickWorkerResponse {
            task_key: req.task_key.clone(),
            final_generation: snap.generation,
            final_attempt: snap.attempt,
            final_session_id: snap.current_session.0,
            status: "dry_run".to_owned(),
            exit_code: 0,
            converged: false,
            ticks_executed: 0,
            spent_micro_usd: snap.spent_micro_usd,
            handoff: None,
            error: None,
        });
    }

    let workspace = validate_workspace_root(&req.workspace_root)?;
    let mut ticks_executed = 0u32;
    let mut last_exit_code = -1i32;
    let mut prev_summary: Option<String> = None;
    let mut last_handoff: Option<srx_proto::FailureDigestHandoff> = None;
    let mut status = "halted".to_owned();
    let mut converged = false;
    let mut error_msg: Option<String> = None;

    while ticks_executed < MAX_WORKER_LOOP_TICKS {
        let (exit_code, stdout_summary, stderr_summary, _dur_ms) =
            run_bucket_d_verify(&workspace, &req.config.verify_cmd, WORKER_VERIFY_TIMEOUT)?;
        ticks_executed = ticks_executed.saturating_add(1);
        last_exit_code = exit_code;

        let summary = if !stderr_summary.is_empty() {
            stderr_summary
        } else if !stdout_summary.is_empty() {
            stdout_summary
        } else if exit_code == 0 {
            "ok".to_owned()
        } else {
            format!("verify command failed (exit {exit_code})")
        };
        let made_progress = prev_summary.as_deref() != Some(summary.as_str());
        prev_summary = Some(summary.clone());

        match driver.record_verify_result(exit_code, made_progress, &summary, Vec::new(), 0)? {
            UnifiedLoopStepOutcome::Converged { .. } => {
                status = "converged".to_owned();
                converged = true;
                error_msg = None;
                break;
            }
            UnifiedLoopStepOutcome::RetryInnerAttempt { .. } => {}
            UnifiedLoopStepOutcome::NextGeneration { handoff, .. } => {
                last_handoff = Some(handoff);
            }
            UnifiedLoopStepOutcome::Halted { reason } => {
                status = "halted".to_owned();
                converged = false;
                error_msg = Some(reason);
                break;
            }
        }
    }

    if !converged && error_msg.is_none() {
        error_msg = Some(format!(
            "worker tick cap {MAX_WORKER_LOOP_TICKS} reached before convergence"
        ));
    }

    let snap = driver.snapshot();
    Ok(srx_proto::LoopTickWorkerResponse {
        task_key: req.task_key.clone(),
        final_generation: snap.generation,
        final_attempt: snap.attempt,
        final_session_id: snap.current_session.0,
        status,
        exit_code: last_exit_code,
        converged,
        ticks_executed,
        spent_micro_usd: snap.spent_micro_usd,
        handoff: last_handoff,
        error: error_msg,
    })
}

#[cfg(test)]
mod origin_hardening_tests {
    use super::*;

    #[test]
    fn check_redirect_rejects_signed_ports_invalid_brackets_and_invisible_chars() {
        let policy = ForgeOriginPolicy {
            kind: ForgeKind::GitLab,
            pinned_origin: "https://gitlab.example.com".to_owned(),
            api_version: "v4".to_owned(),
        };
        for bad in [
            "https://gitlab.example.com:+443/api/v4",
            "https://gitlab.example.com/\u{200B}api",
            "https://gitlab.example.com/\u{FEFF}api",
            "https://[gitlab.example.com]/api",
            "https://..gitlab.example.com/api",
        ] {
            assert!(
                policy.check_redirect(bad).is_err(),
                "expected redirect rejected: {bad}"
            );
        }
        assert!(
            policy
                .check_redirect("https://gitlab.example.com:443/api/v4")
                .is_ok()
        );

        let v6_policy = ForgeOriginPolicy {
            kind: ForgeKind::GitLab,
            pinned_origin: "https://[::1]:8443".to_owned(),
            api_version: "v4".to_owned(),
        };
        assert!(v6_policy.check_redirect("https://[::1]:+8443/api").is_err());
        assert!(
            v6_policy
                .check_redirect("https://[not-ipv6]:8443/api")
                .is_err()
        );
        assert!(
            v6_policy
                .check_redirect("https://[0:0:0:0:0:0:0:1]:8443/api")
                .is_ok()
        );
    }
}
