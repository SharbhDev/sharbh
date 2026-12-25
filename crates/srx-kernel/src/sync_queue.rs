//! Offline `sync_queue` contracts, validation, and storage trait (`user_version = 3`, `W-13`).

use crate::{ContentDigest, IdempotencyKey, KernelError, LinearSecretMatcher, SecretMatcher};
use serde::{Deserialize, Serialize};
use srx_proto::ConflictPolicy;
use uuid::Uuid;

/// Maximum allowed UTF-8 byte length for a `sync_queue.payload_json` document (`64 KiB`).
pub const MAX_SYNC_QUEUE_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum allowed UTF-8 byte length for `sync_queue.target_kind`.
pub const MAX_SYNC_QUEUE_TARGET_KIND_BYTES: usize = 64;

/// Hard upper bound applied by `list_sync_items`.
pub const MAX_SYNC_QUEUE_LIST_LIMIT: usize = 1_000;

/// Lifecycle state of a persisted `sync_queue` row (`specs/kernel.md` Section 3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SyncQueueState {
    Pending,
    Synced,
    Conflict,
    Quarantined,
}

impl SyncQueueState {
    /// Returns the canonical SQLite `CHECK`-constrained string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Synced => "Synced",
            Self::Conflict => "Conflict",
            Self::Quarantined => "Quarantined",
        }
    }

    /// Parses an exact SQLite `sync_queue.state` string.
    pub fn from_str_exact(s: &str) -> Result<Self, KernelError> {
        match s {
            "Pending" => Ok(Self::Pending),
            "Synced" => Ok(Self::Synced),
            "Conflict" => Ok(Self::Conflict),
            "Quarantined" => Ok(Self::Quarantined),
            other => Err(KernelError::Storage(format!(
                "invalid sync_queue state '{other}'"
            ))),
        }
    }
}

/// Returns the canonical SQLite `CHECK`-constrained string for [`ConflictPolicy`].
pub fn conflict_policy_as_str(policy: ConflictPolicy) -> &'static str {
    match policy {
        ConflictPolicy::Ours => "Ours",
        ConflictPolicy::Theirs => "Theirs",
        ConflictPolicy::BranchIsolate => "BranchIsolate",
        ConflictPolicy::PromptHuman => "PromptHuman",
    }
}

/// Parses an exact SQLite `sync_queue.conflict_policy` string.
pub fn parse_conflict_policy(s: &str) -> Result<ConflictPolicy, KernelError> {
    match s {
        "Ours" => Ok(ConflictPolicy::Ours),
        "Theirs" => Ok(ConflictPolicy::Theirs),
        "BranchIsolate" => Ok(ConflictPolicy::BranchIsolate),
        "PromptHuman" => Ok(ConflictPolicy::PromptHuman),
        other => Err(KernelError::Storage(format!(
            "invalid sync_queue conflict_policy '{other}'"
        ))),
    }
}

/// Durable offline mutation queued in `sync_queue` inside `srx-kernel.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncQueueEntry {
    pub queue_id: Uuid,
    pub idempotency_key: IdempotencyKey,
    pub target_kind: String,
    pub payload_digest: ContentDigest,
    pub payload_json: String,
    pub conflict_policy: ConflictPolicy,
    pub state: SyncQueueState,
    pub created_ns: i64,
    pub synced_ns: Option<i64>,
}

/// Outcome of calling [`SyncQueueStore::enqueue_sync_item`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncQueueEnqueueOutcome {
    Enqueued,
    IdempotentReplay,
}

fn strip_ansi_and_invisibles(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => continue,
            }
        }
        if !crate::is_invisible_format(ch) {
            out.push(ch);
        }
    }
    out
}

/// Validates boundedness, JSON syntax, secret hygiene, and state consistency for `entry`.
pub fn validate_sync_queue_entry(entry: &SyncQueueEntry) -> Result<(), KernelError> {
    if entry.queue_id == Uuid::nil()
        || entry.idempotency_key.0 == [0u8; 16]
        || entry.payload_digest.0 == [0u8; 32]
    {
        return Err(KernelError::Storage(
            "sync_queue queue_id, idempotency_key, and payload_digest must not be all-zero"
                .to_owned(),
        ));
    }
    if entry.created_ns < 0 {
        return Err(KernelError::Storage(
            "sync_queue created_ns must be non-negative".to_owned(),
        ));
    }
    if entry.target_kind.trim().is_empty()
        || entry.target_kind.trim() != entry.target_kind
        || entry.target_kind.len() > MAX_SYNC_QUEUE_TARGET_KIND_BYTES
        || entry
            .target_kind
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(KernelError::Storage(
            "sync_queue target_kind must be trimmed, non-empty, <= 64 bytes, and free of control or invisible chars"
                .to_owned(),
        ));
    }
    if entry.payload_json.len() > MAX_SYNC_QUEUE_PAYLOAD_BYTES {
        return Err(KernelError::Storage(format!(
            "sync_queue payload_json exceeds {MAX_SYNC_QUEUE_PAYLOAD_BYTES} bytes"
        )));
    }
    if entry.payload_json.contains('\0') {
        return Err(KernelError::Storage(
            "sync_queue payload_json must not contain NUL bytes".to_owned(),
        ));
    }
    let parsed_val: serde_json::Value = serde_json::from_str(&entry.payload_json).map_err(|e| {
        KernelError::Storage(format!("sync_queue payload_json is invalid JSON: {e}"))
    })?;
    let _ = crate::to_jcs(&parsed_val)?;
    fn collect_json_strings(val: &serde_json::Value, out: &mut String) {
        match val {
            serde_json::Value::String(s) => {
                out.push_str(s);
                out.push(' ');
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_json_strings(item, out);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    out.push_str(k);
                    out.push(' ');
                    collect_json_strings(v, out);
                }
            }
            _ => {}
        }
    }
    let mut decoded_strings = String::new();
    collect_json_strings(&parsed_val, &mut decoded_strings);

    let matcher = LinearSecretMatcher::new();
    let kind_clean: String = entry
        .target_kind
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    let (_, kind_hits) = matcher.redact(&entry.target_kind);
    let (_, kind_clean_hits) = matcher.redact(&kind_clean);
    if kind_hits > 0 || kind_clean_hits > 0 {
        return Err(KernelError::Storage(
            "sync_queue target_kind rejected by secret matcher".to_owned(),
        ));
    }
    let payload_clean = strip_ansi_and_invisibles(&entry.payload_json);
    let decoded_clean = strip_ansi_and_invisibles(&decoded_strings);
    let (_, payload_hits) = matcher.redact(&entry.payload_json);
    let (_, payload_clean_hits) = matcher.redact(&payload_clean);
    let (_, decoded_hits) = matcher.redact(&decoded_clean);
    if payload_hits > 0 || payload_clean_hits > 0 || decoded_hits > 0 {
        return Err(KernelError::Storage(
            "sync_queue payload_json rejected by secret matcher".to_owned(),
        ));
    }

    if let Some(synced) = entry.synced_ns
        && synced < entry.created_ns
    {
        return Err(KernelError::Storage(
            "sync_queue synced_ns must not precede created_ns".to_owned(),
        ));
    }
    match (entry.state, entry.synced_ns) {
        (SyncQueueState::Synced, None) => {
            return Err(KernelError::Storage(
                "sync_queue Synced entry requires synced_ns".to_owned(),
            ));
        }
        (SyncQueueState::Pending, Some(_)) => {
            return Err(KernelError::Storage(
                "sync_queue Pending entry must not set synced_ns".to_owned(),
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Bounded CRUD and replay contract for `sync_queue` in `srx-kernel.db`.
pub trait SyncQueueStore: Send + Sync {
    /// Inserts `entry` idempotently by `idempotency_key`, rejecting payload digest mismatches.
    fn enqueue_sync_item(
        &self,
        entry: &SyncQueueEntry,
    ) -> Result<SyncQueueEnqueueOutcome, KernelError>;

    /// Loads one entry by `queue_id`, if present.
    fn get_sync_item(&self, queue_id: Uuid) -> Result<Option<SyncQueueEntry>, KernelError>;

    /// Lists entries ordered by `(created_ns ASC, queue_id ASC)` capped at `MAX_SYNC_QUEUE_LIST_LIMIT`.
    fn list_sync_items(
        &self,
        state: Option<SyncQueueState>,
        limit: usize,
    ) -> Result<Vec<SyncQueueEntry>, KernelError>;

    /// Transitions `queue_id` to `next_state`, stamping `synced_ns` iff `Synced`.
    fn transition_sync_item(
        &self,
        queue_id: Uuid,
        next_state: SyncQueueState,
        now_ns: i64,
    ) -> Result<bool, KernelError>;

    /// Updates `conflict_policy` and `state` for `queue_id`, stamping `synced_ns` iff `Synced`.
    fn resolve_sync_item(
        &self,
        queue_id: Uuid,
        policy: ConflictPolicy,
        next_state: SyncQueueState,
        now_ns: i64,
    ) -> Result<bool, KernelError>;

    /// Removes only `Synced` rows with `synced_ns < before_ns`.
    fn purge_synced_items_before(&self, before_ns: i64) -> Result<usize, KernelError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_entry() -> SyncQueueEntry {
        SyncQueueEntry {
            queue_id: Uuid::now_v7(),
            idempotency_key: IdempotencyKey([0x11; 16]),
            target_kind: "IssueComment".to_owned(),
            payload_digest: ContentDigest([0x22; 32]),
            payload_json: "{\"issue\":42,\"body\":\"ok\"}".to_owned(),
            conflict_policy: ConflictPolicy::PromptHuman,
            state: SyncQueueState::Pending,
            created_ns: 1_000,
            synced_ns: None,
        }
    }

    #[test]
    fn state_and_policy_string_round_trips() {
        for state in [
            SyncQueueState::Pending,
            SyncQueueState::Synced,
            SyncQueueState::Conflict,
            SyncQueueState::Quarantined,
        ] {
            assert_eq!(SyncQueueState::from_str_exact(state.as_str()), Ok(state));
        }
        assert!(SyncQueueState::from_str_exact("Unknown").is_err());

        for policy in [
            ConflictPolicy::Ours,
            ConflictPolicy::Theirs,
            ConflictPolicy::BranchIsolate,
            ConflictPolicy::PromptHuman,
        ] {
            assert_eq!(
                parse_conflict_policy(conflict_policy_as_str(policy)),
                Ok(policy)
            );
        }
        assert!(parse_conflict_policy("Drop").is_err());
    }

    #[test]
    fn validates_bounds_json_secrets_and_timestamps() {
        assert!(validate_sync_queue_entry(&valid_entry()).is_ok());

        let mut blank_kind = valid_entry();
        blank_kind.target_kind = "   ".to_owned();
        assert!(validate_sync_queue_entry(&blank_kind).is_err());

        let mut ctrl_kind = valid_entry();
        ctrl_kind.target_kind = "Issue\nComment".to_owned();
        assert!(validate_sync_queue_entry(&ctrl_kind).is_err());

        let mut long_kind = valid_entry();
        long_kind.target_kind = "a".repeat(MAX_SYNC_QUEUE_TARGET_KIND_BYTES + 1);
        assert!(validate_sync_queue_entry(&long_kind).is_err());

        let mut oversized = valid_entry();
        oversized.payload_json = format!("\"{}\"", "x".repeat(MAX_SYNC_QUEUE_PAYLOAD_BYTES));
        assert!(validate_sync_queue_entry(&oversized).is_err());

        let mut nul_json = valid_entry();
        nul_json.payload_json = "{\"a\":\"b\0c\"}".to_owned();
        assert!(validate_sync_queue_entry(&nul_json).is_err());

        let mut bad_json = valid_entry();
        bad_json.payload_json = "{not-json".to_owned();
        assert!(validate_sync_queue_entry(&bad_json).is_err());

        let mut secret_payload = valid_entry();
        let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        secret_payload.payload_json = format!("{{\"tok\":\"{fake_gh}\"}}");
        assert!(validate_sync_queue_entry(&secret_payload).is_err());

        let mut secret_kind = valid_entry();
        secret_kind.target_kind = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        assert!(validate_sync_queue_entry(&secret_kind).is_err());

        let mut synced_no_ts = valid_entry();
        synced_no_ts.state = SyncQueueState::Synced;
        synced_no_ts.synced_ns = None;
        assert!(validate_sync_queue_entry(&synced_no_ts).is_err());

        let mut pending_with_ts = valid_entry();
        pending_with_ts.state = SyncQueueState::Pending;
        pending_with_ts.synced_ns = Some(2_000);
        assert!(validate_sync_queue_entry(&pending_with_ts).is_err());

        let mut nil_id = valid_entry();
        nil_id.queue_id = Uuid::nil();
        assert!(validate_sync_queue_entry(&nil_id).is_err());

        let mut zero_idem = valid_entry();
        zero_idem.idempotency_key = IdempotencyKey([0u8; 16]);
        assert!(validate_sync_queue_entry(&zero_idem).is_err());

        let mut zero_digest = valid_entry();
        zero_digest.payload_digest = ContentDigest([0u8; 32]);
        assert!(validate_sync_queue_entry(&zero_digest).is_err());

        let mut padded_kind = valid_entry();
        padded_kind.target_kind = " IssueComment ".to_owned();
        assert!(validate_sync_queue_entry(&padded_kind).is_err());

        let mut neg_created = valid_entry();
        neg_created.created_ns = -1;
        assert!(validate_sync_queue_entry(&neg_created).is_err());

        let mut inverted_ts = valid_entry();
        inverted_ts.state = SyncQueueState::Synced;
        inverted_ts.synced_ns = Some(999);
        assert!(validate_sync_queue_entry(&inverted_ts).is_err());

        let mut ansi_secret = valid_entry();
        ansi_secret.payload_json =
            r#"{"tok":"ghp_123456\u001b[31m7890abcdefghijklmnop"}"#.to_owned();
        assert!(validate_sync_queue_entry(&ansi_secret).is_err());
    }
}
