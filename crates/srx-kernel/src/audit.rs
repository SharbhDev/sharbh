//! Audit ledger, transactional outbox, database branch, and checkpoint contracts.

use crate::{
    ByteOffset, CampaignId, ChangeId, CheckpointId, KernelError, Oid, OutboxSeq, Sha256Digest,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditCategory {
    TaskLifecycle,
    LeaseEvent,
    CheckpointEvent,
    BreakerEvent,
    OracleReceipt,
    PolicyDecision,
    InboxEvent,
    WorkerHealth,
    OperatorOverride,
    ConfigDrift,
    Attestation,
    Tombstone,
    BlobTransfer,
    PluginEvent,
    OfflineTransfer,
    ProximityDtn,
    MeshEvent,
    ProtectedHumanSave,
    IdentityEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditOutboxEntry {
    pub outbox_seq: OutboxSeq,
    pub event_id: Uuid,
    pub category: AuditCategory,
    pub actor: String,
    pub payload_jcs: String,
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub seq: u64,
    pub event_id: Uuid,
    pub category: AuditCategory,
    pub actor: String,
    pub payload_jcs: String,
    pub prev_row_hash: Sha256Digest,
    pub row_hash: Sha256Digest,
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbBranchSnapshot {
    pub provider: String,
    pub branch_ref: String,
    pub base_digest: Sha256Digest,
    pub created_ns: i64,
}

pub trait AuditLedger: Send + Sync {
    fn append_idempotent(&self, entry: &AuditOutboxEntry) -> Result<AuditEvent, KernelError>;
    fn verify_chain(&self, from_seq: u64, to_seq: Option<u64>) -> Result<u64, KernelError>;
    fn head_hash(&self) -> Result<(u64, Sha256Digest), KernelError>;
}

pub trait OutboxRelay: Send + Sync {
    fn drain_batch(&self, limit: usize, now_ns: i64) -> Result<u64, KernelError>;
    fn pending_count(&self) -> Result<u64, KernelError>;
}

pub trait OracleBudgetStore: Send + Sync {
    fn reserve_probe(
        &self,
        campaign_id: CampaignId,
        suite_id: &str,
        now_ns: i64,
    ) -> Result<u64, KernelError>;
    fn record_receipt(
        &self,
        campaign_id: CampaignId,
        suite_id: &str,
        verdict_jcs: &str,
        now_ns: i64,
    ) -> Result<Uuid, KernelError>;
}

pub trait IndexCacheStamp: Send + Sync {
    fn verify_or_mark_rebuild(
        &self,
        expected_schema: u32,
        expected_vec_version: &str,
        expected_tokenizer: u32,
    ) -> Result<bool, KernelError>;
}

pub trait DbBranchProvider: Send + Sync {
    fn create_snapshot(&self, tag: &str) -> Result<DbBranchSnapshot, KernelError>;
    fn restore_snapshot(&self, snap: &DbBranchSnapshot) -> Result<(), KernelError>;
    fn delete_snapshot(&self, snap: &DbBranchSnapshot) -> Result<(), KernelError>;
    fn list_orphans(&self, active_refs: &[String]) -> Result<Vec<DbBranchSnapshot>, KernelError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointPhase {
    Preparing,
    Committed,
    RollingBack,
    Reverted,
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectClass {
    Reversible,
    NonReversible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolisticCheckpoint {
    pub checkpoint_id: CheckpointId,
    pub parent_checkpoint_id: Option<CheckpointId>,
    pub campaign_id: CampaignId,
    pub change_id: ChangeId,
    pub worktree_oid: Oid,
    pub session_log_offset: ByteOffset,
    pub sqlite_snapshot_id: String,
    pub db_branch: Option<DbBranchSnapshot>,
    pub effect_class: EffectClass,
    pub phase: CheckpointPhase,
    pub created_ns: i64,
    pub updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcReport {
    pub removed_db_branches: u64,
    pub removed_sqlite_snapshots: u64,
    pub removed_shadow_trees: u64,
    pub removed_cas_blobs: u64,
    pub marked_degraded: u64,
    pub skipped_active: u64,
}

pub trait CheckpointCoordinator: Send + Sync {
    fn begin_checkpoint(
        &self,
        draft: &HolisticCheckpoint,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError>;
    fn commit_checkpoint(
        &self,
        id: CheckpointId,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError>;
    fn revert_to_checkpoint(
        &self,
        id: CheckpointId,
        actor: &str,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError>;
    fn mark_degraded(
        &self,
        id: CheckpointId,
        reason: &str,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError>;
    fn run_orphan_gc(&self, now_ns: i64) -> Result<GcReport, KernelError>;
}

/// Additive input record for appending a row into `srx-audit.db` `verify_receipts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmVerifyReceiptInput {
    pub envelope_id: Uuid,
    pub change_id: ChangeId,
    pub lane: String,
    pub bucket: String,
    pub evidence_tier: u8,
    pub assurance_rank: u8,
    pub disposition: u8,
    pub status_tag: String,
    pub verdict: String,
    pub attribution: String,
    pub read_only_ok: bool,
    pub pre_tree_sha384: crate::Sha384Digest,
    pub post_tree_sha384: crate::Sha384Digest,
    pub ext_jcs: String,
    pub created_ns: i64,
}

/// Additive input record for appending a row into `srx-audit.db` `compute_receipts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmComputeReceiptInput {
    pub receipt_id: Uuid,
    pub idempotency_key: crate::IdempotencyKey,
    pub leg_id: String,
    pub request_digest: Sha256Digest,
    pub change_id: ChangeId,
    pub class: String,
    pub target_id: String,
    pub target_kind: String,
    pub platform_os: String,
    pub platform_arch: String,
    pub input_digest: Sha256Digest,
    pub output_digest: Option<Sha256Digest>,
    pub exit_code: Option<i32>,
    pub availability_hold: bool,
    pub duration_ms: u64,
    pub llm_ms: u64,
    pub remote_compute_ms: u64,
    pub queue_ms: u64,
    pub human_wait_ms: u64,
    pub local_tool_ms: u64,
    pub cost_micro_usd: crate::MicroUsd,
    pub ext_jcs: String,
    pub created_ns: i64,
}

/// Extracts one namespaced top-level entry from `ext_jcs` after rejecting duplicate JSON keys.
pub fn extract_namespaced_ext_jcs(
    ext_jcs: &str,
    key: &str,
) -> Result<Option<serde_json::Value>, KernelError> {
    let trimmed = ext_jcs.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_COMPUTE_EXT_JCS_BYTES {
        return Err(KernelError::Storage(format!(
            "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
        )));
    }
    let parsed =
        srx_policy::parse_json_no_duplicate_keys(trimmed.as_bytes(), srx_policy::MAX_JSON_DEPTH)
            .map_err(|e| KernelError::Storage(format!("invalid ext_jcs JSON: {e}")))?;
    let Some(map) = parsed.as_object() else {
        return Err(KernelError::Storage(
            "ext_jcs must be a JSON object".to_owned(),
        ));
    };
    Ok(map.get(key).cloned())
}

/// Merges one namespaced top-level entry into `ext_jcs`, rejecting duplicate keys and collisions.
pub fn merge_namespaced_ext_jcs(
    ext_jcs: &str,
    key: &str,
    value: serde_json::Value,
    max_bytes: usize,
) -> Result<String, KernelError> {
    let entry_jcs = crate::to_jcs(&value)?;
    if entry_jcs.len() > max_bytes {
        return Err(KernelError::Storage(format!(
            "{key} exceeds {max_bytes} bytes"
        )));
    }
    let trimmed = ext_jcs.trim();
    if trimmed.len() > MAX_COMPUTE_EXT_JCS_BYTES {
        return Err(KernelError::Storage(format!(
            "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
        )));
    }
    let mut obj = if trimmed.is_empty() {
        serde_json::Map::new()
    } else {
        let parsed = srx_policy::parse_json_no_duplicate_keys(
            trimmed.as_bytes(),
            srx_policy::MAX_JSON_DEPTH,
        )
        .map_err(|e| KernelError::Storage(format!("invalid ext_jcs JSON: {e}")))?;
        match parsed {
            serde_json::Value::Object(map) => map,
            _ => {
                return Err(KernelError::Storage(
                    "ext_jcs must be a JSON object".to_owned(),
                ));
            }
        }
    };
    if obj.contains_key(key) {
        return Err(KernelError::Storage(format!(
            "ext_jcs key collision on '{key}'"
        )));
    }
    obj.insert(key.to_owned(), value);
    let canonical = crate::to_jcs(&serde_json::Value::Object(obj))?;
    if canonical.len() > MAX_COMPUTE_EXT_JCS_BYTES {
        return Err(KernelError::Storage(format!(
            "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
        )));
    }
    Ok(canonical)
}

/// JSON namespace key for versioned FinOps metadata inside `compute_receipts.ext_jcs` (`SEAM-04`).
pub const FINOPS_EXT_JCS_KEY: &str = "srx_finops_v1";
/// Supported schema version for [`FinOpsExtV1`].
pub const FINOPS_EXT_SCHEMA_VER: u32 = 1;
/// Maximum UTF-8 byte length for `FinOpsExtV1.cost_center`.
pub const MAX_FINOPS_COST_CENTER_BYTES: usize = 64;
/// Maximum number of entries in `FinOpsExtV1.billing_tags`.
pub const MAX_FINOPS_BILLING_TAGS: usize = 8;
/// Maximum UTF-8 byte length for each key in `FinOpsExtV1.billing_tags`.
pub const MAX_FINOPS_TAG_KEY_BYTES: usize = 32;
/// Maximum UTF-8 byte length for each value in `FinOpsExtV1.billing_tags`.
pub const MAX_FINOPS_TAG_VAL_BYTES: usize = 64;
/// Maximum serialized byte size of `compute_receipts.ext_jcs` (`64 KiB`).
pub const MAX_COMPUTE_EXT_JCS_BYTES: usize = 64 * 1024;

/// Canonical three-bucket ROI classification for [`FinOpsExtV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinOpsBucket {
    Llm,
    Compute,
    Oracle,
}

/// Versioned FinOps metadata stored under `"srx_finops_v1"` inside `compute_receipts.ext_jcs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinOpsExtV1 {
    pub schema_ver: u32,
    pub bucket: FinOpsBucket,
    pub estimated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_center: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_attestation_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub billing_tags: std::collections::BTreeMap<String, String>,
}

fn validate_safe_finops_text(
    field: &str,
    value: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), KernelError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(KernelError::Storage(format!("{field} must not be empty")));
    }
    if !allow_empty && value.trim() != value {
        return Err(KernelError::Storage(format!(
            "{field} must not have leading or trailing whitespace"
        )));
    }
    if value.len() > max_bytes {
        return Err(KernelError::Storage(format!(
            "{field} exceeds {max_bytes} bytes"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(KernelError::Storage(format!(
            "{field} contains control or invisible format characters"
        )));
    }
    Ok(())
}

fn validate_sha256_lower_hex(field: &str, value: &str) -> Result<(), KernelError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KernelError::Storage(format!(
            "{field} must be 64 lowercase hexadecimal characters"
        )));
    }
    if value.bytes().all(|b| b == b'0') {
        return Err(KernelError::Storage(format!(
            "{field} must not be all-zero"
        )));
    }
    Ok(())
}

impl FinOpsExtV1 {
    /// Validates all field bounds, encodings, and W3C `traceparent` syntax fail-closed.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != FINOPS_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_finops_v1 schema_ver must equal {FINOPS_EXT_SCHEMA_VER}"
            )));
        }
        if let Some(cc) = &self.cost_center {
            validate_safe_finops_text("cost_center", cc, MAX_FINOPS_COST_CENTER_BYTES, false)?;
        }
        if let Some(rev) = &self.pricing_rev {
            validate_sha256_lower_hex("pricing_rev", rev)?;
        }
        if let Some(att) = &self.route_attestation_sha256 {
            validate_sha256_lower_hex("route_attestation_sha256", att)?;
        }
        if let Some(lease) = &self.spend_lease_id {
            let valid_uuid = lease.len() == 36
                && Uuid::parse_str(lease)
                    .ok()
                    .is_some_and(|u| u != Uuid::nil() && u.hyphenated().to_string() == *lease);
            if !valid_uuid {
                return Err(KernelError::Storage(
                    "spend_lease_id must be a non-nil lowercase canonical UUID".to_owned(),
                ));
            }
        }
        if let Some(tp) = &self.traceparent {
            srx_proto::TraceContext::parse_traceparent(tp)
                .map_err(|e| KernelError::Storage(format!("invalid traceparent: {e}")))?;
        }
        if self.billing_tags.len() > MAX_FINOPS_BILLING_TAGS {
            return Err(KernelError::Storage(format!(
                "billing_tags exceeds {MAX_FINOPS_BILLING_TAGS} entries"
            )));
        }
        for (k, v) in &self.billing_tags {
            validate_safe_finops_text("billing_tags key", k, MAX_FINOPS_TAG_KEY_BYTES, false)?;
            validate_safe_finops_text("billing_tags value", v, MAX_FINOPS_TAG_VAL_BYTES, true)?;
        }
        Ok(())
    }

    /// Merges `"srx_finops_v1"` into an existing `ext_jcs` object and returns canonical JCS.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let finops_val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_finops_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            FINOPS_EXT_JCS_KEY,
            finops_val,
            MAX_COMPUTE_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_finops_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw_finops) = extract_namespaced_ext_jcs(ext_jcs, FINOPS_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let finops: Self = serde_json::from_value(raw_finops)
            .map_err(|e| KernelError::Storage(format!("invalid srx_finops_v1: {e}")))?;
        finops.validate()?;
        Ok(Some(finops))
    }
}

/// JSON namespace key for versioned proof-carrying review audit metadata (`RFC-A`).
pub const REVIEW_PROOF_EXT_JCS_KEY: &str = "srx_review_proof_v1";
/// Supported schema version for [`ReviewProofExtV1`].
pub const REVIEW_PROOF_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_review_proof_v1"` entry (`16 KiB`).
pub const MAX_REVIEW_PROOF_EXT_JCS_BYTES: usize = 16 * 1024;
const MAX_REVIEW_PROOF_REASON_BYTES: usize = 1024;
const MAX_REVIEW_PROOF_SCOPE_BYTES: usize = 128;

/// Namespaced `"srx_review_proof_v1"` payload persisted in `audit_events.ext_jcs` (`RFC-A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewProofExtV1 {
    pub schema_ver: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_id: Option<String>,
    pub scope_id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub global_epoch: u64,
    pub repo_epoch: u64,
    pub frozen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_bundle_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ns: Option<i64>,
}

fn validate_review_proof_text(field: &str, raw: &str, max_bytes: usize) -> Result<(), KernelError> {
    if raw.trim().is_empty() {
        return Err(KernelError::Storage(format!(
            "srx_review_proof_v1 {field} must be non-empty"
        )));
    }
    if raw.len() > max_bytes {
        return Err(KernelError::Storage(format!(
            "srx_review_proof_v1 {field} exceeds {max_bytes} bytes"
        )));
    }
    if raw
        .chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c))
    {
        return Err(KernelError::Storage(format!(
            "srx_review_proof_v1 {field} contains forbidden control or invisible characters"
        )));
    }
    Ok(())
}

impl ReviewProofExtV1 {
    /// Validates field bounds, canonical lowercase UUID/BLAKE3 hex, and action enum.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != REVIEW_PROOF_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_review_proof_v1 schema_ver must equal {REVIEW_PROOF_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(self.action.as_str(), "decide" | "freeze_autoclear") {
            return Err(KernelError::Storage(format!(
                "invalid srx_review_proof_v1 action '{}'",
                self.action
            )));
        }
        validate_review_proof_text("scope_id", &self.scope_id, MAX_REVIEW_PROOF_SCOPE_BYTES)?;
        if !self.scope_id.starts_with("autoclear:") {
            return Err(KernelError::Storage(
                "srx_review_proof_v1 scope_id must start with 'autoclear:'".to_owned(),
            ));
        }
        if let Some(rid) = &self.review_id
            && (!rid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
                || Uuid::parse_str(rid).is_err())
        {
            return Err(KernelError::Storage(
                "srx_review_proof_v1 review_id must be a lowercase canonical UUID".to_owned(),
            ));
        }
        if let Some(tier) = &self.tier
            && !matches!(
                tier.as_str(),
                "AutoVerified" | "StandardReview" | "WalkthroughRequired"
            )
        {
            return Err(KernelError::Storage(format!(
                "invalid srx_review_proof_v1 tier '{tier}'"
            )));
        }
        if let Some(disp) = &self.disposition
            && !matches!(
                disp.as_str(),
                "FixCode" | "AcceptRisk" | "BatchApprove" | "BreakGlass" | "NarrowPrecondition"
            )
        {
            return Err(KernelError::Storage(format!(
                "invalid srx_review_proof_v1 disposition '{disp}'"
            )));
        }
        if let Some(reason) = &self.reason {
            validate_review_proof_text("reason", reason, MAX_REVIEW_PROOF_REASON_BYTES)?;
        }
        if let Some(hex) = &self.proof_bundle_blake3
            && (hex.len() != 64
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            return Err(KernelError::Storage(
                "srx_review_proof_v1 proof_bundle_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        let encoded =
            crate::to_jcs(&serde_json::to_value(self).map_err(|e| {
                KernelError::Storage(format!("serialize srx_review_proof_v1: {e}"))
            })?)?;
        if encoded.len() > MAX_REVIEW_PROOF_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_review_proof_v1 exceeds {MAX_REVIEW_PROOF_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_review_proof_v1"` into an existing `ext_jcs` object and returns canonical JCS.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_review_proof_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            REVIEW_PROOF_EXT_JCS_KEY,
            val,
            MAX_REVIEW_PROOF_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_review_proof_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, REVIEW_PROOF_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_review_proof_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_review_proof_v1"` from an `audit_outbox.payload_jcs` JSON object.
    ///
    /// Returns canonical `{"srx_review_proof_v1":{...}}` when present, or `Ok(None)`.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned cross-repo contract metadata inside `ext_jcs` (`RFC-B`).
pub const CONTRACT_EXT_JCS_KEY: &str = "srx_contract_v1";
/// Supported schema version for [`ContractExtV1`].
pub const CONTRACT_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_contract_v1"` entry (`16 KiB`).
pub const MAX_CONTRACT_EXT_JCS_BYTES: usize = 16 * 1024;
/// Maximum UTF-8 byte length of [`ContractExtV1::reason`].
pub const MAX_CONTRACT_EXT_REASON_BYTES: usize = 1024;

/// Versioned cross-repo contract audit metadata embedded under `audit_events.ext_jcs["srx_contract_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractExtV1 {
    pub schema_ver: u32,
    pub batch_id: String,
    pub contract_tx_id: String,
    pub traceparent: String,
    pub target_kind: String,
    pub stage: String,
    pub state: String,
    pub action: String,
    pub repo_count: u16,
    pub skew_ok: bool,
    pub revert_verified: bool,
    pub manifest_cas_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn is_lower_hex_exact(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_uuid(raw: &str) -> bool {
    raw.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
        && Uuid::parse_str(raw).is_ok()
}

fn is_valid_traceparent(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() == 55
        && bytes[0] == b'0'
        && bytes[1] == b'0'
        && bytes[2] == b'-'
        && bytes[35] == b'-'
        && bytes[52] == b'-'
        && is_lower_hex_exact(&raw[3..35], 32)
        && is_lower_hex_exact(&raw[36..52], 16)
        && is_lower_hex_exact(&raw[53..55], 2)
}

impl ContractExtV1 {
    /// Validates field bounds, canonical lowercase UUID/BLAKE3/traceparent hex, and enums.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != CONTRACT_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_contract_v1 schema_ver must equal {CONTRACT_EXT_SCHEMA_VER}"
            )));
        }
        if !is_lower_uuid(&self.batch_id) {
            return Err(KernelError::Storage(
                "srx_contract_v1 batch_id must be a lowercase canonical UUID".to_owned(),
            ));
        }
        if !is_lower_uuid(&self.contract_tx_id) {
            return Err(KernelError::Storage(
                "srx_contract_v1 contract_tx_id must be a lowercase canonical UUID".to_owned(),
            ));
        }
        if !is_valid_traceparent(&self.traceparent) {
            return Err(KernelError::Storage(
                "srx_contract_v1 traceparent must match 00-<32hex>-<16hex>-<2hex>".to_owned(),
            ));
        }
        if !matches!(
            self.target_kind.as_str(),
            "OpenApi" | "Protobuf" | "CargoPatchOverlay" | "GenericCommand"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_contract_v1 target_kind '{}'",
                self.target_kind
            )));
        }
        if !matches!(self.stage.as_str(), "Expand" | "Migrate" | "Contract") {
            return Err(KernelError::Storage(format!(
                "invalid srx_contract_v1 stage '{}'",
                self.stage
            )));
        }
        if !matches!(
            self.state.as_str(),
            "Draft"
                | "Verifying"
                | "Verified"
                | "Expanding"
                | "Migrating"
                | "Contracting"
                | "Landed"
                | "Blocked"
                | "Reverting"
                | "Reverted"
                | "Compensated"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_contract_v1 state '{}'",
                self.state
            )));
        }
        if !matches!(
            self.action.as_str(),
            "create" | "verify" | "advance" | "revert" | "narrow_precondition"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_contract_v1 action '{}'",
                self.action
            )));
        }
        if !is_lower_hex_exact(&self.manifest_cas_blake3, 64) {
            return Err(KernelError::Storage(
                "srx_contract_v1 manifest_cas_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(digest) = &self.precondition_digest
            && !is_lower_hex_exact(digest, 64)
        {
            return Err(KernelError::Storage(
                "srx_contract_v1 precondition_digest must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(reason) = &self.reason {
            if reason.trim().is_empty() || reason.len() > MAX_CONTRACT_EXT_REASON_BYTES {
                return Err(KernelError::Storage(format!(
                    "srx_contract_v1 reason must be 1..={MAX_CONTRACT_EXT_REASON_BYTES} bytes"
                )));
            }
            if reason.chars().any(|c| {
                (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c)
            }) {
                return Err(KernelError::Storage(
                    "srx_contract_v1 reason contains forbidden control or invisible characters"
                        .to_owned(),
                ));
            }
        }
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_contract_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_CONTRACT_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_contract_v1 exceeds {MAX_CONTRACT_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_contract_v1"` into an existing `ext_jcs` object and returns canonical JCS.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_contract_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            CONTRACT_EXT_JCS_KEY,
            val,
            MAX_CONTRACT_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_contract_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, CONTRACT_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_contract_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_contract_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned incident reproducer and twin metadata inside `ext_jcs` (`RFC-C1`).
pub const TWIN_EXT_JCS_KEY: &str = "srx_twin_v1";
/// Supported schema version for [`TwinExtV1`].
pub const TWIN_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_twin_v1"` entry (`16 KiB`).
pub const MAX_TWIN_EXT_JCS_BYTES: usize = 16 * 1024;
const MAX_TWIN_EXT_FIELD_BYTES: usize = 256;

/// Versioned incident reproducer and shadow-corpus audit metadata stored under `audit_events.ext_jcs["srx_twin_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinExtV1 {
    pub schema_ver: u32,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declassification_receipt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterfactual_diff_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption_id: Option<String>,
}

fn validate_twin_opt_text(
    val: Option<&str>,
    max_bytes: usize,
    label: &str,
) -> Result<(), KernelError> {
    if let Some(raw) = val {
        if raw.trim().is_empty() || raw.len() > max_bytes {
            return Err(KernelError::Storage(format!(
                "srx_twin_v1 {label} must be 1..={max_bytes} bytes"
            )));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c) || crate::is_bidi_override(c))
        {
            return Err(KernelError::Storage(format!(
                "srx_twin_v1 {label} contains forbidden control or invisible characters"
            )));
        }
    }
    Ok(())
}

impl TwinExtV1 {
    /// Validates field bounds, lowercase UUID/BLAKE3 hex, and action/outcome enums.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != TWIN_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_twin_v1 schema_ver must equal {TWIN_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "repro_ingest"
                | "repro_run"
                | "shadow_replay"
                | "proof_decayed"
                | "twin_ingest"
                | "twin_spawn"
                | "twin_step"
                | "twin_diff"
                | "twin_teardown"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_twin_v1 action '{}'",
                self.action
            )));
        }
        if let Some(id) = &self.repro_id
            && !is_lower_uuid(id)
        {
            return Err(KernelError::Storage(
                "srx_twin_v1 repro_id must be a lowercase canonical UUID".to_owned(),
            ));
        }
        validate_twin_opt_text(self.trace_id.as_deref(), 128, "trace_id")?;
        if let Some(outcome) = &self.outcome
            && !matches!(
                outcome.as_str(),
                "Pending"
                    | "ReproducedRed"
                    | "FixedGreen"
                    | "TapeDiverged"
                    | "TwinInfraDiverged"
                    | "NonDeterministicFlaky"
            )
        {
            return Err(KernelError::Storage(format!(
                "invalid srx_twin_v1 outcome '{outcome}'"
            )));
        }
        if let Some(scrub) = &self.scrub_mode
            && !matches!(
                scrub.as_str(),
                "PseudonymizedEphemeral" | "DeclassifiedPinned"
            )
        {
            return Err(KernelError::Storage(format!(
                "invalid srx_twin_v1 scrub_mode '{scrub}'"
            )));
        }
        validate_twin_opt_text(
            self.declassification_receipt_id.as_deref(),
            128,
            "declassification_receipt_id",
        )?;
        if let Some(hex) = &self.bundle_blake3
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_twin_v1 bundle_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(hex) = &self.counterfactual_diff_digest
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_twin_v1 counterfactual_diff_digest must be 64 lowercase hex chars".to_owned(),
            ));
        }
        validate_twin_opt_text(
            self.assumption_id.as_deref(),
            MAX_TWIN_EXT_FIELD_BYTES,
            "assumption_id",
        )?;
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_twin_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_TWIN_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_twin_v1 exceeds {MAX_TWIN_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_twin_v1"` into an existing `ext_jcs` JSON object and returns canonical JCS.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_twin_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            TWIN_EXT_JCS_KEY,
            val,
            MAX_TWIN_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_twin_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, TWIN_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_twin_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_twin_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned HAVO and taste audit metadata inside `ext_jcs` (`RFC-H1`).
pub const HAVO_EXT_JCS_KEY: &str = "srx_havo_v1";
/// Supported schema version for [`HavoExtV1`].
pub const HAVO_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_havo_v1"` entry (`2 KiB`).
pub const MAX_HAVO_EXT_JCS_BYTES: usize = 2048;

/// JSON namespace key for versioned Checkpoint `0C-B` bootstrap audit metadata inside `ext_jcs`.
pub const BOOTSTRAP_EXT_KEY: &str = "srx_bootstrap_v1";
/// Supported schema version for [`BootstrapExtV1`].
pub const BOOTSTRAP_EXT_SCHEMA_VER: u32 = 1;
/// Monotonic `org_policy_state` scope governing self-host bootstrap promotion and verification.
pub const BOOTSTRAP_ORG_SCOPE: &str = "bootstrap:selfhost";
/// Maximum serialized byte size of the `"srx_bootstrap_v1"` entry (`4 KiB`).
pub const MAX_BOOTSTRAP_EXT_JCS_BYTES: usize = 4096;

/// Versioned Checkpoint `0C-B` bootstrap audit metadata stored under `ext_jcs["srx_bootstrap_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapExtV1 {
    pub schema_ver: u32,
    pub action: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_oid: Option<String>,
    pub quorum_verified: u16,
    pub walkthrough_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn validate_bootstrap_opt_text(
    val: Option<&str>,
    max_bytes: usize,
    label: &str,
) -> Result<(), KernelError> {
    if let Some(raw) = val {
        if raw.trim().is_empty() || raw.len() > max_bytes {
            return Err(KernelError::Storage(format!(
                "srx_bootstrap_v1 {label} must be 1..={max_bytes} bytes"
            )));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c) || crate::is_bidi_override(c))
        {
            return Err(KernelError::Storage(format!(
                "srx_bootstrap_v1 {label} contains forbidden control or invisible characters"
            )));
        }
        if !crate::LinearSecretMatcher::new()
            .find_matches(raw.as_bytes())
            .is_empty()
        {
            return Err(KernelError::Storage(format!(
                "srx_bootstrap_v1 {label} contains potential secret material"
            )));
        }
    }
    Ok(())
}

impl BootstrapExtV1 {
    /// Validates schema version, action enum, lowercase hex digests, secret hygiene, and `4 KiB` cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != BOOTSTRAP_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_bootstrap_v1 schema_ver must equal {BOOTSTRAP_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "manifest_emit"
                | "manifest_verify"
                | "eval_emit"
                | "eval_verify"
                | "promote_slot"
                | "recover_n2"
                | "freeze_scope"
                | "freeze_clear"
                | "freeze_abort"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_bootstrap_v1 action '{}'",
                self.action
            )));
        }
        if let Some(hex) = self.manifest_sha256.as_deref()
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_bootstrap_v1 manifest_sha256 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(oid) = self.candidate_oid.as_deref() {
            validate_lower_hex_oid("srx_bootstrap_v1 candidate_oid", oid)?;
        }
        validate_bootstrap_opt_text(self.freeze_scope.as_deref(), 128, "freeze_scope")?;
        validate_bootstrap_opt_text(self.reason.as_deref(), 256, "reason")?;
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_bootstrap_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_BOOTSTRAP_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_bootstrap_v1 exceeds {MAX_BOOTSTRAP_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_bootstrap_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_bootstrap_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            BOOTSTRAP_EXT_KEY,
            val,
            MAX_BOOTSTRAP_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_bootstrap_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, BOOTSTRAP_EXT_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_bootstrap_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_bootstrap_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned speculative draft audit metadata (`RFC-H1B`).
pub const SPECULATE_EXT_KEY: &str = "srx_speculate_v1";
/// Supported schema version for [`SpeculateExtV1`].
pub const SPECULATE_EXT_SCHEMA_VER: u32 = 1;
/// Monotonic `org_policy_state` scope governing speculative pre-builds (`RFC-H1B`).
pub const SPECULATE_ORG_SCOPE: &str = "speculate:drafts";
/// Maximum serialized byte size of the `"srx_speculate_v1"` entry (`2 KiB`).
pub const MAX_SPECULATE_EXT_JCS_BYTES: usize = 2048;

/// Versioned `RFC-H1B` speculative draft audit metadata stored under `ext_jcs["srx_speculate_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateExtV1 {
    pub schema_ver: u32,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_digest_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_spend_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SpeculateExtV1 {
    /// Validates schema version, action enum, lowercase hex digests, secret hygiene, and `2 KiB` cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != SPECULATE_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_speculate_v1 schema_ver must equal {SPECULATE_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "draft_queued"
                | "draft_building"
                | "draft_ready"
                | "draft_open"
                | "draft_discard"
                | "draft_evicted"
                | "draft_failed"
                | "power_skip"
                | "freeze_scope"
                | "freeze_clear"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_speculate_v1 action '{}'",
                self.action
            )));
        }
        if let Some(hex) = self.draft_id_hex.as_deref()
            && !is_lower_hex_exact(hex, 32)
        {
            return Err(KernelError::Storage(
                "srx_speculate_v1 draft_id_hex must be 32 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(hex) = self.workspace_id_hex.as_deref()
            && !is_lower_hex_exact(hex, 32)
        {
            return Err(KernelError::Storage(
                "srx_speculate_v1 workspace_id_hex must be 32 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(hex) = self.plan_digest_blake3.as_deref()
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_speculate_v1 plan_digest_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if let Some(st) = self.state.as_deref()
            && !matches!(
                st,
                "Queued" | "Building" | "Ready" | "Opened" | "Evicted" | "Failed"
            )
        {
            return Err(KernelError::Storage(format!(
                "invalid srx_speculate_v1 state '{st}'"
            )));
        }
        validate_bootstrap_opt_text(self.freeze_scope.as_deref(), 128, "freeze_scope")?;
        validate_bootstrap_opt_text(self.reason.as_deref(), 256, "reason")?;
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_speculate_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_SPECULATE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_speculate_v1 exceeds {MAX_SPECULATE_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_speculate_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_speculate_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            SPECULATE_EXT_KEY,
            val,
            MAX_SPECULATE_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_speculate_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, SPECULATE_EXT_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_speculate_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_speculate_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned `Lane 1` `.wasm` checker lifecycle audits (`RFC-H1C`).
pub const CHECKER_LIB_EXT_JCS_KEY: &str = "srx_checker_lib_v1";
/// Supported schema version for [`CheckerLibExtV1`].
pub const CHECKER_LIB_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_checker_lib_v1"` entry (`2 KiB`).
pub const MAX_CHECKER_LIB_EXT_JCS_BYTES: usize = 2048;

/// Versioned `RFC-H1C` checker lifecycle audit metadata stored under `ext_jcs["srx_checker_lib_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerLibExtV1 {
    pub schema_ver: u32,
    pub action: String,
    pub checker_id: String,
    pub wasm_blake3: String,
    pub liveness_receipt_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_approval_blake3: Option<String>,
    pub state: String,
    pub walkthrough_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CheckerLibExtV1 {
    /// Validates schema version, action/state enums, hex digests, secret hygiene, and `2 KiB` cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != CHECKER_LIB_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_checker_lib_v1 schema_ver must equal {CHECKER_LIB_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "promote" | "quarantine_tombstone" | "restore" | "retire"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_checker_lib_v1 action '{}'",
                self.action
            )));
        }
        if !matches!(
            self.state.as_str(),
            "Draft" | "Active" | "Quarantined" | "Retired"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_checker_lib_v1 state '{}'",
                self.state
            )));
        }
        validate_bootstrap_opt_text(Some(self.checker_id.as_str()), 128, "checker_id")?;
        if !is_lower_hex_exact(&self.wasm_blake3, 64) {
            return Err(KernelError::Storage(
                "srx_checker_lib_v1 wasm_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if !is_lower_hex_exact(&self.liveness_receipt_blake3, 64) {
            return Err(KernelError::Storage(
                "srx_checker_lib_v1 liveness_receipt_blake3 must be 64 lowercase hex chars"
                    .to_owned(),
            ));
        }
        if self.action == "retire" && self.retired_approval_blake3.is_none() {
            return Err(KernelError::Storage(
                "srx_checker_lib_v1 retire requires retired_approval_blake3".to_owned(),
            ));
        }
        if let Some(hex) = self.retired_approval_blake3.as_deref()
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_checker_lib_v1 retired_approval_blake3 must be 64 lowercase hex chars"
                    .to_owned(),
            ));
        }
        validate_bootstrap_opt_text(self.reason.as_deref(), 256, "reason")?;
        let encoded =
            crate::to_jcs(&serde_json::to_value(self).map_err(|e| {
                KernelError::Storage(format!("serialize srx_checker_lib_v1: {e}"))
            })?)?;
        if encoded.len() > MAX_CHECKER_LIB_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_checker_lib_v1 exceeds {MAX_CHECKER_LIB_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_checker_lib_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_checker_lib_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            CHECKER_LIB_EXT_JCS_KEY,
            val,
            MAX_CHECKER_LIB_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_checker_lib_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, CHECKER_LIB_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_checker_lib_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_checker_lib_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned delegated policy envelope audits (`RFC-H2`).
pub const ENVELOPE_EXT_JCS_KEY: &str = "srx_envelope_v1";
/// Supported schema version for [`EnvelopeExtV1`].
pub const ENVELOPE_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_envelope_v1"` entry (`2 KiB`).
pub const MAX_ENVELOPE_EXT_JCS_BYTES: usize = 2048;

/// Versioned `RFC-H2` delegated envelope audit metadata stored under `ext_jcs["srx_envelope_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeExtV1 {
    pub schema_ver: u32,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiation_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl EnvelopeExtV1 {
    /// Validates schema version, action enum, lowercase hex IDs/digests, secret hygiene, and `2 KiB` cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != ENVELOPE_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_envelope_v1 schema_ver must equal {ENVELOPE_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "mint" | "revoke" | "revoke_all" | "ratify" | "reject" | "a2a_step"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_envelope_v1 action '{}'",
                self.action
            )));
        }
        for (hex_opt, label) in [
            (self.envelope_id_hex.as_deref(), "envelope_id_hex"),
            (self.proposal_id_hex.as_deref(), "proposal_id_hex"),
            (self.negotiation_id_hex.as_deref(), "negotiation_id_hex"),
        ] {
            if let Some(hex) = hex_opt
                && !is_lower_hex_exact(hex, 32)
            {
                return Err(KernelError::Storage(format!(
                    "srx_envelope_v1 {label} must be 32 lowercase hex chars"
                )));
            }
        }
        if let Some(hex) = self.digest_blake3.as_deref()
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_envelope_v1 digest_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        validate_bootstrap_opt_text(self.template_id.as_deref(), 64, "template_id")?;
        validate_bootstrap_opt_text(self.state.as_deref(), 32, "state")?;
        validate_bootstrap_opt_text(self.reason.as_deref(), 256, "reason")?;
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_envelope_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_ENVELOPE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_envelope_v1 exceeds {MAX_ENVELOPE_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_envelope_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_envelope_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            ENVELOPE_EXT_JCS_KEY,
            val,
            MAX_ENVELOPE_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_envelope_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, ENVELOPE_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_envelope_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_envelope_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned reply grounding, inspector, restart, and `ToolWhy` metadata
/// (`design/grounding.md`, keeps `srx-audit.db` frozen at `user_version = 1`).
pub const GROUNDING_EXT_JCS_KEY: &str = srx_proto::GROUNDING_AUDIT_EXT_NAMESPACE;
/// Supported schema version for [`GroundingExtV1`].
pub const GROUNDING_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_grounding_v1"` entry (`2 KiB`).
pub const MAX_GROUNDING_EXT_JCS_BYTES: usize = srx_proto::MAX_GROUNDING_AUDIT_EXT_BYTES;

/// Namespaced `"srx_grounding_v1"` payload persisted in `audit_events.ext_jcs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroundingExtV1 {
    pub schema_ver: u32,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_option: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_count: Option<u32>,
}

impl GroundingExtV1 {
    /// Validates schema version, action enum, lowercase hex fields, `ToolWhy` syntax,
    /// `K-INV-12` secret hygiene, and the `2 KiB` serialized cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != GROUNDING_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_grounding_v1 schema_ver must equal {GROUNDING_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "ground_check"
                | "agent_inspect"
                | "condition_halt"
                | "restart_invoke"
                | "ptc_replay"
                | "tool_why"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_grounding_v1 action '{}'",
                self.action
            )));
        }
        for (hex_opt, label) in [
            (self.session_id_hex.as_deref(), "session_id_hex"),
            (self.condition_id_hex.as_deref(), "condition_id_hex"),
        ] {
            if let Some(hex) = hex_opt
                && !is_lower_hex_exact(hex, 32)
            {
                return Err(KernelError::Storage(format!(
                    "srx_grounding_v1 {label} must be 32 lowercase hex chars"
                )));
            }
        }
        if let Some(hex) = self.digest_blake3.as_deref()
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_grounding_v1 digest_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        validate_bootstrap_opt_text(self.restart_option.as_deref(), 32, "restart_option")?;
        if let Some(why) = self.tool_why.as_deref() {
            srx_proto::validate_tool_why_syntax(why)
                .map_err(|e| KernelError::Storage(format!("srx_grounding_v1 tool_why: {e}")))?;
            validate_bootstrap_opt_text(Some(why), srx_proto::MAX_TOOL_WHY_BYTES, "tool_why")?;
        }
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_grounding_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_GROUNDING_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_grounding_v1 exceeds {MAX_GROUNDING_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_grounding_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_grounding_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            GROUNDING_EXT_JCS_KEY,
            val,
            MAX_GROUNDING_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_grounding_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, GROUNDING_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_grounding_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }
}

/// JSON namespace key for versioned off-box evolution and LoRA audit metadata (`RFC-H3`).
pub const EVOLUTION_EXT_JCS_KEY: &str = "srx_evolution_v1";
/// Supported schema version for [`EvolutionExtV1`].
pub const EVOLUTION_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_evolution_v1"` entry (`2 KiB`).
pub const MAX_EVOLUTION_EXT_JCS_BYTES: usize = 2048;

/// Versioned `RFC-H3` evolution audit metadata stored under `ext_jcs["srx_evolution_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionExtV1 {
    pub schema_ver: u32,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl EvolutionExtV1 {
    /// Validates schema version, action enum, lowercase hex IDs/digests, secret hygiene, and `2 KiB` cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != EVOLUTION_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_evolution_v1 schema_ver must equal {EVOLUTION_EXT_SCHEMA_VER}"
            )));
        }
        if !matches!(
            self.action.as_str(),
            "lora_submit"
                | "lora_eval"
                | "lora_promote"
                | "candidate_promote"
                | "candidate_reject"
                | "freeze_scope"
                | "freeze_clear"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid srx_evolution_v1 action '{}'",
                self.action
            )));
        }
        for (hex_opt, label) in [
            (self.adapter_id_hex.as_deref(), "adapter_id_hex"),
            (self.candidate_id_hex.as_deref(), "candidate_id_hex"),
        ] {
            if let Some(hex) = hex_opt
                && !is_lower_hex_exact(hex, 32)
            {
                return Err(KernelError::Storage(format!(
                    "srx_evolution_v1 {label} must be 32 lowercase hex chars"
                )));
            }
        }
        if let Some(hex) = self.digest_blake3.as_deref()
            && !is_lower_hex_exact(hex, 64)
        {
            return Err(KernelError::Storage(
                "srx_evolution_v1 digest_blake3 must be 64 lowercase hex chars".to_owned(),
            ));
        }
        validate_bootstrap_opt_text(self.state.as_deref(), 32, "state")?;
        validate_bootstrap_opt_text(self.reason.as_deref(), 256, "reason")?;
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_evolution_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_EVOLUTION_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_evolution_v1 exceeds {MAX_EVOLUTION_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_evolution_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_evolution_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            EVOLUTION_EXT_JCS_KEY,
            val,
            MAX_EVOLUTION_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_evolution_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, EVOLUTION_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_evolution_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_evolution_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned scheduled grant metadata inside `ext_jcs` (`ADR-0046`).
pub const SCHEDULED_GRANT_EXT_JCS_KEY: &str = "srx_scheduled_grant_v1";
/// Supported schema version for [`ScheduledGrantReceiptExtV1`].
pub const SCHEDULED_GRANT_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_scheduled_grant_v1"` entry (`2 KiB`).
pub const MAX_SCHEDULED_GRANT_EXT_JCS_BYTES: usize = 2048;

/// Event discriminator for [`ScheduledGrantReceiptExtV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduledGrantEventKind {
    Mint,
    Reserve,
    Settle,
    Release,
    Execute,
    BudgetExhausted,
    Revoke,
    RevokeAll,
    HeadDriftDenied,
}

/// Versioned scheduled grant audit metadata stored under `ext_jcs["srx_scheduled_grant_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledGrantReceiptExtV1 {
    pub schema_ver: u32,
    pub event_kind: ScheduledGrantEventKind,
    pub grant_id_hex: String,
    pub automation_id_hex: String,
    pub revocation_epoch: u64,
    pub runs_used: u64,
    pub spent_micro_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn validate_lower_hex_id16(field: &str, raw: &str) -> Result<(), KernelError> {
    if raw.len() != 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KernelError::Storage(format!(
            "srx_scheduled_grant_v1 {field} must be 32 lowercase hex characters"
        )));
    }
    Ok(())
}

impl ScheduledGrantReceiptExtV1 {
    /// Validates schema version, hex IDs, secret hygiene, and `2 KiB` encoded cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != SCHEDULED_GRANT_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_scheduled_grant_v1 schema_ver must equal {SCHEDULED_GRANT_EXT_SCHEMA_VER}"
            )));
        }
        validate_lower_hex_id16("grant_id_hex", &self.grant_id_hex)?;
        validate_lower_hex_id16("automation_id_hex", &self.automation_id_hex)?;
        if let Some(reason) = self.reason.as_deref() {
            if reason.len() > 256 {
                return Err(KernelError::Storage(
                    "srx_scheduled_grant_v1 reason must be <= 256 bytes".to_owned(),
                ));
            }
            if reason.chars().any(|c| {
                c.is_control() || crate::is_invisible_format(c) || crate::is_bidi_override(c)
            }) {
                return Err(KernelError::Storage(
                    "srx_scheduled_grant_v1 reason contains forbidden control or invisible characters"
                        .to_owned(),
                ));
            }
            if !crate::LinearSecretMatcher::new()
                .find_matches(reason.as_bytes())
                .is_empty()
            {
                return Err(KernelError::Storage(
                    "srx_scheduled_grant_v1 reason contains potential secret material".to_owned(),
                ));
            }
        }
        let encoded = crate::to_jcs(&serde_json::to_value(self).map_err(|e| {
            KernelError::Storage(format!("serialize srx_scheduled_grant_v1: {e}"))
        })?)?;
        if encoded.len() > MAX_SCHEDULED_GRANT_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_scheduled_grant_v1 exceeds {MAX_SCHEDULED_GRANT_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_scheduled_grant_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_scheduled_grant_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            SCHEDULED_GRANT_EXT_JCS_KEY,
            val,
            MAX_SCHEDULED_GRANT_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_scheduled_grant_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, SCHEDULED_GRANT_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_scheduled_grant_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_scheduled_grant_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// Event discriminator for [`HavoExtV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HavoExtKind {
    TasteEvent,
    TasteMutate,
    HavoEscape,
}

/// Versioned HAVO and taste audit metadata stored under `audit_events.ext_jcs["srx_havo_v1"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HavoExtV1 {
    pub schema_ver: u32,
    pub kind: HavoExtKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escape_incident_id: Option<String>,
}

fn validate_havo_decision_key(raw: &str) -> Result<(), KernelError> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(KernelError::Storage(
            "srx_havo_v1 decision_key must be 1..=128 bytes".to_owned(),
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err(KernelError::Storage(
            "srx_havo_v1 decision_key must use ASCII [a-z0-9:_-]".to_owned(),
        ));
    }
    Ok(())
}

impl HavoExtV1 {
    /// Validates required/forbidden fields per [`HavoExtKind`], bounds, and secret hygiene.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != HAVO_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_havo_v1 schema_ver must equal {HAVO_EXT_SCHEMA_VER}"
            )));
        }
        match self.kind {
            HavoExtKind::TasteEvent => {
                let key = self.decision_key.as_deref().ok_or_else(|| {
                    KernelError::Storage("srx_havo_v1 TasteEvent requires decision_key".to_owned())
                })?;
                validate_havo_decision_key(key)?;
                if self.reset_epoch.is_none() {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 TasteEvent requires reset_epoch".to_owned(),
                    ));
                }
                if self.escape_incident_id.is_some() {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 TasteEvent forbids escape_incident_id".to_owned(),
                    ));
                }
            }
            HavoExtKind::TasteMutate => {
                if self.reset_epoch.is_none() {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 TasteMutate requires reset_epoch".to_owned(),
                    ));
                }
                if let Some(key) = self.decision_key.as_deref() {
                    validate_havo_decision_key(key)?;
                }
                if self.escape_incident_id.is_some() {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 TasteMutate forbids escape_incident_id".to_owned(),
                    ));
                }
            }
            HavoExtKind::HavoEscape => {
                if self.decision_key.is_some() || self.reset_epoch.is_some() {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 HavoEscape forbids decision_key and reset_epoch".to_owned(),
                    ));
                }
                let incident = self.escape_incident_id.as_deref().ok_or_else(|| {
                    KernelError::Storage(
                        "srx_havo_v1 HavoEscape requires escape_incident_id".to_owned(),
                    )
                })?;
                if incident.trim().is_empty() || incident.len() > 128 {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 escape_incident_id must be 1..=128 bytes".to_owned(),
                    ));
                }
                if incident.chars().any(|c| {
                    c.is_control() || crate::is_invisible_format(c) || crate::is_bidi_override(c)
                }) {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 escape_incident_id contains forbidden control or invisible characters"
                            .to_owned(),
                    ));
                }
                if !crate::LinearSecretMatcher::new()
                    .find_matches(incident.as_bytes())
                    .is_empty()
                {
                    return Err(KernelError::Storage(
                        "srx_havo_v1 escape_incident_id contains potential secret material"
                            .to_owned(),
                    ));
                }
            }
        }
        let encoded = crate::to_jcs(
            &serde_json::to_value(self)
                .map_err(|e| KernelError::Storage(format!("serialize srx_havo_v1: {e}")))?,
        )?;
        if encoded.len() > MAX_HAVO_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_havo_v1 exceeds {MAX_HAVO_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges `"srx_havo_v1"` into an existing `ext_jcs` object, rejecting collisions.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_havo_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            HAVO_EXT_JCS_KEY,
            val,
            MAX_HAVO_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_havo_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw) = extract_namespaced_ext_jcs(ext_jcs, HAVO_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let ext: Self = serde_json::from_value(raw)
            .map_err(|e| KernelError::Storage(format!("invalid srx_havo_v1: {e}")))?;
        ext.validate()?;
        Ok(Some(ext))
    }

    /// Extracts `"srx_havo_v1"` from an `audit_outbox.payload_jcs` JSON object.
    pub fn extract_from_payload_jcs(payload_jcs: &str) -> Result<Option<String>, KernelError> {
        let Some(ext) = Self::extract_from_ext_jcs(payload_jcs)? else {
            return Ok(None);
        };
        Ok(Some(ext.merge_into_ext_jcs("{}")?))
    }
}

/// JSON namespace key for versioned assurance metadata inside `ext_jcs` (`SRX-ASSURE-08`).
pub const ASSURANCE_EXT_JCS_KEY: &str = "srx_assure_v1";
/// Supported schema version for [`AssuranceExtV1`].
pub const ASSURANCE_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_assure_v1"` entry (`8 KiB`).
pub const MAX_ASSURANCE_EXT_JCS_BYTES: usize = 8 * 1024;

const VALID_ASSURANCE_CONTROLS: &[&str] = &[
    "SRX-ASSURE-01",
    "SRX-ASSURE-02",
    "SRX-ASSURE-03",
    "SRX-ASSURE-04",
    "SRX-ASSURE-05",
    "SRX-ASSURE-06",
    "SRX-ASSURE-07",
    "SRX-ASSURE-08",
];
const VALID_ASSURANCE_OUTCOMES: &[&str] = &["pass", "hold", "deny", "exhausted", "inert"];

/// Versioned assurance metadata stored under `"srx_assure_v1"` inside `ext_jcs` (`SRX-ASSURE-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssuranceExtV1 {
    pub schema_ver: u32,
    pub control_id: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_cas_blake3: Option<String>,
}

fn validate_lower_hex_oid(field: &str, value: &str) -> Result<(), KernelError> {
    if !matches!(value.len(), 40 | 64)
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KernelError::Storage(format!(
            "{field} must be 40 or 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

impl AssuranceExtV1 {
    /// Validates all field bounds, control IDs, outcomes, and hex encodings fail-closed.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != ASSURANCE_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "srx_assure_v1 schema_ver must equal {ASSURANCE_EXT_SCHEMA_VER}"
            )));
        }
        if !VALID_ASSURANCE_CONTROLS.contains(&self.control_id.as_str()) {
            return Err(KernelError::Storage(format!(
                "invalid srx_assure_v1 control_id '{}'",
                self.control_id
            )));
        }
        if !VALID_ASSURANCE_OUTCOMES.contains(&self.outcome.as_str()) {
            return Err(KernelError::Storage(format!(
                "invalid srx_assure_v1 outcome '{}'",
                self.outcome
            )));
        }
        if let Some(oid) = &self.tree_oid {
            validate_lower_hex_oid("srx_assure_v1.tree_oid", oid)?;
        }
        if let Some(digest) = &self.liveness_digest_hex {
            validate_sha256_lower_hex("srx_assure_v1.liveness_digest_hex", digest)?;
        }
        if let Some(digest) = &self.evidence_cas_blake3 {
            validate_sha256_lower_hex("srx_assure_v1.evidence_cas_blake3", digest)?;
        }
        Ok(())
    }

    /// Merges validated `"srx_assure_v1"` into an existing `ext_jcs` JSON object.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let assure_val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_assure_v1: {e}")))?;
        merge_namespaced_ext_jcs(
            existing_ext_jcs,
            ASSURANCE_EXT_JCS_KEY,
            assure_val,
            MAX_ASSURANCE_EXT_JCS_BYTES,
        )
    }

    /// Extracts and validates `"srx_assure_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let Some(raw_assure) = extract_namespaced_ext_jcs(ext_jcs, ASSURANCE_EXT_JCS_KEY)? else {
            return Ok(None);
        };
        let raw_jcs = crate::to_jcs(&raw_assure)?;
        if raw_jcs.len() > MAX_ASSURANCE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_assure_v1 exceeds {MAX_ASSURANCE_EXT_JCS_BYTES} bytes"
            )));
        }
        let assure: Self = serde_json::from_value(raw_assure.clone())
            .map_err(|e| KernelError::Storage(format!("invalid srx_assure_v1: {e}")))?;
        assure.validate()?;
        Ok(Some(assure))
    }
}

/// JSON namespace key for versioned Context Receipt metadata inside `compute_receipts.ext_jcs`.
pub const CONTEXT_RECEIPT_EXT_JCS_KEY: &str = "srx_context_receipt_v1";
/// Supported schema version for [`ContextReceiptExtV1`].
pub const CONTEXT_RECEIPT_EXT_SCHEMA_VER: u32 = 1;
/// Maximum serialized byte size of the `"srx_context_receipt_v1"` sub-object (`2 KiB`).
pub const MAX_CONTEXT_RECEIPT_EXT_JCS_BYTES: usize = 2048;

/// Versioned scrubbed input digest metadata stored under `"srx_context_receipt_v1"` (`ADR-0044`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextReceiptExtV1 {
    pub schema_ver: u32,
    pub system_prompt_blake3: String,
    pub context_bundle_blake3: String,
    pub tool_schema_blake3: String,
    pub input_bytes: u64,
    pub redacted_fields: u32,
}

impl ContextReceiptExtV1 {
    /// Validates schema version, lowercase 64-hex BLAKE3 digests, and the `2048`-byte sub-object cap.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_ver != CONTEXT_RECEIPT_EXT_SCHEMA_VER {
            return Err(KernelError::Storage(format!(
                "unsupported srx_context_receipt_v1 schema_ver {}",
                self.schema_ver
            )));
        }
        for (name, hex) in [
            ("system_prompt_blake3", self.system_prompt_blake3.as_str()),
            ("context_bundle_blake3", self.context_bundle_blake3.as_str()),
            ("tool_schema_blake3", self.tool_schema_blake3.as_str()),
        ] {
            if hex.len() != 64
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(KernelError::Storage(format!(
                    "srx_context_receipt_v1.{name} must be 64 lowercase hex chars"
                )));
            }
        }
        let value = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_context_receipt_v1: {e}")))?;
        let encoded = crate::to_jcs(&value)?;
        if encoded.len() > MAX_CONTEXT_RECEIPT_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_context_receipt_v1 exceeds {MAX_CONTEXT_RECEIPT_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Merges this receipt into an existing `ext_jcs` JSON object string, keeping sibling keys.
    pub fn merge_into_ext_jcs(&self, existing_ext_jcs: &str) -> Result<String, KernelError> {
        self.validate()?;
        let trimmed = existing_ext_jcs.trim();
        let mut obj: serde_json::Map<String, serde_json::Value> = if trimmed.is_empty() {
            serde_json::Map::new()
        } else {
            let v: serde_json::Value = serde_json::from_str(trimmed)
                .map_err(|e| KernelError::Storage(format!("invalid ext_jcs JSON: {e}")))?;
            match v {
                serde_json::Value::Object(m) => m,
                _ => return Err(KernelError::Storage("ext_jcs must be a JSON object".into())),
            }
        };
        let sub = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_context_receipt_v1: {e}")))?;
        obj.insert(CONTEXT_RECEIPT_EXT_JCS_KEY.to_owned(), sub);
        let merged = crate::to_jcs(&serde_json::Value::Object(obj))?;
        if merged.len() > MAX_COMPUTE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(merged)
    }

    /// Extracts and validates `"srx_context_receipt_v1"` if present in `ext_jcs`.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        if ext_jcs.len() > MAX_COMPUTE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
            )));
        }
        let v: serde_json::Value = serde_json::from_str(ext_jcs)
            .map_err(|e| KernelError::Storage(format!("invalid ext_jcs JSON: {e}")))?;
        let Some(raw) = v
            .as_object()
            .and_then(|m| m.get(CONTEXT_RECEIPT_EXT_JCS_KEY))
        else {
            return Ok(None);
        };
        let sub_jcs = crate::to_jcs(raw)?;
        if sub_jcs.len() > MAX_CONTEXT_RECEIPT_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "srx_context_receipt_v1 exceeds {MAX_CONTEXT_RECEIPT_EXT_JCS_BYTES} bytes"
            )));
        }
        let parsed: Self = serde_json::from_value(raw.clone())
            .map_err(|e| KernelError::Storage(format!("invalid srx_context_receipt_v1: {e}")))?;
        parsed.validate()?;
        Ok(Some(parsed))
    }
}

#[cfg(test)]
mod finops_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_finops() -> FinOpsExtV1 {
        let mut billing_tags = BTreeMap::new();
        billing_tags.insert("team".to_owned(), "platform".to_owned());
        billing_tags.insert("env".to_owned(), "prod".to_owned());
        FinOpsExtV1 {
            schema_ver: FINOPS_EXT_SCHEMA_VER,
            bucket: FinOpsBucket::Llm,
            estimated: false,
            cost_center: Some("eng-101".to_owned()),
            pricing_rev: Some("a".repeat(64)),
            route_attestation_sha256: Some("b".repeat(64)),
            spend_lease_id: Some("01950000-0000-7000-8000-000000000001".to_owned()),
            traceparent: Some("00-01010101010101010101010101010101-0a0b0c0d0e0f1011-01".to_owned()),
            billing_tags,
        }
    }

    #[test]
    fn finops_merge_and_extract_preserve_sibling_keys_in_jcs() -> Result<(), KernelError> {
        let finops = sample_finops();
        let merged = finops.merge_into_ext_jcs(r#"{"mesh_hop":{"hops":2}}"#)?;
        assert!(merged.contains("\"mesh_hop\":{\"hops\":2}"));
        assert!(merged.contains("\"srx_finops_v1\""));
        let extracted = FinOpsExtV1::extract_from_ext_jcs(&merged)?;
        assert_eq!(extracted, Some(finops));
        Ok(())
    }

    #[test]
    fn finops_rejects_unknown_fields_bad_fields_and_overflow() {
        let bad_unknown =
            r#"{"srx_finops_v1":{"schema_ver":1,"bucket":"llm","estimated":false,"extra":1}}"#;
        assert!(FinOpsExtV1::extract_from_ext_jcs(bad_unknown).is_err());

        let mut bad_hex = sample_finops();
        bad_hex.pricing_rev = Some("A".repeat(64));
        assert!(bad_hex.validate().is_err());

        let mut bad_tp = sample_finops();
        bad_tp.traceparent = Some("invalid".to_owned());
        assert!(bad_tp.validate().is_err());

        let mut too_many_tags = sample_finops();
        for i in 0..9 {
            too_many_tags
                .billing_tags
                .insert(format!("k{i}"), "v".to_owned());
        }
        assert!(too_many_tags.validate().is_err());

        let huge_sibling = format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX_COMPUTE_EXT_JCS_BYTES));
        assert!(sample_finops().merge_into_ext_jcs(&huge_sibling).is_err());
    }

    #[test]
    fn finops_rejects_c1_controls_untrimmed_zero_digest_nil_uuid_and_oversized_input() {
        let mut c1_cc = sample_finops();
        c1_cc.cost_center = Some("eng\u{0085}101".to_owned());
        assert!(c1_cc.validate().is_err());

        let mut blank_cc = sample_finops();
        blank_cc.cost_center = Some("   ".to_owned());
        assert!(blank_cc.validate().is_err());

        let mut padded_cc = sample_finops();
        padded_cc.cost_center = Some(" eng-101 ".to_owned());
        assert!(padded_cc.validate().is_err());

        let mut zero_rev = sample_finops();
        zero_rev.pricing_rev = Some("0".repeat(64));
        assert!(zero_rev.validate().is_err());

        let mut zero_att = sample_finops();
        zero_att.route_attestation_sha256 = Some("0".repeat(64));
        assert!(zero_att.validate().is_err());

        let mut nil_lease = sample_finops();
        nil_lease.spend_lease_id = Some(Uuid::nil().hyphenated().to_string());
        assert!(nil_lease.validate().is_err());

        let mut compact_lease = sample_finops();
        compact_lease.spend_lease_id = Some("01950000000070008000000000000001".to_owned());
        assert!(compact_lease.validate().is_err());

        let oversized_garbage = "!".repeat(MAX_COMPUTE_EXT_JCS_BYTES + 1);
        let err = sample_finops()
            .merge_into_ext_jcs(&oversized_garbage)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("exceeds"));
    }
}

#[cfg(test)]
mod assurance_tests {
    use super::*;

    #[test]
    fn assurance_ext_merge_extract_and_rejects_bad_values() -> Result<(), KernelError> {
        let ext = AssuranceExtV1 {
            schema_ver: ASSURANCE_EXT_SCHEMA_VER,
            control_id: "SRX-ASSURE-01".to_owned(),
            outcome: "deny".to_owned(),
            tree_oid: Some("a".repeat(40)),
            liveness_digest_hex: Some("b".repeat(64)),
            evidence_cas_blake3: Some("c".repeat(64)),
        };
        let merged = ext.merge_into_ext_jcs(r#"{"other":{"k":1}}"#)?;
        assert_eq!(AssuranceExtV1::extract_from_ext_jcs(&merged)?, Some(ext));

        let legacy_json =
            r#"{"srx_assure_v1":{"schema_ver":1,"control_id":"SRX-ASSURE-01","outcome":"pass"}}"#;
        let legacy = AssuranceExtV1::extract_from_ext_jcs(legacy_json)?;
        assert_eq!(
            legacy
                .as_ref()
                .and_then(|e| e.evidence_cas_blake3.as_deref()),
            None
        );

        let assure_04 = AssuranceExtV1 {
            schema_ver: ASSURANCE_EXT_SCHEMA_VER,
            control_id: "SRX-ASSURE-04".to_owned(),
            outcome: "pass".to_owned(),
            tree_oid: None,
            liveness_digest_hex: None,
            evidence_cas_blake3: Some("d".repeat(64)),
        };
        assert!(assure_04.validate().is_ok());

        let bad_cas = AssuranceExtV1 {
            evidence_cas_blake3: Some("D".repeat(64)),
            ..assure_04.clone()
        };
        assert!(bad_cas.validate().is_err());

        let short_cas = AssuranceExtV1 {
            evidence_cas_blake3: Some("abcd".to_owned()),
            ..assure_04.clone()
        };
        assert!(short_cas.validate().is_err());

        let bad_ctrl = AssuranceExtV1 {
            control_id: "SRX-ASSURE-99".to_owned(),
            ..assure_04
        };
        assert!(bad_ctrl.validate().is_err());

        let bad_outcome = AssuranceExtV1 {
            outcome: "unknown".to_owned(),
            control_id: "SRX-ASSURE-01".to_owned(),
            ..bad_ctrl
        };
        assert!(bad_outcome.validate().is_err());
        Ok(())
    }

    #[test]
    fn review_proof_ext_merge_extract_and_payload_jcs() -> Result<(), KernelError> {
        let rid = Uuid::now_v7().to_string();
        let ext = ReviewProofExtV1 {
            schema_ver: REVIEW_PROOF_EXT_SCHEMA_VER,
            review_id: Some(rid),
            scope_id: "autoclear:sharbh".to_owned(),
            action: "decide".to_owned(),
            tier: Some("WalkthroughRequired".to_owned()),
            disposition: Some("AcceptRisk".to_owned()),
            reason: Some("Approved with 7d TTL".to_owned()),
            global_epoch: 1,
            repo_epoch: 2,
            frozen: false,
            proof_bundle_blake3: Some("c".repeat(64)),
            expires_ns: Some(9_000_000_000),
        };
        let payload = ext.merge_into_ext_jcs(r#"{"note":"ok"}"#)?;
        let extracted_json = ReviewProofExtV1::extract_from_payload_jcs(&payload)?
            .unwrap_or_else(|| panic!("expected srx_review_proof_v1"));
        assert_eq!(
            ReviewProofExtV1::extract_from_ext_jcs(&extracted_json)?,
            Some(ext.clone())
        );
        assert_eq!(
            ReviewProofExtV1::extract_from_payload_jcs(r#"{"note":"plain"}"#)?,
            None
        );

        let mut bad_scope = ext.clone();
        bad_scope.scope_id = "other:scope".to_owned();
        assert!(bad_scope.validate().is_err());

        let mut bad_hex = ext;
        bad_hex.proof_bundle_blake3 = Some("ABCDEF".to_owned());
        assert!(bad_hex.validate().is_err());
        Ok(())
    }

    #[test]
    fn contract_ext_merge_extract_and_coexists_with_review_proof() -> Result<(), KernelError> {
        let rid = Uuid::now_v7().to_string();
        let bid = Uuid::now_v7().to_string();
        let txid = Uuid::now_v7().to_string();
        let review_ext = ReviewProofExtV1 {
            schema_ver: REVIEW_PROOF_EXT_SCHEMA_VER,
            review_id: Some(rid),
            scope_id: "autoclear:sharbh".to_owned(),
            action: "decide".to_owned(),
            tier: Some("StandardReview".to_owned()),
            disposition: Some("NarrowPrecondition".to_owned()),
            reason: Some("Contract verified".to_owned()),
            global_epoch: 1,
            repo_epoch: 1,
            frozen: false,
            proof_bundle_blake3: Some("a".repeat(64)),
            expires_ns: None,
        };
        let contract_ext = ContractExtV1 {
            schema_ver: CONTRACT_EXT_SCHEMA_VER,
            batch_id: bid,
            contract_tx_id: txid,
            traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_owned(),
            target_kind: "OpenApi".to_owned(),
            stage: "Expand".to_owned(),
            state: "Verified".to_owned(),
            action: "narrow_precondition".to_owned(),
            repo_count: 2,
            skew_ok: true,
            revert_verified: true,
            manifest_cas_blake3: "b".repeat(64),
            precondition_digest: Some("c".repeat(64)),
            reason: Some("Narrow optional field".to_owned()),
        };
        let merged = contract_ext.merge_into_ext_jcs(&review_ext.merge_into_ext_jcs("{}")?)?;
        assert_eq!(
            ReviewProofExtV1::extract_from_ext_jcs(&merged)?,
            Some(review_ext)
        );
        assert_eq!(
            ContractExtV1::extract_from_ext_jcs(&merged)?,
            Some(contract_ext.clone())
        );

        let mut bad_tp = contract_ext.clone();
        bad_tp.traceparent = "00-BAD".to_owned();
        assert!(bad_tp.validate().is_err());

        let mut bad_action = contract_ext.clone();
        bad_action.action = "force_push".to_owned();
        assert!(bad_action.validate().is_err());

        let mut bad_digest = contract_ext;
        bad_digest.manifest_cas_blake3 = "B".repeat(64);
        assert!(bad_digest.validate().is_err());
        Ok(())
    }

    #[test]
    fn twin_ext_merge_extract_and_rejects_bad_fields() -> Result<(), KernelError> {
        let rid = Uuid::now_v7().to_string();
        let ext = TwinExtV1 {
            schema_ver: TWIN_EXT_SCHEMA_VER,
            action: "repro_ingest".to_owned(),
            repro_id: Some(rid),
            trace_id: Some("trace-abc-123".to_owned()),
            outcome: Some("ReproducedRed".to_owned()),
            scrub_mode: Some("PseudonymizedEphemeral".to_owned()),
            declassification_receipt_id: None,
            bundle_blake3: Some("e".repeat(64)),
            counterfactual_diff_digest: Some("f".repeat(64)),
            assumption_id: None,
        };
        let merged = ext.merge_into_ext_jcs("{}")?;
        assert_eq!(TwinExtV1::extract_from_ext_jcs(&merged)?, Some(ext.clone()));
        assert_eq!(
            TwinExtV1::extract_from_payload_jcs(&merged)?,
            Some(merged.clone())
        );

        let mut bad_action = ext.clone();
        bad_action.action = "raw_dump".to_owned();
        assert!(bad_action.validate().is_err());

        let mut bad_outcome = ext.clone();
        bad_outcome.outcome = Some("SilentlyGreen".to_owned());
        assert!(bad_outcome.validate().is_err());

        let mut bad_hex = ext;
        bad_hex.bundle_blake3 = Some("E".repeat(64));
        assert!(bad_hex.validate().is_err());
        Ok(())
    }

    #[test]
    fn havo_ext_matrix_duplicate_keys_and_collision_rejection() -> Result<(), KernelError> {
        let ev = HavoExtV1 {
            schema_ver: HAVO_EXT_SCHEMA_VER,
            kind: HavoExtKind::TasteEvent,
            decision_key: Some("fmt:trailing_comma".to_owned()),
            reset_epoch: Some(1),
            escape_incident_id: None,
        };
        let merged = ev.merge_into_ext_jcs(r#"{"other":1}"#)?;
        assert_eq!(HavoExtV1::extract_from_ext_jcs(&merged)?, Some(ev.clone()));
        assert_eq!(
            HavoExtV1::extract_from_payload_jcs(&merged)?,
            Some(ev.merge_into_ext_jcs("{}")?)
        );
        // Collision must fail closed instead of silently overwriting.
        assert!(ev.merge_into_ext_jcs(&merged).is_err());
        // Duplicate keys at any depth must fail closed.
        let dup = r#"{"other":1,"other":2}"#;
        assert!(extract_namespaced_ext_jcs(dup, "other").is_err());
        assert!(ev.merge_into_ext_jcs(dup).is_err());

        // TasteMutate allows omitted decision_key for ResetAll.
        let reset = HavoExtV1 {
            schema_ver: HAVO_EXT_SCHEMA_VER,
            kind: HavoExtKind::TasteMutate,
            decision_key: None,
            reset_epoch: Some(2),
            escape_incident_id: None,
        };
        assert!(reset.validate().is_ok());

        // HavoEscape requires incident id and forbids decision_key/reset_epoch.
        let esc = HavoExtV1 {
            schema_ver: HAVO_EXT_SCHEMA_VER,
            kind: HavoExtKind::HavoEscape,
            decision_key: None,
            reset_epoch: None,
            escape_incident_id: Some("inc-2026-01".to_owned()),
        };
        assert!(esc.validate().is_ok());

        let mut bad_esc = esc.clone();
        bad_esc.reset_epoch = Some(1);
        assert!(bad_esc.validate().is_err());

        let mut secret_esc = esc;
        secret_esc.escape_incident_id = Some("sk-proj-1234567890abcdefghijklmnop".to_owned());
        assert!(secret_esc.validate().is_err());

        let mut bad_key = ev;
        bad_key.decision_key = Some("FMT:BadKey".to_owned());
        assert!(bad_key.validate().is_err());
        Ok(())
    }

    #[test]
    fn bootstrap_ext_roundtrip_and_rejects_bad_fields() -> Result<(), KernelError> {
        let ext = BootstrapExtV1 {
            schema_ver: BOOTSTRAP_EXT_SCHEMA_VER,
            action: "manifest_verify".to_owned(),
            generation: 3,
            manifest_sha256: Some("a".repeat(64)),
            candidate_oid: Some("b".repeat(40)),
            quorum_verified: 2,
            walkthrough_required: true,
            freeze_scope: Some(BOOTSTRAP_ORG_SCOPE.to_owned()),
            reason: Some("Checkpoint 0C-B quorum check".to_owned()),
        };
        let merged = ext.merge_into_ext_jcs("{}")?;
        assert_eq!(
            BootstrapExtV1::extract_from_ext_jcs(&merged)?,
            Some(ext.clone())
        );
        assert_eq!(
            BootstrapExtV1::extract_from_payload_jcs(&merged)?,
            Some(merged.clone())
        );
        assert!(ext.merge_into_ext_jcs(&merged).is_err());

        let mut bad_action = ext.clone();
        bad_action.action = "bypass".to_owned();
        assert!(bad_action.validate().is_err());

        let mut bad_hex = ext.clone();
        bad_hex.manifest_sha256 = Some("A".repeat(64));
        assert!(bad_hex.validate().is_err());

        let mut bad_oid = ext.clone();
        bad_oid.candidate_oid = Some("1234".to_owned());
        assert!(bad_oid.validate().is_err());

        let mut bad_secret = ext;
        bad_secret.reason = Some("sk-proj-1234567890abcdefghijklmnop".to_owned());
        assert!(bad_secret.validate().is_err());
        Ok(())
    }

    #[test]
    fn speculate_ext_roundtrip_and_rejects_bad_fields() -> Result<(), KernelError> {
        let ext = SpeculateExtV1 {
            schema_ver: SPECULATE_EXT_SCHEMA_VER,
            action: "draft_ready".to_owned(),
            draft_id_hex: Some("11".repeat(16)),
            workspace_id_hex: Some("22".repeat(16)),
            plan_digest_blake3: Some("33".repeat(32)),
            state: Some("Ready".to_owned()),
            cloud_spend_micro_usd: Some(0),
            freeze_scope: Some(SPECULATE_ORG_SCOPE.to_owned()),
            reason: Some("Draft passed local checks".to_owned()),
        };
        let merged = ext.merge_into_ext_jcs("{}")?;
        assert_eq!(
            SpeculateExtV1::extract_from_ext_jcs(&merged)?,
            Some(ext.clone())
        );
        assert_eq!(
            SpeculateExtV1::extract_from_payload_jcs(&merged)?,
            Some(merged.clone())
        );
        assert!(ext.merge_into_ext_jcs(&merged).is_err());

        let mut bad_action = ext.clone();
        bad_action.action = "bypass".to_owned();
        assert!(bad_action.validate().is_err());

        let mut bad_state = ext.clone();
        bad_state.state = Some("Unknown".to_owned());
        assert!(bad_state.validate().is_err());

        let mut bad_hex = ext.clone();
        bad_hex.plan_digest_blake3 = Some("FF".repeat(32));
        assert!(bad_hex.validate().is_err());

        let mut bad_secret = ext;
        bad_secret.reason = Some("sk-proj-1234567890abcdefghijklmnop".to_owned());
        assert!(bad_secret.validate().is_err());
        Ok(())
    }

    #[test]
    fn checker_lib_ext_roundtrip_and_rejects_bad_fields() -> Result<(), KernelError> {
        let ext = CheckerLibExtV1 {
            schema_ver: CHECKER_LIB_EXT_SCHEMA_VER,
            action: "quarantine_tombstone".to_owned(),
            checker_id: "chk-no-unwrap".to_owned(),
            wasm_blake3: "aa".repeat(32),
            liveness_receipt_blake3: "bb".repeat(32),
            retired_approval_blake3: None,
            state: "Quarantined".to_owned(),
            walkthrough_required: true,
            reason: Some("False positives crossed threshold".to_owned()),
        };
        let merged = ext.merge_into_ext_jcs("{}")?;
        assert_eq!(
            CheckerLibExtV1::extract_from_ext_jcs(&merged)?,
            Some(ext.clone())
        );
        assert!(ext.merge_into_ext_jcs(&merged).is_err());

        let mut retire_missing = ext.clone();
        retire_missing.action = "retire".to_owned();
        retire_missing.state = "Retired".to_owned();
        assert!(retire_missing.validate().is_err());

        let mut retire_ok = retire_missing;
        retire_ok.retired_approval_blake3 = Some("cc".repeat(32));
        assert!(retire_ok.validate().is_ok());

        let mut bad_secret = ext;
        bad_secret.reason = Some("sk-proj-1234567890abcdefghijklmnop".to_owned());
        assert!(bad_secret.validate().is_err());
        Ok(())
    }

    #[test]
    fn envelope_ext_roundtrip_and_rejects_bad_fields() -> Result<(), KernelError> {
        let ext = EnvelopeExtV1 {
            schema_ver: ENVELOPE_EXT_SCHEMA_VER,
            action: "revoke_all".to_owned(),
            envelope_id_hex: Some("11".repeat(16)),
            proposal_id_hex: None,
            negotiation_id_hex: None,
            template_id: Some("twin_repro_patch".to_owned()),
            state: Some("Revoked".to_owned()),
            digest_blake3: Some("22".repeat(32)),
            reason: Some("3 AM incident stop".to_owned()),
        };
        let merged = ext.merge_into_ext_jcs("{}")?;
        assert_eq!(
            EnvelopeExtV1::extract_from_ext_jcs(&merged)?,
            Some(ext.clone())
        );
        assert!(ext.merge_into_ext_jcs(&merged).is_err());

        let mut bad_action = ext.clone();
        bad_action.action = "bypass".to_owned();
        assert!(bad_action.validate().is_err());

        let mut bad_hex = ext.clone();
        bad_hex.digest_blake3 = Some("FF".repeat(32));
        assert!(bad_hex.validate().is_err());

        let mut bad_secret = ext;
        bad_secret.reason = Some("sk-proj-1234567890abcdefghijklmnop".to_owned());
        assert!(bad_secret.validate().is_err());
        Ok(())
    }

    #[test]
    fn grounding_ext_roundtrip_and_rejects_bad_fields() -> Result<(), KernelError> {
        let ext = GroundingExtV1 {
            schema_ver: GROUNDING_EXT_SCHEMA_VER,
            action: "tool_why".to_owned(),
            session_id_hex: Some("aa".repeat(16)),
            condition_id_hex: Some("bb".repeat(16)),
            restart_option: Some("CompactAndRetry".to_owned()),
            digest_blake3: Some("cc".repeat(32)),
            tool_why: Some("update config path for release check".to_owned()),
            findings_count: Some(2),
        };
        let merged = ext.merge_into_ext_jcs("{}")?;
        assert_eq!(
            GroundingExtV1::extract_from_ext_jcs(&merged)?,
            Some(ext.clone())
        );
        assert!(ext.merge_into_ext_jcs(&merged).is_err());

        let mut bad_action = ext.clone();
        bad_action.action = "bypass".to_owned();
        assert!(bad_action.validate().is_err());

        let mut bad_hex = ext.clone();
        bad_hex.digest_blake3 = Some("FF".repeat(32));
        assert!(bad_hex.validate().is_err());

        let mut bad_multiline = ext.clone();
        bad_multiline.tool_why = Some("line1\nline2".to_owned());
        assert!(bad_multiline.validate().is_err());

        let mut bad_bidi = ext.clone();
        bad_bidi.tool_why = Some("bad\u{202E}bidi".to_owned());
        assert!(bad_bidi.validate().is_err());

        let mut bad_secret = ext;
        bad_secret.tool_why = Some("fix sk-proj-1234567890abcdefghijklmnop".to_owned());
        assert!(bad_secret.validate().is_err());
        Ok(())
    }
}
