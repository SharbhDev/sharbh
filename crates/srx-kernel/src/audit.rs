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
        let trimmed = existing_ext_jcs.trim();
        if trimmed.len() > MAX_COMPUTE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
            )));
        }
        let mut obj = if trimmed.is_empty() {
            serde_json::Map::new()
        } else {
            let parsed: serde_json::Value = serde_json::from_str(trimmed)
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
        let finops_val = serde_json::to_value(self)
            .map_err(|e| KernelError::Storage(format!("serialize srx_finops_v1: {e}")))?;
        obj.insert(FINOPS_EXT_JCS_KEY.to_owned(), finops_val);
        let canonical = crate::to_jcs(&serde_json::Value::Object(obj))?;
        if canonical.len() > MAX_COMPUTE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
            )));
        }
        Ok(canonical)
    }

    /// Extracts and validates `"srx_finops_v1"` if present in an `ext_jcs` JSON object.
    pub fn extract_from_ext_jcs(ext_jcs: &str) -> Result<Option<Self>, KernelError> {
        let trimmed = ext_jcs.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.len() > MAX_COMPUTE_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "ext_jcs exceeds {MAX_COMPUTE_EXT_JCS_BYTES} bytes"
            )));
        }
        let parsed: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| KernelError::Storage(format!("invalid ext_jcs JSON: {e}")))?;
        let Some(map) = parsed.as_object() else {
            return Err(KernelError::Storage(
                "ext_jcs must be a JSON object".to_owned(),
            ));
        };
        let Some(raw_finops) = map.get(FINOPS_EXT_JCS_KEY) else {
            return Ok(None);
        };
        let finops: Self = serde_json::from_value(raw_finops.clone())
            .map_err(|e| KernelError::Storage(format!("invalid srx_finops_v1: {e}")))?;
        finops.validate()?;
        Ok(Some(finops))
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
