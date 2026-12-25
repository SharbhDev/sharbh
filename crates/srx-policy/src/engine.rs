//! `Cedar` policy evaluator, `@advice("require_approval")` middleware, and receipt verification.

use crate::paths::{is_blob_pointer_path, is_protected_path};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression, Schema,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::PluginCrlState;
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, ContentDigest, DeclassificationReceipt, EgressTier,
    ExportScanClass, ProximityPosture, SandboxTier, SessionId, SessionTierOverride, SurfaceKind,
    TrustRank,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use subtle::ConstantTimeEq as _;
use thiserror::Error;

const EMBEDDED_SCHEMA: &str = include_str!("../schema/srx.cedarschema");
const EMBEDDED_BASELINE_POLICIES: &str = include_str!("../policies/baseline.cedar");

/// Public copy of the embedded `Cedar` schema source.
pub const CEDAR_SCHEMA_SRC: &str = EMBEDDED_SCHEMA;
/// Public copy of the embedded baseline `Cedar` policy source.
pub const CEDAR_BASELINE_POLICIES_SRC: &str = EMBEDDED_BASELINE_POLICIES;
/// Maximum permitted `Cedar` policy source size inspected by [`inspect_cedar_policies`] (`512 KiB`).
pub const MAX_CEDAR_POLICY_SOURCE_BYTES: usize = 512 * 1024;

/// Extracted metadata for one validated `Cedar` policy statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCedarPolicyMeta {
    pub id: String,
    pub is_forbid: bool,
    pub advice: Option<String>,
}

/// Parses and validates `policy_src` strictly against [`CEDAR_SCHEMA_SRC`].
pub fn inspect_cedar_policies(policy_src: &str) -> Result<Vec<ParsedCedarPolicyMeta>, PolicyError> {
    if policy_src.len() > MAX_CEDAR_POLICY_SOURCE_BYTES {
        return Err(PolicyError::SchemaValidation(format!(
            "policy source exceeds {MAX_CEDAR_POLICY_SOURCE_BYTES} byte limit"
        )));
    }
    let (schema, _) = Schema::from_cedarschema_str(EMBEDDED_SCHEMA)
        .map_err(|e| PolicyError::SchemaValidation(e.to_string()))?;
    let policies = PolicySet::from_str(policy_src)
        .map_err(|e| PolicyError::SchemaValidation(e.to_string()))?;
    let validator = cedar_policy::Validator::new(schema);
    let result = validator.validate(&policies, cedar_policy::ValidationMode::Strict);
    if !result.validation_passed() {
        let errs: Vec<String> = result
            .validation_errors()
            .map(ToString::to_string)
            .collect();
        return Err(PolicyError::SchemaValidation(errs.join("; ")));
    }
    let mut metas = Vec::new();
    for policy in policies.policies() {
        let id = policy
            .annotation("id")
            .map(str::to_owned)
            .unwrap_or_else(|| policy.id().to_string());
        let is_forbid = matches!(policy.effect(), cedar_policy::Effect::Forbid);
        let advice = policy.annotation("advice").map(str::to_owned);
        metas.push(ParsedCedarPolicyMeta {
            id,
            is_forbid,
            advice,
        });
    }
    metas.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(metas)
}

/// Typed policy attributes populated for `Srx::Plugin` principals and resources (`ADR-0015`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginEntityAttrs {
    pub plugin_id: String,
    pub cas_digest: String,
    pub signed: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub trust_origin: String,
    pub repo_id: String,
    pub granted_caps: BTreeSet<String>,
}

/// Typed air-gap offline bundle and proximity evaluation attributes (`ADR-0017`, `ADR-0018`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AirgapEvalAttrs {
    pub export_scan_class: ExportScanClass,
    pub lane_a_pinned_match: bool,
    pub org_mdm_override: bool,
    pub proximity_posture: ProximityPosture,
}

/// Typed compute- and inference-mesh policy attributes (`design/mesh.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPolicyContext {
    pub principal_peer_trust_tier: String,
    pub target_peer_id: Option<String>,
    pub target_peer_surface_kind: Option<String>,
    pub target_peer_role: Option<String>,
    pub target_peer_trust_tier: Option<String>,
    pub target_peer_verified: bool,
    pub target_peer_revoked: bool,
    pub job_id: Option<String>,
    pub job_trust_tier: Option<String>,
    pub job_clean_head: bool,
    pub mesh_is_local_private: bool,
    pub mesh_private_scope: String,
    pub mesh_runtime_class: String,
    pub mesh_allow_compute: bool,
    pub mesh_allow_infer: bool,
    pub donor_sandbox_tier: String,
    pub shard_id: Option<String>,
    pub shard_trust_tier: String,
    pub shard_donor_profile: String,
    pub shard_link_wired: bool,
    pub shard_rtt_us: i64,
    pub shard_bandwidth_mbps: i64,
}

impl Default for MeshPolicyContext {
    fn default() -> Self {
        Self {
            principal_peer_trust_tier: "PersonalFleet".to_owned(),
            target_peer_id: None,
            target_peer_surface_kind: None,
            target_peer_role: None,
            target_peer_trust_tier: None,
            target_peer_verified: false,
            target_peer_revoked: false,
            job_id: None,
            job_trust_tier: None,
            job_clean_head: false,
            mesh_is_local_private: false,
            mesh_private_scope: "local-only".to_owned(),
            mesh_runtime_class: "LocalUnverified".to_owned(),
            mesh_allow_compute: false,
            mesh_allow_infer: false,
            donor_sandbox_tier: "Tier2OsSandbox".to_owned(),
            shard_id: None,
            shard_trust_tier: "TeamPeer".to_owned(),
            shard_donor_profile: "Off".to_owned(),
            shard_link_wired: false,
            shard_rtt_us: 999_999,
            shard_bandwidth_mbps: 0,
        }
    }
}

/// Typed identity and vault sync attributes (`design/identity.md`, `ADR-0027`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityPolicyContext {
    pub sync_vault_id: Option<String>,
    pub sync_vault_kind: Option<String>,
    pub target_peer_id: Option<String>,
    pub target_peer_surface_kind: Option<String>,
    pub target_peer_role: Option<String>,
    pub target_peer_verified: bool,
    pub target_peer_revoked: bool,
    #[serde(default)]
    pub has_approval_receipt: bool,
    #[serde(default)]
    pub attestation_tier: u8,
}

impl Default for AirgapEvalAttrs {
    fn default() -> Self {
        Self {
            export_scan_class: ExportScanClass::Clean,
            lane_a_pinned_match: false,
            org_mdm_override: false,
            proximity_posture: ProximityPosture::Disabled,
        }
    }
}

/// Complete security evaluation context passed to `Cedar`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyContext {
    pub session_id: SessionId,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub agent_mode: AgentMode,
    pub tainted_by_untrusted_read: bool,
    pub action_consumes_tainted_input: bool,
    pub target_is_pinned_llm_provider: bool,
    pub source_trust_rank: TrustRank,
    pub action_risk: ActionRisk,
    pub human_approved: bool,
    pub hardware_biometric_verified: bool,
    pub voice_confirmed: bool,
    pub has_verified_tier3_override: bool,
    pub pinned_allowlist_match: bool,
    pub room_shared: bool,
    pub scrubbed_clean: bool,
    pub surface_kind: SurfaceKind,
    pub peer_role: String,
    pub peer_verified: bool,
    pub peer_revoked: bool,
    pub target_url_scheme: Option<String>,
    pub target_url_host: Option<String>,
    pub target_url_path: Option<String>,
    pub expected_source_digest: Option<ContentDigest>,
    pub declassification: Option<DeclassificationReceipt>,
}

/// Canonical 4-state policy verdict exported by `srx-policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVerdict {
    Permit,
    RequireApproval {
        advice_reason: String,
    },
    RequireDeclassification {
        rule_id: String,
        taint_origin: String,
        source_digest: [u8; 32],
        destination_scope: String,
    },
    Forbid {
        rule_id: String,
    },
}

/// Full policy decision returned by [`PolicyEngine::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecision {
    pub verdict: PolicyVerdict,
    pub cedar_allow: bool,
    pub cedar_forbid: bool,
    pub advice_tags: BTreeSet<String>,
    pub determining_policy_ids: Vec<String>,
    pub deny_reason: Option<String>,
}

/// Typed policy request with canonicalized resource identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    pub principal_type: String,
    pub principal_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub context: PolicyContext,
}

/// Typed policy evaluation and receipt verification errors.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum PolicyError {
    #[error("cedar schema validation failed: {0}")]
    SchemaValidation(String),
    #[error("cedar entity parse failed: {0}")]
    EntityParse(String),
    #[error("declassification or override receipt expired")]
    ReceiptExpired,
    #[error("declassification or override receipt signature invalid")]
    ReceiptInvalidSignature,
    #[error("declassification receipt scope or digest mismatch")]
    ReceiptScopeMismatch,
    #[error("DarkFactory paired with SandboxTier 3 requires a verified SessionTierOverride")]
    DarkFactoryTier3Blocked,
}

/// Canonical `PolicyEngine` trait defined once in `srx-policy`.
pub trait PolicyEngine: Send + Sync {
    /// Evaluates one typed policy request against baseline `Cedar` invariants.
    fn evaluate(&self, request: &PolicyRequest, now_ns: i64)
    -> Result<PolicyDecision, PolicyError>;
    /// Reloads an additional tightening-only policy bundle by digest.
    fn reload_bundle(&self, bundle_digest: [u8; 32]) -> Result<(), PolicyError>;
}

const MAX_RECEIPT_FIELD_BYTES: usize = 512;
const MAX_ENTITY_TYPE_BYTES: usize = 128;
const MAX_ENTITY_ID_BYTES: usize = 2_048;
const MAX_PEER_ROLE_BYTES: usize = 64;

fn is_clean_receipt_field(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_RECEIPT_FIELD_BYTES
        && !value
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
}

/// Verifies a [`DeclassificationReceipt`] strict Ed25519 signature, TTL, digest, and scope.
pub fn verify_declassification_receipt(
    receipt: &DeclassificationReceipt,
    verifying_key_bytes: &[u8; 32],
    expected_digest: &ContentDigest,
    expected_scope: &str,
    now_ns: i64,
) -> Result<(), PolicyError> {
    if receipt.expires_ns <= now_ns {
        return Err(PolicyError::ReceiptExpired);
    }
    if !is_clean_receipt_field(&receipt.destination_scope)
        || !is_clean_receipt_field(expected_scope)
        || !is_clean_receipt_field(&receipt.approved_by)
    {
        return Err(PolicyError::ReceiptScopeMismatch);
    }
    if !bool::from(receipt.source_digest.0.ct_eq(&expected_digest.0))
        || receipt.destination_scope != expected_scope
    {
        return Err(PolicyError::ReceiptScopeMismatch);
    }
    let msg = canonical_declassification_bytes(receipt);
    verify_ed25519(verifying_key_bytes, &msg, &receipt.signature)
}

/// Computes canonical SHA-256 signing bytes for a [`DeclassificationReceipt`].
pub fn canonical_declassification_bytes(receipt: &DeclassificationReceipt) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.declass.v1");
    hasher.update(receipt.receipt_id);
    hasher.update(receipt.source_digest.0);
    hasher.update((receipt.destination_scope.len() as u64).to_le_bytes());
    hasher.update(receipt.destination_scope.as_bytes());
    hasher.update([receipt.action_risk as u8]);
    hasher.update((receipt.approved_by.len() as u64).to_le_bytes());
    hasher.update(receipt.approved_by.as_bytes());
    hasher.update(receipt.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verifies a [`SessionTierOverride`] strict Ed25519 signature, session binding, and TTL.
pub fn verify_session_tier_override(
    ov: &SessionTierOverride,
    verifying_key_bytes: &[u8; 32],
    expected_session: SessionId,
    now_ns: i64,
) -> Result<(), PolicyError> {
    if ov.expires_ns <= now_ns {
        return Err(PolicyError::ReceiptExpired);
    }
    if !is_clean_receipt_field(&ov.approved_by) {
        return Err(PolicyError::ReceiptScopeMismatch);
    }
    if !bool::from(ov.session_id.0.ct_eq(&expected_session.0)) {
        return Err(PolicyError::ReceiptScopeMismatch);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"srx.tier3_override.v1");
    hasher.update(ov.override_id);
    hasher.update(ov.session_id.0);
    hasher.update((ov.approved_by.len() as u64).to_le_bytes());
    hasher.update(ov.approved_by.as_bytes());
    hasher.update(ov.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&digest);
    verify_ed25519(verifying_key_bytes, &msg, &ov.signature)
}

fn verify_ed25519(
    key_bytes: &[u8; 32],
    msg: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), PolicyError> {
    if key_bytes == &[0u8; 32] {
        return Err(PolicyError::ReceiptInvalidSignature);
    }
    let key =
        VerifyingKey::from_bytes(key_bytes).map_err(|_| PolicyError::ReceiptInvalidSignature)?;
    if key.is_weak() {
        return Err(PolicyError::ReceiptInvalidSignature);
    }
    let sig = Signature::from_bytes(sig_bytes);
    key.verify_strict(msg, &sig)
        .map_err(|_| PolicyError::ReceiptInvalidSignature)
}

const MAX_MESH_ID_BYTES: usize = 256;

fn is_valid_mesh_trust_tier(tier: &str) -> bool {
    matches!(tier, "PersonalFleet" | "TeamPeer")
}

fn is_valid_mesh_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_MESH_ID_BYTES
        && id.trim() == id
        && !id
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
}

fn canonicalize_peer_role(raw: &str) -> Result<String, PolicyError> {
    if raw.is_empty()
        || raw.len() > MAX_PEER_ROLE_BYTES
        || raw.trim() != raw
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(PolicyError::EntityParse(
            "peer_role must be non-empty, trimmed, <= 64 bytes, and free of control or invisible chars"
                .to_owned(),
        ));
    }
    let lower = raw.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "observer" => "Observer".to_owned(),
        "kioskviewer" | "kiosk_viewer" | "kiosk-viewer" => "KioskViewer".to_owned(),
        _ => raw.to_owned(),
    };
    Ok(canonical)
}

fn validate_mesh_context(mesh: &MeshPolicyContext) -> Result<(), PolicyError> {
    if !is_valid_mesh_trust_tier(&mesh.principal_peer_trust_tier) {
        return Err(PolicyError::EntityParse(
            "invalid principal_peer_trust_tier".to_owned(),
        ));
    }
    if let Some(ref tier) = mesh.target_peer_trust_tier
        && !is_valid_mesh_trust_tier(tier)
    {
        return Err(PolicyError::EntityParse(
            "invalid target_peer_trust_tier".to_owned(),
        ));
    }
    if let Some(ref tier) = mesh.job_trust_tier
        && !is_valid_mesh_trust_tier(tier)
    {
        return Err(PolicyError::EntityParse(
            "invalid job_trust_tier".to_owned(),
        ));
    }
    if !matches!(
        mesh.donor_sandbox_tier.as_str(),
        "Tier1MicroVm" | "Tier2OsSandbox" | "Tier3WorktreeOnly"
    ) {
        return Err(PolicyError::EntityParse(
            "invalid donor_sandbox_tier".to_owned(),
        ));
    }
    if !matches!(
        mesh.mesh_private_scope.as_str(),
        "local-only" | "personal-fleet"
    ) {
        return Err(PolicyError::EntityParse(
            "invalid mesh_private_scope".to_owned(),
        ));
    }
    if !matches!(
        mesh.mesh_runtime_class.as_str(),
        "LocalUnverified" | "PersonalMeshSupervised"
    ) {
        return Err(PolicyError::EntityParse(
            "invalid mesh_runtime_class".to_owned(),
        ));
    }
    if let Some(ref sk) = mesh.target_peer_surface_kind
        && !matches!(
            sk.as_str(),
            "Cli" | "Tui" | "DesktopGui" | "Desktop" | "Web" | "Mobile" | "Tablet" | "TvKiosk"
        )
    {
        return Err(PolicyError::EntityParse(
            "invalid target_peer_surface_kind".to_owned(),
        ));
    }
    if let Some(ref peer_id) = mesh.target_peer_id
        && !is_valid_mesh_id(peer_id)
    {
        return Err(PolicyError::EntityParse(
            "invalid target_peer_id".to_owned(),
        ));
    }
    if let Some(ref job_id) = mesh.job_id
        && !is_valid_mesh_id(job_id)
    {
        return Err(PolicyError::EntityParse("invalid job_id".to_owned()));
    }
    if let Some(ref role) = mesh.target_peer_role {
        let _ = canonicalize_peer_role(role)?;
    }
    if let Some(ref shard_id) = mesh.shard_id
        && !is_valid_mesh_id(shard_id)
    {
        return Err(PolicyError::EntityParse("invalid shard_id".to_owned()));
    }
    if !is_valid_mesh_trust_tier(&mesh.shard_trust_tier) {
        return Err(PolicyError::EntityParse(
            "invalid shard_trust_tier".to_owned(),
        ));
    }
    if !matches!(
        mesh.shard_donor_profile.as_str(),
        "Off" | "Opportunistic" | "Dedicated"
    ) {
        return Err(PolicyError::EntityParse(
            "invalid shard_donor_profile".to_owned(),
        ));
    }
    if mesh.shard_rtt_us < 0 || mesh.shard_bandwidth_mbps < 0 {
        return Err(PolicyError::EntityParse(
            "shard_rtt_us and shard_bandwidth_mbps must be non-negative".to_owned(),
        ));
    }
    Ok(())
}

fn validate_identity_context(identity: &IdentityPolicyContext) -> Result<(), PolicyError> {
    if let Some(ref vault_id) = identity.sync_vault_id
        && !is_valid_mesh_id(vault_id)
    {
        return Err(PolicyError::EntityParse("invalid sync_vault_id".to_owned()));
    }
    if let Some(ref kind) = identity.sync_vault_kind
        && !matches!(
            kind.as_str(),
            "AppearanceWallboard" | "Workspace" | "SecurityPolicy" | "Secrets" | "HistoryMemory"
        )
    {
        return Err(PolicyError::EntityParse(format!(
            "unsupported SyncVault kind `{kind}`"
        )));
    }
    if let Some(ref peer_id) = identity.target_peer_id
        && !is_valid_mesh_id(peer_id)
    {
        return Err(PolicyError::EntityParse(
            "invalid target_peer_id".to_owned(),
        ));
    }
    if let Some(ref sk) = identity.target_peer_surface_kind
        && !matches!(
            sk.as_str(),
            "Cli" | "Tui" | "DesktopGui" | "Desktop" | "Web" | "Mobile" | "Tablet" | "TvKiosk"
        )
    {
        return Err(PolicyError::EntityParse(
            "invalid target_peer_surface_kind".to_owned(),
        ));
    }
    if let Some(ref role) = identity.target_peer_role {
        let _ = canonicalize_peer_role(role)?;
    }
    Ok(())
}

/// Maximum combined byte size of `forbid`-only overlays loaded into [`CedarPolicyEngine`] (`1 MiB`).
pub const MAX_COMBINED_OVERLAY_BYTES: usize = 1024 * 1024;

/// In-process `Cedar` policy engine enforcing Sharbh baseline invariants 1–9.
pub struct CedarPolicyEngine {
    schema: Schema,
    policies: PolicySet,
    authorizer: Authorizer,
    receipt_verifying_key: [u8; 32],
}

impl CedarPolicyEngine {
    /// Creates a policy engine loaded with the embedded schema and baseline policies.
    pub fn new(receipt_verifying_key: [u8; 32]) -> Result<Self, PolicyError> {
        Self::with_forbid_overlays(receipt_verifying_key, &[])
    }

    /// Creates a policy engine loaded with the embedded baseline plus validated `forbid`-only overlays.
    pub fn with_forbid_overlays(
        receipt_verifying_key: [u8; 32],
        forbid_overlays: &[String],
    ) -> Result<Self, PolicyError> {
        let mut combined_bytes = 0usize;
        let mut combined = String::from(EMBEDDED_BASELINE_POLICIES);
        for overlay in forbid_overlays {
            combined_bytes = combined_bytes.saturating_add(overlay.len());
            if combined_bytes > MAX_COMBINED_OVERLAY_BYTES {
                return Err(PolicyError::SchemaValidation(format!(
                    "combined forbid overlays exceed {MAX_COMBINED_OVERLAY_BYTES} bytes"
                )));
            }
            let metas = inspect_cedar_policies(overlay)?;
            if metas.is_empty() {
                return Err(PolicyError::SchemaValidation(
                    "forbid overlay must contain at least one forbid statement".to_owned(),
                ));
            }
            for meta in metas {
                if !meta.is_forbid {
                    return Err(PolicyError::SchemaValidation(format!(
                        "forbid overlay rejects non-forbid statement '{}'",
                        meta.id
                    )));
                }
            }
            combined.push('\n');
            combined.push_str(overlay);
        }
        let (schema, _) = Schema::from_cedarschema_str(EMBEDDED_SCHEMA)
            .map_err(|e| PolicyError::SchemaValidation(e.to_string()))?;
        let policies = PolicySet::from_str(&combined)
            .map_err(|e| PolicyError::SchemaValidation(e.to_string()))?;
        Ok(Self {
            schema,
            policies,
            authorizer: Authorizer::new(),
            receipt_verifying_key,
        })
    }

    fn build_entities(
        &self,
        req: &PolicyRequest,
        plugin_attrs: Option<&PluginEntityAttrs>,
        mesh: &MeshPolicyContext,
        identity: Option<&IdentityPolicyContext>,
    ) -> Result<Entities, PolicyError> {
        let mut list = Vec::with_capacity(2);
        let p_uid = make_uid(&req.principal_type, &req.principal_id)?;
        let p_attrs = match req.principal_type.as_str() {
            "Agent" => {
                let mut m = HashMap::new();
                m.insert(
                    "sessionId".to_owned(),
                    RestrictedExpression::new_string(hex_16(&req.context.session_id.0)),
                );
                m.insert(
                    "trustRank".to_owned(),
                    RestrictedExpression::new_long(i64::from(req.context.source_trust_rank as u8)),
                );
                m
            }
            "Worker" => {
                let mut m = HashMap::new();
                m.insert(
                    "workerKind".to_owned(),
                    RestrictedExpression::new_string(req.principal_id.clone()),
                );
                m.insert(
                    "sandboxTier".to_owned(),
                    RestrictedExpression::new_string(sandbox_name(req.context.sandbox_tier).into()),
                );
                m
            }
            "Plugin" => plugin_entity_attrs(&req.principal_id, plugin_attrs)?,
            "Peer" => {
                let role = canonicalize_peer_role(&req.context.peer_role)?;
                let mut m = HashMap::new();
                m.insert(
                    "peerId".to_owned(),
                    RestrictedExpression::new_string(req.principal_id.clone()),
                );
                m.insert(
                    "surfaceKind".to_owned(),
                    RestrictedExpression::new_string(surface_name(req.context.surface_kind).into()),
                );
                m.insert("role".to_owned(), RestrictedExpression::new_string(role));
                m.insert(
                    "verified".to_owned(),
                    RestrictedExpression::new_bool(req.context.peer_verified),
                );
                m.insert(
                    "revoked".to_owned(),
                    RestrictedExpression::new_bool(req.context.peer_revoked),
                );
                m.insert(
                    "trustTier".to_owned(),
                    RestrictedExpression::new_string(mesh.principal_peer_trust_tier.clone()),
                );
                m
            }
            _ => HashMap::new(),
        };
        let r_uid = make_uid(&req.resource_type, &req.resource_id)?;
        let r_type_name = r_uid.type_name().to_string();
        let same_entity = p_uid == r_uid;
        if same_entity && r_type_name == "Srx::Peer" {
            return Err(PolicyError::EntityParse(
                "peer principal cannot target itself".to_owned(),
            ));
        }
        list.push(
            Entity::new(p_uid, p_attrs, HashSet::new())
                .map_err(|e| PolicyError::EntityParse(e.to_string()))?,
        );

        if same_entity {
            return Entities::from_entities(list, Some(&self.schema))
                .map_err(|e| PolicyError::EntityParse(e.to_string()));
        }
        if r_type_name == "Srx::Plugin" {
            let m = plugin_entity_attrs(&req.resource_id, plugin_attrs)?;
            list.push(
                Entity::new(r_uid, m, HashSet::new())
                    .map_err(|e| PolicyError::EntityParse(e.to_string()))?,
            );
        } else if r_type_name == "Srx::Peer" {
            let peer_id = identity
                .and_then(|id| id.target_peer_id.clone())
                .or_else(|| mesh.target_peer_id.clone())
                .unwrap_or_else(|| req.resource_id.clone());
            let surface_kind = identity
                .and_then(|id| id.target_peer_surface_kind.clone())
                .or_else(|| mesh.target_peer_surface_kind.clone())
                .unwrap_or_else(|| "Desktop".to_owned());
            let role = match identity
                .and_then(|id| id.target_peer_role.as_deref())
                .or(mesh.target_peer_role.as_deref())
            {
                Some(raw) => canonicalize_peer_role(raw)?,
                None => "Member".to_owned(),
            };
            let verified = identity
                .map(|id| id.target_peer_verified)
                .unwrap_or(mesh.target_peer_verified);
            let revoked = identity
                .map(|id| id.target_peer_revoked)
                .unwrap_or(mesh.target_peer_revoked);
            let trust_tier = mesh
                .target_peer_trust_tier
                .clone()
                .unwrap_or_else(|| "TeamPeer".to_owned());
            let mut m = HashMap::new();
            m.insert(
                "peerId".to_owned(),
                RestrictedExpression::new_string(peer_id),
            );
            m.insert(
                "surfaceKind".to_owned(),
                RestrictedExpression::new_string(surface_kind),
            );
            m.insert("role".to_owned(), RestrictedExpression::new_string(role));
            m.insert(
                "verified".to_owned(),
                RestrictedExpression::new_bool(verified),
            );
            m.insert(
                "revoked".to_owned(),
                RestrictedExpression::new_bool(revoked),
            );
            m.insert(
                "trustTier".to_owned(),
                RestrictedExpression::new_string(trust_tier),
            );
            list.push(
                Entity::new(r_uid, m, HashSet::new())
                    .map_err(|e| PolicyError::EntityParse(e.to_string()))?,
            );
        } else if r_type_name == "Srx::SyncVault" {
            let vault_id = identity
                .and_then(|id| id.sync_vault_id.clone())
                .unwrap_or_else(|| req.resource_id.clone());
            let vault_kind = identity
                .and_then(|id| id.sync_vault_kind.as_deref())
                .unwrap_or("Workspace");
            if !matches!(
                vault_kind,
                "AppearanceWallboard"
                    | "Workspace"
                    | "SecurityPolicy"
                    | "Secrets"
                    | "HistoryMemory"
            ) {
                return Err(PolicyError::EntityParse(format!(
                    "unsupported SyncVault kind `{vault_kind}`"
                )));
            }
            let has_approval_receipt = identity.is_some_and(|id| id.has_approval_receipt);
            let attestation_tier = identity.map_or(0i64, |id| i64::from(id.attestation_tier));
            let mut m = HashMap::new();
            m.insert(
                "vaultId".to_owned(),
                RestrictedExpression::new_string(vault_id),
            );
            m.insert(
                "vaultKind".to_owned(),
                RestrictedExpression::new_string(vault_kind.to_owned()),
            );
            m.insert(
                "hasApprovalReceipt".to_owned(),
                RestrictedExpression::new_bool(has_approval_receipt),
            );
            m.insert(
                "attestationTier".to_owned(),
                RestrictedExpression::new_long(attestation_tier),
            );
            list.push(
                Entity::new(r_uid, m, HashSet::new())
                    .map_err(|e| PolicyError::EntityParse(e.to_string()))?,
            );
        } else if r_type_name == "Srx::MeshJob" {
            let job_id = mesh
                .job_id
                .clone()
                .unwrap_or_else(|| req.resource_id.clone());
            let trust_tier = mesh
                .job_trust_tier
                .clone()
                .unwrap_or_else(|| "TeamPeer".to_owned());
            let mut m = HashMap::new();
            m.insert("jobId".to_owned(), RestrictedExpression::new_string(job_id));
            m.insert(
                "trustTier".to_owned(),
                RestrictedExpression::new_string(trust_tier),
            );
            m.insert(
                "donorSandboxTier".to_owned(),
                RestrictedExpression::new_string(mesh.donor_sandbox_tier.clone()),
            );
            m.insert(
                "cleanHead".to_owned(),
                RestrictedExpression::new_bool(mesh.job_clean_head),
            );
            list.push(
                Entity::new(r_uid, m, HashSet::new())
                    .map_err(|e| PolicyError::EntityParse(e.to_string()))?,
            );
        } else if r_type_name == "Srx::InferenceShard" {
            let shard_id = mesh
                .shard_id
                .clone()
                .unwrap_or_else(|| req.resource_id.clone());
            let mut m = HashMap::new();
            m.insert(
                "shardId".to_owned(),
                RestrictedExpression::new_string(shard_id),
            );
            m.insert(
                "trustTier".to_owned(),
                RestrictedExpression::new_string(mesh.shard_trust_tier.clone()),
            );
            m.insert(
                "donorProfile".to_owned(),
                RestrictedExpression::new_string(mesh.shard_donor_profile.clone()),
            );
            m.insert(
                "linkWired".to_owned(),
                RestrictedExpression::new_bool(mesh.shard_link_wired),
            );
            m.insert(
                "rttUs".to_owned(),
                RestrictedExpression::new_long(mesh.shard_rtt_us),
            );
            m.insert(
                "bandwidthMbps".to_owned(),
                RestrictedExpression::new_long(mesh.shard_bandwidth_mbps),
            );
            list.push(
                Entity::new(r_uid, m, HashSet::new())
                    .map_err(|e| PolicyError::EntityParse(e.to_string()))?,
            );
        } else {
            list.push(Entity::with_uid(r_uid));
        }

        Entities::from_entities(list, Some(&self.schema))
            .map_err(|e| PolicyError::EntityParse(e.to_string()))
    }

    fn build_context(
        &self,
        req: &PolicyRequest,
        declassified: bool,
        crl_state: PluginCrlState,
        blob_is_public: bool,
        airgap_attrs: AirgapEvalAttrs,
        mesh: &MeshPolicyContext,
    ) -> Result<Context, PolicyError> {
        let protected_path = if matches!(req.resource_type.as_str(), "File" | "Repo")
            && matches!(
                req.action.as_str(),
                "WriteFile" | "MutatePlan" | "InlineEdit"
            ) {
            is_protected_path(&req.resource_id)
        } else {
            false
        };
        let blob_pointer_path = if matches!(req.resource_type.as_str(), "File" | "Repo")
            && matches!(
                req.action.as_str(),
                "WriteFile" | "MutatePlan" | "InlineEdit"
            ) {
            is_blob_pointer_path(&req.resource_id)
        } else {
            false
        };

        let mut axes = BTreeMap::new();
        axes.insert(
            "autonomyMode".to_owned(),
            RestrictedExpression::new_string(autonomy_name(req.context.autonomy_mode).into()),
        );
        axes.insert(
            "sandboxTier".to_owned(),
            RestrictedExpression::new_string(sandbox_name(req.context.sandbox_tier).into()),
        );
        axes.insert(
            "egressTier".to_owned(),
            RestrictedExpression::new_string(egress_name(req.context.egress_tier).into()),
        );
        let axes_expr = RestrictedExpression::new_record(axes)
            .map_err(|e| PolicyError::EntityParse(e.to_string()))?;

        let ctx_map = BTreeMap::from([
            ("axes".to_owned(), axes_expr),
            (
                "agentMode".to_owned(),
                RestrictedExpression::new_string(agent_mode_name(req.context.agent_mode).into()),
            ),
            (
                "taintedByUntrustedRead".to_owned(),
                RestrictedExpression::new_bool(req.context.tainted_by_untrusted_read),
            ),
            (
                "actionConsumesTaintedInput".to_owned(),
                RestrictedExpression::new_bool(req.context.action_consumes_tainted_input),
            ),
            (
                "sourceTrustRank".to_owned(),
                RestrictedExpression::new_long(i64::from(req.context.source_trust_rank as u8)),
            ),
            (
                "actionRisk".to_owned(),
                RestrictedExpression::new_long(i64::from(req.context.action_risk as u8)),
            ),
            (
                "targetIsPinnedLlmProvider".to_owned(),
                RestrictedExpression::new_bool(req.context.target_is_pinned_llm_provider),
            ),
            (
                "hasVerifiedTier3Override".to_owned(),
                RestrictedExpression::new_bool(req.context.has_verified_tier3_override),
            ),
            (
                "humanApproved".to_owned(),
                RestrictedExpression::new_bool(req.context.human_approved),
            ),
            (
                "hardwareBiometricVerified".to_owned(),
                RestrictedExpression::new_bool(req.context.hardware_biometric_verified),
            ),
            (
                "voiceConfirmed".to_owned(),
                RestrictedExpression::new_bool(req.context.voice_confirmed),
            ),
            (
                "declassified".to_owned(),
                RestrictedExpression::new_bool(declassified),
            ),
            (
                "protectedPath".to_owned(),
                RestrictedExpression::new_bool(protected_path),
            ),
            (
                "pinnedAllowlistMatch".to_owned(),
                RestrictedExpression::new_bool(req.context.pinned_allowlist_match),
            ),
            (
                "roomShared".to_owned(),
                RestrictedExpression::new_bool(req.context.room_shared),
            ),
            (
                "scrubbedClean".to_owned(),
                RestrictedExpression::new_bool(req.context.scrubbed_clean),
            ),
            (
                "crlState".to_owned(),
                RestrictedExpression::new_string(crl_state.as_cedar_str().into()),
            ),
            (
                "blobIsPublic".to_owned(),
                RestrictedExpression::new_bool(blob_is_public),
            ),
            (
                "blobPointerPath".to_owned(),
                RestrictedExpression::new_bool(blob_pointer_path),
            ),
            (
                "exportScanClass".to_owned(),
                RestrictedExpression::new_string(
                    airgap_attrs.export_scan_class.as_cedar_str().into(),
                ),
            ),
            (
                "laneAPinnedMatch".to_owned(),
                RestrictedExpression::new_bool(airgap_attrs.lane_a_pinned_match),
            ),
            (
                "orgMdmOverride".to_owned(),
                RestrictedExpression::new_bool(airgap_attrs.org_mdm_override),
            ),
            (
                "proximityPosture".to_owned(),
                RestrictedExpression::new_string(
                    airgap_attrs.proximity_posture.as_cedar_str().into(),
                ),
            ),
            (
                "meshIsLocalPrivate".to_owned(),
                RestrictedExpression::new_bool(mesh.mesh_is_local_private),
            ),
            (
                "meshPrivateScope".to_owned(),
                RestrictedExpression::new_string(mesh.mesh_private_scope.clone()),
            ),
            (
                "meshRuntimeClass".to_owned(),
                RestrictedExpression::new_string(mesh.mesh_runtime_class.clone()),
            ),
            (
                "meshAllowCompute".to_owned(),
                RestrictedExpression::new_bool(mesh.mesh_allow_compute),
            ),
            (
                "meshAllowInfer".to_owned(),
                RestrictedExpression::new_bool(mesh.mesh_allow_infer),
            ),
            (
                "donorSandboxTier".to_owned(),
                RestrictedExpression::new_string(mesh.donor_sandbox_tier.clone()),
            ),
        ]);

        Context::from_pairs(ctx_map).map_err(|e| PolicyError::EntityParse(e.to_string()))
    }
}

impl CedarPolicyEngine {
    /// Evaluates a policy request with verified `Srx::Plugin` attributes and 3-state CRL freshness (`ADR-0015`).
    pub fn evaluate_with_plugin_attrs(
        &self,
        request: &PolicyRequest,
        plugin_attrs: Option<&PluginEntityAttrs>,
        crl_state: PluginCrlState,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            plugin_attrs,
            crl_state,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            now_ns,
        )
    }

    /// Evaluates a policy request with blob publicity classification (`ADR-0016`).
    pub fn evaluate_with_blob_attrs(
        &self,
        request: &PolicyRequest,
        blob_is_public: bool,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            blob_is_public,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            now_ns,
        )
    }

    /// Evaluates a policy request with offline bundle air-gap attributes (`ADR-0017`).
    pub fn evaluate_with_airgap_attrs(
        &self,
        request: &PolicyRequest,
        airgap_attrs: AirgapEvalAttrs,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            airgap_attrs,
            &MeshPolicyContext::default(),
            None,
            now_ns,
        )
    }

    /// Evaluates a policy request with orthogonal BLE 5 proximity posture (`ADR-0018`).
    pub fn evaluate_with_proximity_attrs(
        &self,
        request: &PolicyRequest,
        proximity_posture: ProximityPosture,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs {
                proximity_posture,
                ..AirgapEvalAttrs::default()
            },
            &MeshPolicyContext::default(),
            None,
            now_ns,
        )
    }

    /// Evaluates a policy request with compute- and inference-mesh attributes (`design/mesh.md`).
    pub fn evaluate_with_mesh(
        &self,
        request: &PolicyRequest,
        mesh: &MeshPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            mesh,
            None,
            now_ns,
        )
    }

    /// Evaluates a policy request with Sharbh Identity and two-vault attributes (`design/identity.md`).
    pub fn evaluate_with_identity_attrs(
        &self,
        request: &PolicyRequest,
        identity: &IdentityPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            Some(identity),
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_internal(
        &self,
        request: &PolicyRequest,
        plugin_attrs: Option<&PluginEntityAttrs>,
        crl_state: PluginCrlState,
        blob_is_public: bool,
        airgap_attrs: AirgapEvalAttrs,
        mesh: &MeshPolicyContext,
        identity: Option<&IdentityPolicyContext>,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        validate_mesh_context(mesh)?;
        if let Some(id_ctx) = identity {
            validate_identity_context(id_ctx)?;
        }
        let mut declassified = false;
        if let Some(receipt) = &request.context.declassification {
            let expected_digest = request
                .context
                .expected_source_digest
                .as_ref()
                .ok_or(PolicyError::ReceiptScopeMismatch)?;
            verify_declassification_receipt(
                receipt,
                &self.receipt_verifying_key,
                expected_digest,
                &request.resource_id,
                now_ns,
            )?;
            if (receipt.action_risk as u8) < (request.context.action_risk as u8) {
                return Err(PolicyError::ReceiptScopeMismatch);
            }
            declassified = true;
        }

        let p_uid = make_uid(&request.principal_type, &request.principal_id)?;
        let a_uid = make_uid("Action", &request.action)?;
        let r_uid = make_uid(&request.resource_type, &request.resource_id)?;
        let entities = self.build_entities(request, plugin_attrs, mesh, identity)?;
        let context = self.build_context(
            request,
            declassified,
            crl_state,
            blob_is_public,
            airgap_attrs,
            mesh,
        )?;

        let cedar_req = Request::new(p_uid, a_uid, r_uid, context, Some(&self.schema))
            .map_err(|e| PolicyError::EntityParse(e.to_string()))?;

        let response = self
            .authorizer
            .is_authorized(&cedar_req, &self.policies, &entities);

        let cedar_allow = response.decision() == Decision::Allow;
        let mut cedar_forbid = false;
        let mut advice_tags = BTreeSet::new();
        let mut determining_policy_ids = Vec::new();
        let mut forbid_rule_ids: Vec<String> = Vec::new();

        let diag_errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(ToString::to_string)
            .collect();

        for pid in response.diagnostics().reason() {
            let pid_str = self
                .policies
                .policy(pid)
                .and_then(|p| p.annotation("id"))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| pid.to_string());
            determining_policy_ids.push(pid_str.clone());
            if let Some(policy) = self.policies.policy(pid) {
                match policy.effect() {
                    cedar_policy::Effect::Forbid => {
                        cedar_forbid = true;
                        forbid_rule_ids.push(pid_str);
                    }
                    cedar_policy::Effect::Permit => {
                        if let Some(advice) = policy.annotation("advice") {
                            advice_tags.insert(advice.to_owned());
                        }
                    }
                }
            }
        }
        determining_policy_ids.sort();
        forbid_rule_ids.sort();
        let forbid_rule_id = forbid_rule_ids.into_iter().next();

        if !diag_errors.is_empty() {
            return Ok(PolicyDecision {
                verdict: PolicyVerdict::Forbid {
                    rule_id: "cedar-diagnostic-error".to_owned(),
                },
                cedar_allow: false,
                cedar_forbid: true,
                advice_tags,
                determining_policy_ids,
                deny_reason: Some(diag_errors.join("; ")),
            });
        }

        let raw_allow = cedar_allow && !cedar_forbid;
        if !raw_allow {
            let rule_id = forbid_rule_id.unwrap_or_else(|| "default-deny".to_owned());
            if request.context.action_consumes_tainted_input
                && !declassified
                && matches!(
                    rule_id.as_str(),
                    "inv-3-tainted-egress-and-tools"
                        | "inv-3b-tainted-exec-or-install"
                        | "inv-3c-protected-path-write"
                        | "inv-3e-plan-dispatch-receipt"
                )
                && let Some(expected_digest) = request.context.expected_source_digest
            {
                return Ok(PolicyDecision {
                    verdict: PolicyVerdict::RequireDeclassification {
                        rule_id: rule_id.clone(),
                        taint_origin: request.principal_id.clone(),
                        source_digest: expected_digest.0,
                        destination_scope: request.resource_id.clone(),
                    },
                    cedar_allow,
                    cedar_forbid,
                    advice_tags,
                    determining_policy_ids,
                    deny_reason: Some(rule_id),
                });
            }
            return Ok(PolicyDecision {
                verdict: PolicyVerdict::Forbid {
                    rule_id: rule_id.clone(),
                },
                cedar_allow,
                cedar_forbid,
                advice_tags,
                determining_policy_ids,
                deny_reason: Some(rule_id),
            });
        }

        if advice_tags.contains("require_approval") && !request.context.human_approved {
            return Ok(PolicyDecision {
                verdict: PolicyVerdict::RequireApproval {
                    advice_reason: "require_approval".to_owned(),
                },
                cedar_allow,
                cedar_forbid,
                advice_tags,
                determining_policy_ids,
                deny_reason: None,
            });
        }

        Ok(PolicyDecision {
            verdict: PolicyVerdict::Permit,
            cedar_allow,
            cedar_forbid,
            advice_tags,
            determining_policy_ids,
            deny_reason: None,
        })
    }
}

impl PolicyEngine for CedarPolicyEngine {
    fn evaluate(
        &self,
        request: &PolicyRequest,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_with_plugin_attrs(request, None, PluginCrlState::UnboundLocal, now_ns)
    }

    fn reload_bundle(&self, _bundle_digest: [u8; 32]) -> Result<(), PolicyError> {
        // Baseline invariants remain immutable; tightening bundles land with refinery policy packs.
        Ok(())
    }
}

fn make_uid(ty: &str, id: &str) -> Result<EntityUid, PolicyError> {
    if ty.trim().is_empty()
        || ty.len() > MAX_ENTITY_TYPE_BYTES
        || id.len() > MAX_ENTITY_ID_BYTES
        || ty
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        || id
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(PolicyError::EntityParse(
            "entity type or id failed bounds, control, or invisible char check".to_owned(),
        ));
    }
    let qualified = format!("Srx::{ty}");
    let type_name = EntityTypeName::from_str(&qualified)
        .map_err(|e| PolicyError::EntityParse(e.to_string()))?;
    Ok(EntityUid::from_type_name_and_id(
        type_name,
        EntityId::new(id),
    ))
}

fn autonomy_name(v: AutonomyMode) -> &'static str {
    match v {
        AutonomyMode::Manual => "Manual",
        AutonomyMode::PairXp => "PairXp",
        AutonomyMode::SupervisedWave => "SupervisedWave",
        AutonomyMode::DarkFactory => "DarkFactory",
    }
}

fn sandbox_name(v: SandboxTier) -> &'static str {
    match v {
        SandboxTier::Tier1MicroVm => "Tier1MicroVm",
        SandboxTier::Tier2OsSandbox => "Tier2OsSandbox",
        SandboxTier::Tier3WorktreeOnly => "Tier3WorktreeOnly",
    }
}

fn egress_name(v: EgressTier) -> &'static str {
    match v {
        EgressTier::AirgapLocal => "AirgapLocal",
        EgressTier::LanVpnMesh => "LanVpnMesh",
        EgressTier::InternetRelay => "InternetRelay",
    }
}

fn agent_mode_name(v: AgentMode) -> &'static str {
    match v {
        AgentMode::Build => "Build",
        AgentMode::Plan => "Plan",
        AgentMode::General => "General",
        AgentMode::Explore => "Explore",
        _ => "Plan",
    }
}

fn surface_name(v: SurfaceKind) -> &'static str {
    match v {
        SurfaceKind::Cli => "Cli",
        SurfaceKind::Tui => "Tui",
        SurfaceKind::DesktopGui => "DesktopGui",
        SurfaceKind::Web => "Web",
        SurfaceKind::Mobile => "Mobile",
        SurfaceKind::Tablet => "Tablet",
        SurfaceKind::TvKiosk => "TvKiosk",
    }
}

fn plugin_entity_attrs(
    fallback_id: &str,
    attrs: Option<&PluginEntityAttrs>,
) -> Result<HashMap<String, RestrictedExpression>, PolicyError> {
    let mut m = HashMap::new();
    match attrs {
        Some(a) => {
            if !is_valid_mesh_id(&a.plugin_id)
                || !is_valid_mesh_id(&a.cas_digest)
                || !is_valid_mesh_id(&a.trust_origin)
                || a.repo_id.len() > MAX_MESH_ID_BYTES
                || a.repo_id
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
                || a.granted_caps.len() > 128
                || a.granted_caps.iter().any(|c| !is_valid_mesh_id(c))
            {
                return Err(PolicyError::EntityParse(
                    "invalid plugin entity attributes".to_owned(),
                ));
            }
            m.insert(
                "pluginId".to_owned(),
                RestrictedExpression::new_string(a.plugin_id.clone()),
            );
            m.insert(
                "casDigest".to_owned(),
                RestrictedExpression::new_string(a.cas_digest.clone()),
            );
            m.insert(
                "signed".to_owned(),
                RestrictedExpression::new_bool(a.signed),
            );
            m.insert(
                "revoked".to_owned(),
                RestrictedExpression::new_bool(a.revoked),
            );
            m.insert(
                "quarantined".to_owned(),
                RestrictedExpression::new_bool(a.quarantined),
            );
            m.insert(
                "trustOrigin".to_owned(),
                RestrictedExpression::new_string(a.trust_origin.clone()),
            );
            m.insert(
                "repoId".to_owned(),
                RestrictedExpression::new_string(a.repo_id.clone()),
            );
            let caps: Vec<RestrictedExpression> = a
                .granted_caps
                .iter()
                .map(|c| RestrictedExpression::new_string(c.clone()))
                .collect();
            m.insert(
                "grantedCaps".to_owned(),
                RestrictedExpression::new_set(caps),
            );
        }
        None => {
            m.insert(
                "pluginId".to_owned(),
                RestrictedExpression::new_string(fallback_id.to_owned()),
            );
            m.insert(
                "casDigest".to_owned(),
                RestrictedExpression::new_string(fallback_id.to_owned()),
            );
            m.insert("signed".to_owned(), RestrictedExpression::new_bool(false));
            m.insert("revoked".to_owned(), RestrictedExpression::new_bool(false));
            m.insert(
                "quarantined".to_owned(),
                RestrictedExpression::new_bool(false),
            );
            m.insert(
                "trustOrigin".to_owned(),
                RestrictedExpression::new_string("UntrustedExternal".to_owned()),
            );
            m.insert(
                "repoId".to_owned(),
                RestrictedExpression::new_string(String::new()),
            );
            m.insert(
                "grantedCaps".to_owned(),
                RestrictedExpression::new_set(Vec::new()),
            );
        }
    }
    Ok(m)
}

fn hex_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    fn agent_request(action: &str) -> PolicyRequest {
        PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: "agent-1".to_owned(),
            action: action.to_owned(),
            resource_type: "File".to_owned(),
            resource_id: "src/main.rs".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0x01; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::OperatorSigned,
                action_risk: ActionRisk::LocalStateWrite,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: String::new(),
                peer_verified: false,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        }
    }

    #[test]
    fn forbid_overlay_tightens_and_rejects_permit() -> Result<(), PolicyError> {
        let base = CedarPolicyEngine::new([0u8; 32])?;
        assert!(matches!(
            base.evaluate(&agent_request("WriteFile"), 1_000)?.verdict,
            PolicyVerdict::Permit
        ));

        let forbid_write = r#"
forbid (
    principal,
    action == Srx::Action::"WriteFile",
    resource
) when {
    principal is Srx::Agent
};
"#
        .to_owned();
        let tightened = CedarPolicyEngine::with_forbid_overlays([0u8; 32], &[forbid_write])?;
        assert!(matches!(
            tightened
                .evaluate(&agent_request("WriteFile"), 1_000)?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            tightened
                .evaluate(&agent_request("ReadFile"), 1_000)?
                .verdict,
            PolicyVerdict::Permit
        ));

        let permit_overlay = r#"
permit (
    principal,
    action == Srx::Action::"WriteFile",
    resource
) when {
    principal is Srx::Agent
};
"#
        .to_owned();
        assert!(matches!(
            CedarPolicyEngine::with_forbid_overlays([0u8; 32], &[permit_overlay]),
            Err(PolicyError::SchemaValidation(_))
        ));
        Ok(())
    }

    #[test]
    fn verify_declassification_receipt_rejects_weak_ed25519_keys() {
        let digest = ContentDigest([7u8; 32]);
        let receipt = DeclassificationReceipt {
            receipt_id: [1u8; 16],
            source_digest: digest,
            destination_scope: "https://api.sharbh.dev/v1/chat/completions".to_owned(),
            action_risk: ActionRisk::ExternalMutation,
            approved_by: "sarvex".to_owned(),
            expires_ns: 2_000,
            signature: [0u8; 64],
        };
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        for key in [[0u8; 32], weak_key] {
            assert!(matches!(
                verify_declassification_receipt(
                    &receipt,
                    &key,
                    &digest,
                    "https://api.sharbh.dev/v1/chat/completions",
                    1_000,
                ),
                Err(PolicyError::ReceiptInvalidSignature)
            ));
        }
    }

    #[test]
    fn inline_edit_action_enforces_baseline_invariants() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;

        // Normal Build-mode agent edit on an unprotected source file is permitted.
        let ok_req = agent_request("InlineEdit");
        assert!(matches!(
            engine.evaluate(&ok_req, 1_000)?.verdict,
            PolicyVerdict::Permit
        ));

        // Plan mode forbids InlineEdit.
        let mut plan_req = agent_request("InlineEdit");
        plan_req.context.agent_mode = AgentMode::Plan;
        assert!(matches!(
            engine.evaluate(&plan_req, 1_000)?.verdict,
            PolicyVerdict::Forbid { .. }
        ));

        // Explore mode forbids InlineEdit.
        let mut explore_req = agent_request("InlineEdit");
        explore_req.context.agent_mode = AgentMode::Explore;
        assert!(matches!(
            engine.evaluate(&explore_req, 1_000)?.verdict,
            PolicyVerdict::Forbid { .. }
        ));

        // Tainted InlineEdit on a protected path is forbidden without approval/declassification.
        let mut protected_req = agent_request("InlineEdit");
        protected_req.resource_id = "Cargo.toml".to_owned();
        protected_req.context.action_consumes_tainted_input = true;
        assert!(matches!(
            engine.evaluate(&protected_req, 1_000)?.verdict,
            PolicyVerdict::Forbid { .. }
        ));

        // Non-human InlineEdit on .srx/blobs/** is forbidden without human approval.
        let mut blob_req = agent_request("InlineEdit");
        blob_req.resource_id = ".srx/blobs/test.pointer".to_owned();
        assert!(matches!(
            engine.evaluate(&blob_req, 1_000)?.verdict,
            PolicyVerdict::Forbid { .. }
        ));

        // Human-approved InlineEdit on .srx/blobs/** passes inv-12d.
        blob_req.context.human_approved = true;
        assert!(matches!(
            engine.evaluate(&blob_req, 1_000)?.verdict,
            PolicyVerdict::Permit
        ));
        Ok(())
    }
}

#[cfg(test)]
mod engine_hardening_tests {
    use super::*;

    fn peer_req(action: &str, resource_type: &str) -> PolicyRequest {
        PolicyRequest {
            principal_type: "User".to_owned(),
            principal_id: "u1".to_owned(),
            action: action.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id: "r1".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0x02; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::LanVpnMesh,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::OperatorSigned,
                action_risk: ActionRisk::ReadOnly,
                human_approved: true,
                hardware_biometric_verified: true,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::DesktopGui,
                peer_role: "Member".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        }
    }

    #[test]
    fn rejects_negative_shard_rtt_invalid_profile_and_spoofed_identity_surface()
    -> Result<(), PolicyError> {
        let eng = CedarPolicyEngine::new([1u8; 32])?;
        let req = peer_req("ServeInferenceShard", "InferenceShard");
        let neg_rtt = MeshPolicyContext {
            mesh_allow_infer: true,
            shard_trust_tier: "PersonalFleet".to_owned(),
            shard_donor_profile: "Dedicated".to_owned(),
            shard_link_wired: true,
            shard_rtt_us: -1,
            shard_bandwidth_mbps: 10_000,
            ..MeshPolicyContext::default()
        };
        assert!(matches!(
            eng.evaluate_with_mesh(&req, &neg_rtt, 100),
            Err(PolicyError::EntityParse(_))
        ));

        let bad_profile = MeshPolicyContext {
            shard_donor_profile: "Always".to_owned(),
            ..MeshPolicyContext::default()
        };
        assert!(matches!(
            eng.evaluate_with_mesh(&req, &bad_profile, 100),
            Err(PolicyError::EntityParse(_))
        ));

        let id_req = peer_req("BindIdentity", "Peer");
        let spoof_id = IdentityPolicyContext {
            target_peer_surface_kind: Some("tvkiosk".to_owned()),
            ..IdentityPolicyContext::default()
        };
        assert!(matches!(
            eng.evaluate_with_identity_attrs(&id_req, &spoof_id, 100),
            Err(PolicyError::EntityParse(_))
        ));

        let bad_plugin = PluginEntityAttrs {
            plugin_id: "acme\u{202E}bad".to_owned(),
            cas_digest: "blake3:abcd".to_owned(),
            signed: true,
            revoked: false,
            quarantined: false,
            trust_origin: "UserGlobal".to_owned(),
            repo_id: String::new(),
            granted_caps: BTreeSet::new(),
        };
        let plug_req = peer_req("InvokeTool", "Plugin");
        assert!(matches!(
            eng.evaluate_with_plugin_attrs(
                &plug_req,
                Some(&bad_plugin),
                PluginCrlState::Fresh,
                100
            ),
            Err(PolicyError::EntityParse(_))
        ));
        Ok(())
    }
}
