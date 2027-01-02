//! `Cedar` policy evaluator, `@advice("require_approval")` middleware, and receipt verification.

use crate::paths::{is_blob_pointer_path, is_protected_path};
use crate::release;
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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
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

/// Verified attributes populated on `Srx::DeepLink` entities (`CMD_DEEP_LINK_DISPATCH`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLinkEntityAttrs {
    pub scheme: String,
    pub verb: String,
    pub mode: String,
    pub source: String,
    pub host: String,
    pub has_approval_receipt: bool,
}

/// Sidecar multi-profile bot isolation attributes (`design/bots.md`, `inv-17a`/`inv-17b`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotProfilePolicyContext {
    pub active_profile_slug: Option<String>,
    pub target_profile_slug: Option<String>,
    #[serde(default)]
    pub has_transfer_receipt: bool,
}

/// Sidecar multi-principal team Space attributes (`ADR-0036`, `inv-18a`/`inv-18b`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpacePolicyContext {
    pub space_id: Option<String>,
    pub member_role: Option<String>,
    #[serde(default)]
    pub is_mutation: bool,
}

/// Sidecar split-tier browser takeover attributes (`ADR-0037`, `ADR-0057`, `inv-19a`/`inv-19b`/`inv-19c`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserTakeoverPolicyContext {
    pub tier: Option<String>,
    #[serde(default)]
    pub origin_allowlisted: bool,
    #[serde(default)]
    pub takeover_active: bool,
}

/// Sidecar proof-carrying review attributes (`RFC-A`, `design/review.md`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPolicyContext {
    #[serde(default)]
    pub frozen: bool,
    #[serde(default)]
    pub soak_passed: bool,
    #[serde(default)]
    pub evidence_bucket: String,
    #[serde(default)]
    pub graph_completeness: String,
    #[serde(default)]
    pub automerge_opt_in: bool,
}

/// Sidecar cross-repo contract rollout attributes (`RFC-B`, `design/contracts.md`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractPolicyContext {
    #[serde(default)]
    pub skew_ok: bool,
    #[serde(default)]
    pub revert_verified: bool,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub human_confirmed: bool,
}

/// Sidecar OS release updater attributes (`ADR-0043`, `design/updater.md`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateReleasePolicyContext {
    #[serde(default)]
    pub below_min_semver: bool,
    #[serde(default)]
    pub update_channel: String,
    #[serde(default)]
    pub update_mirror_origin: String,
    #[serde(default)]
    pub update_from_dir: bool,
    #[serde(default)]
    pub update_cohort: String,
    #[serde(default)]
    pub update_rollout_held: bool,
    #[serde(default)]
    pub update_pqc_verified: bool,
    #[serde(default)]
    pub update_pqc_required: bool,
}

/// Sidecar task environment attributes (`ADR-0044`, `design/multica.md`).
///
/// Defaults fail closed (`env_host_is_loopback = false`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskEnvPolicyContext {
    #[serde(default)]
    pub env_host_is_loopback: bool,
}

/// Sidecar scheduled grant attributes (`ADR-0046`, `design/ingress.md`).
///
/// Defaults fail closed (`valid = false`, `revoked = true`, `budget_ok = false`, `airgap_safe = false`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledGrantPolicyContext {
    #[serde(default)]
    pub valid: bool,
    #[serde(default = "default_true")]
    pub revoked: bool,
    #[serde(default)]
    pub budget_ok: bool,
    #[serde(default)]
    pub airgap_safe: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ScheduledGrantPolicyContext {
    fn default() -> Self {
        Self {
            valid: false,
            revoked: true,
            budget_ok: false,
            airgap_safe: false,
        }
    }
}

fn parse_https_origin_and_path(raw: &str) -> Result<(String, u16, String), PolicyError> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw.trim() != raw
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(PolicyError::EntityParse(
            "mirror URL is empty, oversized, untrimmed, or contains control/BiDi chars".to_owned(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(PolicyError::EntityParse(
            "mirror URL must use https:// scheme".to_owned(),
        ));
    };
    let (authority, path_and_tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('\\')
    {
        return Err(PolicyError::EntityParse(
            "mirror URL authority is invalid or contains userinfo".to_owned(),
        ));
    }
    let path = path_and_tail
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .to_owned();
    if path.split('/').any(|seg| seg == "..") || path.contains('\\') {
        return Err(PolicyError::EntityParse(
            "mirror URL path must not contain traversal segments".to_owned(),
        ));
    }
    let (host, port) = if let Some(bracket_end) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracket_end.split_once(']') else {
            return Err(PolicyError::EntityParse(
                "mirror URL has unterminated IPv6 host".to_owned(),
            ));
        };
        let port = if tail.is_empty() {
            443u16
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| PolicyError::EntityParse("invalid mirror URL port".to_owned()))?
        } else {
            return Err(PolicyError::EntityParse(
                "invalid mirror URL host suffix".to_owned(),
            ));
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| PolicyError::EntityParse("invalid mirror URL port".to_owned()))?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), 443u16)
    };
    if host.is_empty() {
        return Err(PolicyError::EntityParse(
            "mirror URL host must not be empty".to_owned(),
        ));
    }
    Ok((host, port, path))
}

/// Checks whether `url` matches `approved_prefix` by exact parsed `(scheme, host, port)`
/// and path `/` segment boundary (`ADR-0043`).
pub fn match_approved_mirror_origin(url: &str, approved_prefix: &str) -> Result<bool, PolicyError> {
    let (url_host, url_port, url_path) = parse_https_origin_and_path(url)?;
    let (pref_host, pref_port, pref_path) = parse_https_origin_and_path(approved_prefix)?;
    if url_host != pref_host || url_port != pref_port {
        return Ok(false);
    }
    if url.contains(['?', '#']) {
        return Ok(false);
    }
    let normalized_pref = pref_path.trim_end_matches('/');
    if normalized_pref.is_empty() {
        return Ok(url_path.starts_with('/'));
    }
    Ok(url_path == normalized_pref
        || url_path
            .strip_prefix(normalized_pref)
            .is_some_and(|tail| tail.starts_with('/')))
}

/// Sidecar lexicographic HAVO and taste-prior policy attributes (`RFC-H1`, `design/attention.md`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HavoPolicyContext {
    pub actor_plane: String,
    pub session_tainted: bool,
    pub is_readonly_peer: bool,
    pub decision_reversibility: String,
}

impl Default for HavoPolicyContext {
    fn default() -> Self {
        Self {
            actor_plane: String::new(),
            session_tainted: false,
            is_readonly_peer: false,
            decision_reversibility: "HardToReverse".to_owned(),
        }
    }
}

/// Sidecar causal incident reproducer attributes (`RFC-C1`, `design/repro.md`).
///
/// Kept outside [`PolicyContext`] so existing callers and struct literals remain unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproPolicyContext {
    pub trust_rank: i64,
    pub has_heap_dump: bool,
    pub airgap_only: bool,
    pub has_declass_receipt: bool,
}

/// Sidecar stateful runtime twin attributes (`RFC-C2`, `design/twin.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinPolicyContext {
    pub egress_policy: String,
    pub backend: String,
    pub downgrade_attempted: bool,
    pub active_count: i64,
    pub is_worker_plane: bool,
    pub is_readonly_peer: bool,
    pub memory_mib: i64,
}

impl Default for TwinPolicyContext {
    fn default() -> Self {
        Self {
            egress_policy: "AirgapLocal".to_owned(),
            backend: "Mandrh".to_owned(),
            downgrade_attempted: false,
            active_count: 0,
            is_worker_plane: false,
            is_readonly_peer: false,
            memory_mib: 512,
        }
    }
}

/// Sidecar speculative draft and pre-build attributes (`RFC-H1B`, `design/speculate.md`).
///
/// Defaults fail closed (`opt_in = false`, `power_admitted = false`, `plan_digest_signed = false`,
/// zero cloud spend cap).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculatePolicyContext {
    pub opt_in: bool,
    pub power_admitted: bool,
    pub scope_frozen: bool,
    pub plan_digest_signed: bool,
    pub projected_cloud_spend_micro_usd: i64,
    pub cap_cloud_spend_micro_usd: i64,
}

/// Sidecar `Lane 1` `.wasm` checker lifecycle attributes (`RFC-H1C`, `design/checkers.md`).
///
/// Defaults fail closed for `CheckerMutate` (`op = "Promote"`, tainted, rank 0, no receipts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerPolicyContext {
    pub op: String,
    pub has_approval_receipt: bool,
    pub source_trust_rank: i64,
    pub session_tainted: bool,
    pub has_liveness_receipt: bool,
}

impl Default for CheckerPolicyContext {
    fn default() -> Self {
        Self {
            op: "Promote".to_owned(),
            has_approval_receipt: false,
            source_trust_rank: 0,
            session_tainted: true,
            has_liveness_receipt: false,
        }
    }
}

impl CheckerPolicyContext {
    /// Inert attributes attached to unrelated actions so `checker*` fields stay schema-complete.
    pub fn neutral() -> Self {
        Self {
            op: String::new(),
            has_approval_receipt: false,
            source_trust_rank: 0,
            session_tainted: false,
            has_liveness_receipt: false,
        }
    }
}

/// Sidecar delegated policy envelope attributes (`RFC-H2`, `design/envelopes.md`).
///
/// Defaults fail closed (`revoked = true`, `expired = true`, `budget_exhausted = true`,
/// `scope_frozen = true`, `overlay_tighten_only = false`, `has_ratify_receipt = false`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopePolicyContext {
    pub revoked: bool,
    pub expired: bool,
    pub budget_exhausted: bool,
    pub scope_frozen: bool,
    pub overlay_tighten_only: bool,
    pub custom_overlay: bool,
    pub has_ratify_receipt: bool,
    pub target_action: String,
    pub a2a_next_state: String,
}

/// Sidecar off-box GPU LoRA adaptation and non-widening evolution attributes (`RFC-H3`).
///
/// Defaults fail closed (`source_min_trust_rank = 0`, `canary_pass = false`,
/// `scope_frozen = true`, `ranker_emits_verified = true`, `ranker_reads_holdout = true`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionPolicyContext {
    pub source_min_trust_rank: i64,
    pub canary_pass: bool,
    pub eval_pass3_delta_bp: i64,
    pub has_declass_receipt: bool,
    pub ranker_emits_verified: bool,
    pub ranker_reads_holdout: bool,
    pub has_cedar_smt_proof: bool,
    pub zone01_hash_match: bool,
    pub scope_frozen: bool,
}

impl Default for EvolutionPolicyContext {
    fn default() -> Self {
        Self {
            source_min_trust_rank: 0,
            canary_pass: false,
            eval_pass3_delta_bp: 0,
            has_declass_receipt: false,
            ranker_emits_verified: true,
            ranker_reads_holdout: true,
            has_cedar_smt_proof: false,
            zone01_hash_match: false,
            scope_frozen: true,
        }
    }
}

impl EvolutionPolicyContext {
    /// Inert attributes attached to unrelated actions so `evolution*` fields stay schema-complete.
    pub fn neutral() -> Self {
        Self {
            source_min_trust_rank: 0,
            canary_pass: false,
            eval_pass3_delta_bp: 0,
            has_declass_receipt: false,
            ranker_emits_verified: false,
            ranker_reads_holdout: false,
            has_cedar_smt_proof: false,
            zone01_hash_match: false,
            scope_frozen: false,
        }
    }
}

/// Fail-closed attributes for grounded turn inspection and human restart controls (`design/grounding.md`).
///
/// `ToolWhy` prose is excluded structurally from `SecurityContext` so model text carries zero authority.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroundingPolicyContext {
    pub same_workspace: bool,
    pub condition_kind: String,
    pub restart_option: String,
}

impl GroundingPolicyContext {
    /// Inert fail-closed attributes attached to unrelated actions so `grounding*` fields stay schema-complete.
    pub fn neutral() -> Self {
        Self::default()
    }
}

impl Default for EnvelopePolicyContext {
    fn default() -> Self {
        Self {
            revoked: true,
            expired: true,
            budget_exhausted: true,
            scope_frozen: true,
            overlay_tighten_only: false,
            custom_overlay: true,
            has_ratify_receipt: false,
            target_action: String::new(),
            a2a_next_state: String::new(),
        }
    }
}

impl EnvelopePolicyContext {
    /// Inert attributes attached to unrelated actions so `envelope*` fields stay schema-complete.
    pub fn neutral() -> Self {
        Self {
            revoked: false,
            expired: false,
            budget_exhausted: false,
            scope_frozen: false,
            overlay_tighten_only: false,
            custom_overlay: false,
            has_ratify_receipt: false,
            target_action: String::new(),
            a2a_next_state: String::new(),
        }
    }
}

impl Default for ReproPolicyContext {
    fn default() -> Self {
        Self {
            // Sentinel -1 means no reproducer telemetry attached; untrusted telemetry sets 0.
            trust_rank: -1,
            has_heap_dump: false,
            airgap_only: true,
            has_declass_receipt: false,
        }
    }
}

fn validate_browser_tier_attr(raw: Option<&str>) -> Result<&str, PolicyError> {
    match raw {
        None | Some("") => Ok(""),
        Some(t @ ("Static" | "Html" | "TierA" | "TierB")) => Ok(t),
        Some(other) => Err(PolicyError::EntityParse(format!(
            "invalid browser tier '{other}'"
        ))),
    }
}

fn validate_space_policy_attrs(space: &SpacePolicyContext) -> Result<(&str, &str), PolicyError> {
    let space_id = match space.space_id.as_deref() {
        None => "",
        Some(id) => {
            if id.is_empty()
                || id.len() > 64
                || id
                    .chars()
                    .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
            {
                return Err(PolicyError::EntityParse(format!("invalid space id '{id}'")));
            }
            id
        }
    };
    let role = match space.member_role.as_deref() {
        None | Some("") => "",
        Some(r @ ("Operator" | "Collaborator" | "Observer" | "KioskViewer" | "ClusterNode")) => r,
        Some(other) => {
            return Err(PolicyError::EntityParse(format!(
                "invalid space member role '{other}'"
            )));
        }
    };
    Ok((space_id, role))
}

fn validate_bot_profile_slug_attr(raw: Option<&str>) -> Result<&str, PolicyError> {
    let Some(slug) = raw else {
        return Ok("");
    };
    if slug.is_empty()
        || slug.len() > 32
        || slug
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'))
    {
        return Err(PolicyError::EntityParse(format!(
            "invalid bot profile slug '{slug}'"
        )));
    }
    Ok(slug)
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
    #[error("policy bundle SHA-256 digest mismatch")]
    BundleDigestMismatch,
    #[error("policy bundle digest is not staged")]
    BundleNotStaged,
}

/// Canonical `PolicyEngine` trait defined once in `srx-policy`.
pub trait PolicyEngine: Send + Sync {
    /// Evaluates one typed policy request against baseline `Cedar` invariants.
    fn evaluate(&self, request: &PolicyRequest, now_ns: i64)
    -> Result<PolicyDecision, PolicyError>;
    /// Reloads an additional tightening-only policy bundle by its SHA-256 digest.
    ///
    /// Implementations fail closed on an unknown digest, a digest mismatch, a parse error,
    /// or any non-`forbid` statement. A rejected reload leaves the active policy set unchanged.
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

pub use srx_proto::canonical_declassification_bytes;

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

fn validate_grounding_context(grounding: &GroundingPolicyContext) -> Result<(), PolicyError> {
    for (field, value) in [
        ("groundingConditionKind", grounding.condition_kind.as_str()),
        ("groundingRestartOption", grounding.restart_option.as_str()),
    ] {
        if value.len() > 64 {
            return Err(PolicyError::EntityParse(format!(
                "{field} length {} exceeds 64 bytes",
                value.len()
            )));
        }
        if value.chars().any(srx_proto::is_invisible_or_control) {
            return Err(PolicyError::EntityParse(format!(
                "{field} contains invisible or control character"
            )));
        }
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

/// Maximum number of staged, not yet applied, policy bundles held by [`CedarPolicyEngine`].
pub const MAX_STAGED_BUNDLES: usize = 16;

/// Maximum number of in-memory bundle reload audit rows kept by [`CedarPolicyEngine`].
pub const MAX_BUNDLE_AUDIT_ROWS: usize = 256;

/// Maximum number of active `forbid` overlays retained by [`CedarPolicyEngine`].
pub const MAX_ACTIVE_OVERLAYS: usize = 64;

/// Result class of one bundle reload attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BundleReloadOutcome {
    /// The bundle passed all checks and the engine swapped to the tightened policy set.
    Applied,
    /// The bundle digest was already active; the policy set did not change.
    AlreadyLoaded,
    /// The bundle failed a check; the policy set did not change.
    Rejected,
}

/// Audit row for one bundle reload attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundleAudit {
    /// SHA-256 digest the caller supplied for the bundle.
    pub bundle_digest: [u8; 32],
    /// Result class of the attempt.
    pub outcome: BundleReloadOutcome,
    /// Count of `forbid` statements in the bundle (`0` when rejected before parse).
    pub forbid_statements: u32,
    /// Combined byte size of all active overlays after the attempt.
    pub combined_overlay_bytes: u64,
    /// Rejection reason; `None` for accepted attempts.
    pub reason: Option<String>,
}

/// Receives one audit row for each bundle reload attempt (for example an `srxd` audit table).
pub trait PolicyAuditSink: Send + Sync {
    /// Records one bundle reload audit row.
    fn record_bundle_reload(&self, row: &PolicyBundleAudit);
}

/// One immutable snapshot of the active policy set and its overlays.
struct ActivePolicies {
    policies: PolicySet,
    overlays: Vec<([u8; 32], String)>,
    combined_overlay_bytes: usize,
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Validates one overlay as `forbid`-only and returns its `forbid` statement count.
fn validate_forbid_overlay(overlay: &str) -> Result<u32, PolicyError> {
    if overlay.chars().any(|c| {
        crate::is_invisible_format(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    }) {
        return Err(PolicyError::SchemaValidation(
            "forbid overlay contains forbidden control or invisible format characters".to_owned(),
        ));
    }
    let metas = inspect_cedar_policies(overlay)?;
    if metas.is_empty() {
        return Err(PolicyError::SchemaValidation(
            "forbid overlay must contain at least one forbid statement".to_owned(),
        ));
    }
    for meta in &metas {
        if !meta.is_forbid {
            return Err(PolicyError::SchemaValidation(format!(
                "forbid overlay rejects non-forbid statement '{}'",
                meta.id
            )));
        }
    }
    Ok(u32::try_from(metas.len()).unwrap_or(u32::MAX))
}

fn build_policy_set(overlays: &[([u8; 32], String)]) -> Result<PolicySet, PolicyError> {
    let mut combined = String::from(EMBEDDED_BASELINE_POLICIES);
    for (_, overlay) in overlays {
        combined.push('\n');
        combined.push_str(overlay);
    }
    PolicySet::from_str(&combined).map_err(|e| PolicyError::SchemaValidation(e.to_string()))
}

fn check_overlay_budget(combined_bytes: usize) -> Result<(), PolicyError> {
    if combined_bytes > MAX_COMBINED_OVERLAY_BYTES {
        return Err(PolicyError::SchemaValidation(format!(
            "combined forbid overlays exceed {MAX_COMBINED_OVERLAY_BYTES} bytes"
        )));
    }
    Ok(())
}

/// In-process `Cedar` policy engine enforcing Sharbh baseline invariants 1–9.
///
/// The active policy set only tightens at runtime: [`PolicyEngine::reload_bundle`] and
/// [`CedarPolicyEngine::reload_bundle_bytes`] append verified `forbid`-only overlays and swap
/// the whole snapshot atomically. Evaluations in flight keep the snapshot they started with.
pub struct CedarPolicyEngine {
    schema: Schema,
    active: RwLock<Arc<ActivePolicies>>,
    constructor_overlay_count: usize,
    reload_lock: Mutex<()>,
    staged: Mutex<BTreeMap<[u8; 32], String>>,
    audit_log: Mutex<VecDeque<PolicyBundleAudit>>,
    audit_sink: Option<Arc<dyn PolicyAuditSink>>,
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
        if forbid_overlays.len() > MAX_ACTIVE_OVERLAYS {
            return Err(PolicyError::SchemaValidation(format!(
                "active forbid overlays exceed {MAX_ACTIVE_OVERLAYS}"
            )));
        }
        let mut combined_bytes = 0usize;
        let mut overlays = Vec::with_capacity(forbid_overlays.len());
        for overlay in forbid_overlays {
            combined_bytes = combined_bytes.saturating_add(overlay.len());
            check_overlay_budget(combined_bytes)?;
            validate_forbid_overlay(overlay)?;
            overlays.push((sha256_digest(overlay.as_bytes()), overlay.clone()));
        }
        let constructor_overlay_count = overlays.len();
        let (schema, _) = Schema::from_cedarschema_str(EMBEDDED_SCHEMA)
            .map_err(|e| PolicyError::SchemaValidation(e.to_string()))?;
        let policies = build_policy_set(&overlays)?;
        Ok(Self {
            schema,
            active: RwLock::new(Arc::new(ActivePolicies {
                policies,
                overlays,
                combined_overlay_bytes: combined_bytes,
            })),
            constructor_overlay_count,
            reload_lock: Mutex::new(()),
            staged: Mutex::new(BTreeMap::new()),
            audit_log: Mutex::new(VecDeque::new()),
            audit_sink: None,
            authorizer: Authorizer::new(),
            receipt_verifying_key,
        })
    }

    /// Attaches a sink that receives one audit row for each bundle reload attempt.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn PolicyAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    fn snapshot(&self) -> Arc<ActivePolicies> {
        // A poisoned lock still holds a complete snapshot: writers only swap one `Arc`.
        let guard = self.active.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard)
    }

    /// Stages bundle bytes for a later [`PolicyEngine::reload_bundle`] call and returns their SHA-256 digest.
    ///
    /// Staging does not change the active policy set. Bundles above
    /// [`MAX_COMBINED_OVERLAY_BYTES`] or beyond [`MAX_STAGED_BUNDLES`] fail closed.
    pub fn stage_bundle(&self, bundle: &[u8]) -> Result<[u8; 32], PolicyError> {
        check_overlay_budget(bundle.len())?;
        let text = core::str::from_utf8(bundle).map_err(|_| {
            PolicyError::SchemaValidation("policy bundle is not valid UTF-8".to_owned())
        })?;
        let digest = sha256_digest(bundle);
        let mut staged = self.staged.lock().unwrap_or_else(PoisonError::into_inner);
        if !staged.contains_key(&digest) && staged.len() >= MAX_STAGED_BUNDLES {
            return Err(PolicyError::SchemaValidation(format!(
                "staged policy bundles exceed {MAX_STAGED_BUNDLES}"
            )));
        }
        staged.insert(digest, text.to_owned());
        Ok(digest)
    }

    /// Verifies, validates, and applies one `forbid`-only bundle, then swaps the policy set atomically.
    ///
    /// Checks run in this order: SHA-256 digest (constant time), UTF-8, combined overlay budget,
    /// `forbid`-only statements, and a full `Cedar` parse of baseline plus all overlays. Each
    /// attempt writes one audit row. A rejected attempt leaves the active policy set unchanged.
    pub fn reload_bundle_bytes(
        &self,
        bundle: &[u8],
        expected_digest: [u8; 32],
    ) -> Result<PolicyBundleAudit, PolicyError> {
        let _reload = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.snapshot();
        match self.prepare_reload(&current, bundle, expected_digest) {
            Ok(Some((next, forbid_statements))) => {
                let combined = next.combined_overlay_bytes;
                {
                    let mut guard = self.active.write().unwrap_or_else(PoisonError::into_inner);
                    *guard = Arc::new(next);
                }
                Ok(self.record_audit(
                    expected_digest,
                    BundleReloadOutcome::Applied,
                    forbid_statements,
                    combined,
                    None,
                ))
            }
            Ok(None) => Ok(self.record_audit(
                expected_digest,
                BundleReloadOutcome::AlreadyLoaded,
                0,
                current.combined_overlay_bytes,
                None,
            )),
            Err(err) => {
                self.record_audit(
                    expected_digest,
                    BundleReloadOutcome::Rejected,
                    0,
                    current.combined_overlay_bytes,
                    Some(err.to_string()),
                );
                Err(err)
            }
        }
    }

    /// Builds the next snapshot, or returns `None` when the digest is already active.
    fn prepare_reload(
        &self,
        current: &ActivePolicies,
        bundle: &[u8],
        expected_digest: [u8; 32],
    ) -> Result<Option<(ActivePolicies, u32)>, PolicyError> {
        let actual = sha256_digest(bundle);
        if !bool::from(actual.ct_eq(&expected_digest)) {
            return Err(PolicyError::BundleDigestMismatch);
        }
        if current.overlays.iter().any(|(d, _)| *d == actual) {
            return Ok(None);
        }
        if current.overlays.len() >= MAX_ACTIVE_OVERLAYS {
            return Err(PolicyError::SchemaValidation(format!(
                "active forbid overlays exceed {MAX_ACTIVE_OVERLAYS}"
            )));
        }
        let text = core::str::from_utf8(bundle).map_err(|_| {
            PolicyError::SchemaValidation("policy bundle is not valid UTF-8".to_owned())
        })?;
        let combined_overlay_bytes = current.combined_overlay_bytes.saturating_add(bundle.len());
        check_overlay_budget(combined_overlay_bytes)?;
        let forbid_statements = validate_forbid_overlay(text)?;
        let mut overlays = current.overlays.clone();
        overlays.push((actual, text.to_owned()));
        let policies = build_policy_set(&overlays)?;
        Ok(Some((
            ActivePolicies {
                policies,
                overlays,
                combined_overlay_bytes,
            },
            forbid_statements,
        )))
    }

    fn record_audit(
        &self,
        bundle_digest: [u8; 32],
        outcome: BundleReloadOutcome,
        forbid_statements: u32,
        combined_overlay_bytes: usize,
        reason: Option<String>,
    ) -> PolicyBundleAudit {
        let row = PolicyBundleAudit {
            bundle_digest,
            outcome,
            forbid_statements,
            combined_overlay_bytes: u64::try_from(combined_overlay_bytes).unwrap_or(u64::MAX),
            reason,
        };
        {
            let mut log = self
                .audit_log
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if log.len() >= MAX_BUNDLE_AUDIT_ROWS {
                log.pop_front();
            }
            log.push_back(row.clone());
        }
        if let Some(sink) = &self.audit_sink {
            sink.record_bundle_reload(&row);
        }
        row
    }

    /// Returns the in-memory bundle reload audit rows, oldest first (bounded by [`MAX_BUNDLE_AUDIT_ROWS`]).
    pub fn bundle_audit_log(&self) -> Vec<PolicyBundleAudit> {
        self.audit_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Returns the SHA-256 digests of bundles applied at runtime, in apply order.
    ///
    /// Constructor overlays from [`CedarPolicyEngine::with_forbid_overlays`] are excluded.
    pub fn loaded_bundle_digests(&self) -> Vec<[u8; 32]> {
        let snapshot = self.snapshot();
        snapshot
            .overlays
            .get(self.constructor_overlay_count..)
            .unwrap_or(&[])
            .iter()
            .map(|(d, _)| *d)
            .collect()
    }

    fn build_entities(
        &self,
        req: &PolicyRequest,
        plugin_attrs: Option<&PluginEntityAttrs>,
        mesh: &MeshPolicyContext,
        identity: Option<&IdentityPolicyContext>,
        deep_link: Option<&DeepLinkEntityAttrs>,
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
        } else if r_type_name == "Srx::DeepLink" {
            let dl = deep_link.ok_or_else(|| {
                PolicyError::EntityParse("missing DeepLinkEntityAttrs for Srx::DeepLink".to_owned())
            })?;
            if !matches!(
                dl.source.as_str(),
                "OsHandler" | "DesktopUi" | "TerminalOsc8"
            ) {
                return Err(PolicyError::EntityParse(format!(
                    "unsupported DeepLink source `{}`",
                    dl.source
                )));
            }
            let mut m = HashMap::new();
            m.insert(
                "scheme".to_owned(),
                RestrictedExpression::new_string(dl.scheme.clone()),
            );
            m.insert(
                "verb".to_owned(),
                RestrictedExpression::new_string(dl.verb.clone()),
            );
            m.insert(
                "mode".to_owned(),
                RestrictedExpression::new_string(dl.mode.clone()),
            );
            m.insert(
                "source".to_owned(),
                RestrictedExpression::new_string(dl.source.clone()),
            );
            m.insert(
                "host".to_owned(),
                RestrictedExpression::new_string(dl.host.clone()),
            );
            m.insert(
                "hasApprovalReceipt".to_owned(),
                RestrictedExpression::new_bool(dl.has_approval_receipt),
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

    #[allow(clippy::too_many_arguments)]
    fn build_context(
        &self,
        req: &PolicyRequest,
        declassified: bool,
        crl_state: PluginCrlState,
        blob_is_public: bool,
        airgap_attrs: AirgapEvalAttrs,
        mesh: &MeshPolicyContext,
        bot_profile: &BotProfilePolicyContext,
        space: &SpacePolicyContext,
        browser: &BrowserTakeoverPolicyContext,
        review: &ReviewPolicyContext,
        contract: &ContractPolicyContext,
        repro: &ReproPolicyContext,
        havo: &HavoPolicyContext,
        twin: &TwinPolicyContext,
        update_release: Option<&UpdateReleasePolicyContext>,
        task_env: &TaskEnvPolicyContext,
        scheduled_grant: &ScheduledGrantPolicyContext,
        speculate: &SpeculatePolicyContext,
        checker: &CheckerPolicyContext,
        envelope: &EnvelopePolicyContext,
        evolution: &EvolutionPolicyContext,
        grounding: &GroundingPolicyContext,
    ) -> Result<Context, PolicyError> {
        let active_slug =
            validate_bot_profile_slug_attr(bot_profile.active_profile_slug.as_deref())?;
        let target_slug =
            validate_bot_profile_slug_attr(bot_profile.target_profile_slug.as_deref())?;
        let (space_id, space_role) = validate_space_policy_attrs(space)?;
        let browser_tier = validate_browser_tier_attr(browser.tier.as_deref())?;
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
            (
                "botProfileSlug".to_owned(),
                RestrictedExpression::new_string(active_slug.to_owned()),
            ),
            (
                "targetBotProfileSlug".to_owned(),
                RestrictedExpression::new_string(target_slug.to_owned()),
            ),
            (
                "botCrossProfileReceipt".to_owned(),
                RestrictedExpression::new_bool(bot_profile.has_transfer_receipt),
            ),
            (
                "spaceId".to_owned(),
                RestrictedExpression::new_string(space_id.to_owned()),
            ),
            (
                "spaceMemberRole".to_owned(),
                RestrictedExpression::new_string(space_role.to_owned()),
            ),
            (
                "spaceMutation".to_owned(),
                RestrictedExpression::new_bool(space.is_mutation),
            ),
            (
                "browserTier".to_owned(),
                RestrictedExpression::new_string(browser_tier.to_owned()),
            ),
            (
                "browserOriginAllowlisted".to_owned(),
                RestrictedExpression::new_bool(browser.origin_allowlisted),
            ),
            (
                "browserTakeoverActive".to_owned(),
                RestrictedExpression::new_bool(browser.takeover_active),
            ),
            (
                "reviewFrozen".to_owned(),
                RestrictedExpression::new_bool(review.frozen),
            ),
            (
                "reviewSoakPassed".to_owned(),
                RestrictedExpression::new_bool(review.soak_passed),
            ),
            (
                "reviewEvidenceBucket".to_owned(),
                RestrictedExpression::new_string(review.evidence_bucket.clone()),
            ),
            (
                "reviewGraphCompleteness".to_owned(),
                RestrictedExpression::new_string(review.graph_completeness.clone()),
            ),
            (
                "reviewAutomergeOptIn".to_owned(),
                RestrictedExpression::new_bool(review.automerge_opt_in),
            ),
            (
                "contractSkewOk".to_owned(),
                RestrictedExpression::new_bool(contract.skew_ok),
            ),
            (
                "contractRevertVerified".to_owned(),
                RestrictedExpression::new_bool(contract.revert_verified),
            ),
            (
                "contractStage".to_owned(),
                RestrictedExpression::new_string(contract.stage.clone()),
            ),
            (
                "contractHumanConfirmed".to_owned(),
                RestrictedExpression::new_bool(contract.human_confirmed),
            ),
            (
                "belowMinSemver".to_owned(),
                RestrictedExpression::new_bool(update_release.is_some_and(|u| u.below_min_semver)),
            ),
            (
                "updateChannel".to_owned(),
                RestrictedExpression::new_string(
                    update_release
                        .map(|u| u.update_channel.clone())
                        .unwrap_or_default(),
                ),
            ),
            (
                "updateMirrorOrigin".to_owned(),
                RestrictedExpression::new_string(
                    update_release
                        .map(|u| u.update_mirror_origin.clone())
                        .unwrap_or_default(),
                ),
            ),
            (
                "updateFromDir".to_owned(),
                RestrictedExpression::new_bool(update_release.is_some_and(|u| u.update_from_dir)),
            ),
            (
                "updateCohort".to_owned(),
                RestrictedExpression::new_string(
                    update_release
                        .map(|u| u.update_cohort.clone())
                        .unwrap_or_default(),
                ),
            ),
            (
                "updateRolloutHeld".to_owned(),
                RestrictedExpression::new_bool(
                    update_release.is_some_and(|u| u.update_rollout_held),
                ),
            ),
            (
                "updatePqcVerified".to_owned(),
                RestrictedExpression::new_bool(
                    update_release.is_some_and(|u| u.update_pqc_verified),
                ),
            ),
            (
                "updatePqcRequired".to_owned(),
                RestrictedExpression::new_bool(
                    update_release.is_some_and(|u| u.update_pqc_required),
                ),
            ),
            (
                "reproTrustRank".to_owned(),
                RestrictedExpression::new_long(repro.trust_rank),
            ),
            (
                "reproHasHeapDump".to_owned(),
                RestrictedExpression::new_bool(repro.has_heap_dump),
            ),
            (
                "reproAirgapOnly".to_owned(),
                RestrictedExpression::new_bool(repro.airgap_only),
            ),
            (
                "reproHasDeclassReceipt".to_owned(),
                RestrictedExpression::new_bool(repro.has_declass_receipt),
            ),
            (
                "envHostIsLoopback".to_owned(),
                RestrictedExpression::new_bool(task_env.env_host_is_loopback),
            ),
            (
                "actorPlane".to_owned(),
                RestrictedExpression::new_string(havo.actor_plane.clone()),
            ),
            (
                "sessionTainted".to_owned(),
                RestrictedExpression::new_bool(havo.session_tainted),
            ),
            (
                "isReadonlyPeer".to_owned(),
                RestrictedExpression::new_bool(havo.is_readonly_peer),
            ),
            (
                "decisionReversibility".to_owned(),
                RestrictedExpression::new_string(havo.decision_reversibility.clone()),
            ),
            (
                "scheduledGrantValid".to_owned(),
                RestrictedExpression::new_bool(scheduled_grant.valid),
            ),
            (
                "scheduledGrantRevoked".to_owned(),
                RestrictedExpression::new_bool(scheduled_grant.revoked),
            ),
            (
                "scheduledGrantBudgetOk".to_owned(),
                RestrictedExpression::new_bool(scheduled_grant.budget_ok),
            ),
            (
                "scheduledGrantAirgapSafe".to_owned(),
                RestrictedExpression::new_bool(scheduled_grant.airgap_safe),
            ),
            (
                "twinEgressPolicy".to_owned(),
                RestrictedExpression::new_string(twin.egress_policy.clone()),
            ),
            (
                "twinBackend".to_owned(),
                RestrictedExpression::new_string(twin.backend.clone()),
            ),
            (
                "twinDowngradeAttempted".to_owned(),
                RestrictedExpression::new_bool(twin.downgrade_attempted),
            ),
            (
                "twinActiveCount".to_owned(),
                RestrictedExpression::new_long(twin.active_count),
            ),
            (
                "twinIsWorkerPlane".to_owned(),
                RestrictedExpression::new_bool(twin.is_worker_plane),
            ),
            (
                "twinIsReadonlyPeer".to_owned(),
                RestrictedExpression::new_bool(twin.is_readonly_peer),
            ),
            (
                "twinMemoryMib".to_owned(),
                RestrictedExpression::new_long(twin.memory_mib),
            ),
            (
                "speculateOptIn".to_owned(),
                RestrictedExpression::new_bool(speculate.opt_in),
            ),
            (
                "speculatePowerAdmitted".to_owned(),
                RestrictedExpression::new_bool(speculate.power_admitted),
            ),
            (
                "speculateScopeFrozen".to_owned(),
                RestrictedExpression::new_bool(speculate.scope_frozen),
            ),
            (
                "speculatePlanDigestSigned".to_owned(),
                RestrictedExpression::new_bool(speculate.plan_digest_signed),
            ),
            (
                "speculateProjectedCloudSpendMicroUsd".to_owned(),
                RestrictedExpression::new_long(speculate.projected_cloud_spend_micro_usd),
            ),
            (
                "speculateCapCloudSpendMicroUsd".to_owned(),
                RestrictedExpression::new_long(speculate.cap_cloud_spend_micro_usd),
            ),
            (
                "checkerOp".to_owned(),
                RestrictedExpression::new_string(checker.op.clone()),
            ),
            (
                "checkerHasApprovalReceipt".to_owned(),
                RestrictedExpression::new_bool(checker.has_approval_receipt),
            ),
            (
                "checkerSourceTrustRank".to_owned(),
                RestrictedExpression::new_long(checker.source_trust_rank),
            ),
            (
                "checkerSessionTainted".to_owned(),
                RestrictedExpression::new_bool(checker.session_tainted),
            ),
            (
                "checkerHasLivenessReceipt".to_owned(),
                RestrictedExpression::new_bool(checker.has_liveness_receipt),
            ),
            (
                "envelopeRevoked".to_owned(),
                RestrictedExpression::new_bool(envelope.revoked),
            ),
            (
                "envelopeExpired".to_owned(),
                RestrictedExpression::new_bool(envelope.expired),
            ),
            (
                "envelopeBudgetExhausted".to_owned(),
                RestrictedExpression::new_bool(envelope.budget_exhausted),
            ),
            (
                "envelopeScopeFrozen".to_owned(),
                RestrictedExpression::new_bool(envelope.scope_frozen),
            ),
            (
                "envelopeOverlayTightenOnly".to_owned(),
                RestrictedExpression::new_bool(envelope.overlay_tighten_only),
            ),
            (
                "envelopeCustomOverlay".to_owned(),
                RestrictedExpression::new_bool(envelope.custom_overlay),
            ),
            (
                "envelopeHasRatifyReceipt".to_owned(),
                RestrictedExpression::new_bool(envelope.has_ratify_receipt),
            ),
            (
                "envelopeTargetAction".to_owned(),
                RestrictedExpression::new_string(envelope.target_action.clone()),
            ),
            (
                "envelopeA2aNextState".to_owned(),
                RestrictedExpression::new_string(envelope.a2a_next_state.clone()),
            ),
            (
                "evolutionSourceMinTrustRank".to_owned(),
                RestrictedExpression::new_long(evolution.source_min_trust_rank),
            ),
            (
                "evolutionCanaryPass".to_owned(),
                RestrictedExpression::new_bool(evolution.canary_pass),
            ),
            (
                "evolutionEvalPass3DeltaBp".to_owned(),
                RestrictedExpression::new_long(evolution.eval_pass3_delta_bp),
            ),
            (
                "evolutionHasDeclassReceipt".to_owned(),
                RestrictedExpression::new_bool(evolution.has_declass_receipt),
            ),
            (
                "evolutionRankerEmitsVerified".to_owned(),
                RestrictedExpression::new_bool(evolution.ranker_emits_verified),
            ),
            (
                "evolutionRankerReadsHoldout".to_owned(),
                RestrictedExpression::new_bool(evolution.ranker_reads_holdout),
            ),
            (
                "evolutionHasCedarSmtProof".to_owned(),
                RestrictedExpression::new_bool(evolution.has_cedar_smt_proof),
            ),
            (
                "evolutionZone01HashMatch".to_owned(),
                RestrictedExpression::new_bool(evolution.zone01_hash_match),
            ),
            (
                "evolutionScopeFrozen".to_owned(),
                RestrictedExpression::new_bool(evolution.scope_frozen),
            ),
            (
                "groundingSameWorkspace".to_owned(),
                RestrictedExpression::new_bool(grounding.same_workspace),
            ),
            (
                "groundingConditionKind".to_owned(),
                RestrictedExpression::new_string(grounding.condition_kind.clone()),
            ),
            (
                "groundingRestartOption".to_owned(),
                RestrictedExpression::new_string(grounding.restart_option.clone()),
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
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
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
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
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
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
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
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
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
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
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
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar multi-profile bot isolation attributes (`design/bots.md`).
    pub fn evaluate_with_bot_profile_attrs(
        &self,
        request: &PolicyRequest,
        bot_profile: &BotProfilePolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            bot_profile,
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar multi-principal team Space attributes (`ADR-0036`).
    pub fn evaluate_with_space_attrs(
        &self,
        request: &PolicyRequest,
        space: &SpacePolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            space,
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar split-tier browser takeover attributes (`ADR-0037`).
    pub fn evaluate_with_browser_takeover_attrs(
        &self,
        request: &PolicyRequest,
        browser: &BrowserTakeoverPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            browser,
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar proof-carrying review attributes (`RFC-A`).
    pub fn evaluate_with_review_attrs(
        &self,
        request: &PolicyRequest,
        review: &ReviewPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            review,
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar cross-repo contract attributes (`RFC-B`).
    pub fn evaluate_with_contract_attrs(
        &self,
        request: &PolicyRequest,
        contract: &ContractPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            contract,
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar incident reproducer attributes (`RFC-C1`).
    pub fn evaluate_with_repro_attrs(
        &self,
        request: &PolicyRequest,
        repro: &ReproPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            repro,
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar HAVO and taste-prior attributes (`RFC-H1`).
    pub fn evaluate_with_havo_attrs(
        &self,
        request: &PolicyRequest,
        havo: &HavoPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            havo,
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with daemon-parsed `Srx::DeepLink` attributes (`0x00F5`).
    pub fn evaluate_with_deep_link_attrs(
        &self,
        request: &PolicyRequest,
        deep_link: &DeepLinkEntityAttrs,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            Some(deep_link),
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with OS release updater attributes (`ADR-0043`).
    pub fn evaluate_with_update_release(
        &self,
        request: &PolicyRequest,
        update_release: &UpdateReleasePolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            Some(update_release),
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with task environment attributes (`ADR-0044`).
    pub fn evaluate_start_task_environment(
        &self,
        request: &PolicyRequest,
        task_env: &TaskEnvPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            task_env,
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with signed scheduled grant attributes (`ADR-0046`).
    pub fn evaluate_with_scheduled_grant_attrs(
        &self,
        request: &PolicyRequest,
        scheduled_grant: &ScheduledGrantPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            scheduled_grant,
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar stateful runtime twin attributes (`RFC-C2`).
    pub fn evaluate_with_twin_attrs(
        &self,
        request: &PolicyRequest,
        twin: &TwinPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            twin,
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar speculative pre-build attributes (`RFC-H1B`).
    pub fn evaluate_with_speculate_attrs(
        &self,
        request: &PolicyRequest,
        speculate: &SpeculatePolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            speculate,
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar `Lane 1` checker lifecycle attributes (`RFC-H1C`).
    pub fn evaluate_with_checker_attrs(
        &self,
        request: &PolicyRequest,
        checker: &CheckerPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        if !matches!(
            checker.op.as_str(),
            "Promote" | "Quarantine" | "Restore" | "Retire"
        ) {
            return Err(PolicyError::EntityParse(format!(
                "invalid checkerOp '{}'",
                checker.op
            )));
        }
        if !(0..=4).contains(&checker.source_trust_rank) {
            return Err(PolicyError::EntityParse(format!(
                "checkerSourceTrustRank {} out of range 0..=4",
                checker.source_trust_rank
            )));
        }
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            checker,
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar delegated policy envelope attributes (`RFC-H2`).
    pub fn evaluate_with_envelope_attrs(
        &self,
        request: &PolicyRequest,
        envelope: &EnvelopePolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            envelope,
            &EvolutionPolicyContext::neutral(),
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with sidecar off-box evolution and LoRA attributes (`RFC-H3`).
    pub fn evaluate_with_evolution_attrs(
        &self,
        request: &PolicyRequest,
        evolution: &EvolutionPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        if !(0..=4).contains(&evolution.source_min_trust_rank) {
            return Err(PolicyError::EntityParse(format!(
                "evolutionSourceMinTrustRank {} out of range 0..=4",
                evolution.source_min_trust_rank
            )));
        }
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            evolution,
            &GroundingPolicyContext::neutral(),
            now_ns,
        )
    }

    /// Evaluates a policy request with grounded inspection and restart attributes (`design/grounding.md`).
    pub fn evaluate_with_grounding_attrs(
        &self,
        request: &PolicyRequest,
        grounding: &GroundingPolicyContext,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        validate_grounding_context(grounding)?;
        self.evaluate_internal(
            request,
            None,
            PluginCrlState::UnboundLocal,
            false,
            AirgapEvalAttrs::default(),
            &MeshPolicyContext::default(),
            None,
            &BotProfilePolicyContext::default(),
            &SpacePolicyContext::default(),
            &BrowserTakeoverPolicyContext::default(),
            &ReviewPolicyContext::default(),
            &ContractPolicyContext::default(),
            &ReproPolicyContext::default(),
            &HavoPolicyContext::default(),
            &TwinPolicyContext::default(),
            None,
            None,
            &TaskEnvPolicyContext::default(),
            &ScheduledGrantPolicyContext::default(),
            &SpeculatePolicyContext::default(),
            &CheckerPolicyContext::neutral(),
            &EnvelopePolicyContext::neutral(),
            &EvolutionPolicyContext::neutral(),
            grounding,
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
        bot_profile: &BotProfilePolicyContext,
        space: &SpacePolicyContext,
        browser: &BrowserTakeoverPolicyContext,
        review: &ReviewPolicyContext,
        contract: &ContractPolicyContext,
        repro: &ReproPolicyContext,
        havo: &HavoPolicyContext,
        twin: &TwinPolicyContext,
        deep_link: Option<&DeepLinkEntityAttrs>,
        update_release: Option<&UpdateReleasePolicyContext>,
        task_env: &TaskEnvPolicyContext,
        scheduled_grant: &ScheduledGrantPolicyContext,
        speculate: &SpeculatePolicyContext,
        checker: &CheckerPolicyContext,
        envelope: &EnvelopePolicyContext,
        evolution: &EvolutionPolicyContext,
        grounding: &GroundingPolicyContext,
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
        let entities = self.build_entities(request, plugin_attrs, mesh, identity, deep_link)?;
        let context = self.build_context(
            request,
            declassified,
            crl_state,
            blob_is_public,
            airgap_attrs,
            mesh,
            bot_profile,
            space,
            browser,
            review,
            contract,
            repro,
            havo,
            twin,
            update_release,
            task_env,
            scheduled_grant,
            speculate,
            checker,
            envelope,
            evolution,
            grounding,
        )?;

        let cedar_req = Request::new(p_uid, a_uid, r_uid, context, Some(&self.schema))
            .map_err(|e| PolicyError::EntityParse(e.to_string()))?;

        // One snapshot per evaluation: a concurrent reload never mixes two policy sets.
        let active = self.snapshot();
        let response = self
            .authorizer
            .is_authorized(&cedar_req, &active.policies, &entities);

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
            let pid_str = active
                .policies
                .policy(pid)
                .and_then(|p| p.annotation("id"))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| pid.to_string());
            determining_policy_ids.push(pid_str.clone());
            if let Some(policy) = active.policies.policy(pid) {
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

        // Release gate: refuse before every permit, approval, or declassification path.
        // Cedar ids stay in the decision so that audit output keeps both reasons.
        if !release::permits_autonomy(request.context.autonomy_mode) {
            determining_policy_ids.push(release::AUTONOMY_GATE_RULE_ID.to_owned());
            determining_policy_ids.sort();
            return Ok(PolicyDecision {
                verdict: PolicyVerdict::Forbid {
                    rule_id: release::AUTONOMY_GATE_RULE_ID.to_owned(),
                },
                cedar_allow: false,
                cedar_forbid: true,
                advice_tags,
                determining_policy_ids,
                deny_reason: Some(release::AUTONOMY_LOCKED_MESSAGE.to_owned()),
            });
        }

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

    fn reload_bundle(&self, bundle_digest: [u8; 32]) -> Result<(), PolicyError> {
        // Baseline invariants stay immutable; staged bundles only add `forbid` overlays.
        let staged = self
            .staged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&bundle_digest);
        let Some(bundle) = staged else {
            self.record_audit(
                bundle_digest,
                BundleReloadOutcome::Rejected,
                0,
                self.snapshot().combined_overlay_bytes,
                Some(PolicyError::BundleNotStaged.to_string()),
            );
            return Err(PolicyError::BundleNotStaged);
        };
        self.reload_bundle_bytes(bundle.as_bytes(), bundle_digest)
            .map(|_| ())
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
        AgentMode::Orchestrator => "Orchestrator",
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

    const FORBID_WRITE: &str = r#"
forbid (
    principal,
    action == Srx::Action::"WriteFile",
    resource
) when {
    principal is Srx::Agent
};
"#;

    const PERMIT_WRITE: &str = r#"
permit (
    principal,
    action == Srx::Action::"WriteFile",
    resource
) when {
    principal is Srx::Agent
};
"#;

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    #[derive(Default)]
    struct RecordingSink {
        rows: std::sync::Mutex<Vec<PolicyBundleAudit>>,
    }

    impl PolicyAuditSink for RecordingSink {
        fn record_bundle_reload(&self, row: &PolicyBundleAudit) {
            if let Ok(mut rows) = self.rows.lock() {
                rows.push(row.clone());
            }
        }
    }

    fn write_verdict(engine: &CedarPolicyEngine) -> Result<PolicyVerdict, PolicyError> {
        Ok(engine.evaluate(&agent_request("WriteFile"), 1_000)?.verdict)
    }

    #[test]
    fn reload_bundle_rejects_wrong_digest() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;
        let wrong = sha256(b"something else");
        assert!(matches!(
            engine.reload_bundle_bytes(FORBID_WRITE.as_bytes(), wrong),
            Err(PolicyError::BundleDigestMismatch)
        ));
        // Trait path: a digest that was never staged fails closed.
        assert!(matches!(
            engine.reload_bundle(sha256(FORBID_WRITE.as_bytes())),
            Err(PolicyError::BundleNotStaged)
        ));
        assert!(matches!(write_verdict(&engine)?, PolicyVerdict::Permit));
        assert!(engine.loaded_bundle_digests().is_empty());
        let log = engine.bundle_audit_log();
        assert_eq!(log.len(), 2);
        assert!(
            log.iter()
                .all(|row| row.outcome == BundleReloadOutcome::Rejected)
        );
        Ok(())
    }

    #[test]
    fn reload_bundle_rejects_permit_overlay() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;
        let digest = engine.stage_bundle(PERMIT_WRITE.as_bytes())?;
        assert_eq!(digest, sha256(PERMIT_WRITE.as_bytes()));
        assert!(matches!(
            engine.reload_bundle(digest),
            Err(PolicyError::SchemaValidation(_))
        ));
        let mixed = format!("{FORBID_WRITE}\n{PERMIT_WRITE}");
        assert!(matches!(
            engine.reload_bundle_bytes(mixed.as_bytes(), sha256(mixed.as_bytes())),
            Err(PolicyError::SchemaValidation(_))
        ));
        assert!(matches!(write_verdict(&engine)?, PolicyVerdict::Permit));
        assert!(engine.loaded_bundle_digests().is_empty());
        Ok(())
    }

    #[test]
    fn reload_bundle_rejects_unparsable_and_oversized_bundles() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;
        let garbage = b"forbid ( this is not cedar";
        assert!(
            engine
                .reload_bundle_bytes(garbage, sha256(garbage))
                .is_err()
        );
        let invalid_utf8 = [0xff_u8, 0xfe, 0xfd];
        assert!(
            engine
                .reload_bundle_bytes(&invalid_utf8, sha256(&invalid_utf8))
                .is_err()
        );
        let huge = format!("{FORBID_WRITE}//{}", "x".repeat(MAX_COMBINED_OVERLAY_BYTES));
        assert!(matches!(
            engine.reload_bundle_bytes(huge.as_bytes(), sha256(huge.as_bytes())),
            Err(PolicyError::SchemaValidation(_))
        ));
        assert!(engine.stage_bundle(huge.as_bytes()).is_err());
        assert!(matches!(write_verdict(&engine)?, PolicyVerdict::Permit));
        Ok(())
    }

    #[test]
    fn reload_bundle_combined_budget_counts_existing_overlays() -> Result<(), PolicyError> {
        // Two overlays, each under `MAX_CEDAR_POLICY_SOURCE_BYTES`, fill the combined budget.
        let half = MAX_COMBINED_OVERLAY_BYTES / 2 - 32;
        let filler = |tag: &str| {
            let head = FORBID_WRITE.replace("WriteFile", tag);
            format!("{head}//{}", "y".repeat(half - head.len() - 2))
        };
        let engine = CedarPolicyEngine::with_forbid_overlays(
            [0u8; 32],
            &[filler("WriteFile"), filler("ReadFile")],
        )?;
        let read_forbid = format!("{FORBID_WRITE}// distinct digest\n");
        assert!(matches!(
            engine.reload_bundle_bytes(read_forbid.as_bytes(), sha256(read_forbid.as_bytes())),
            Err(PolicyError::SchemaValidation(_))
        ));
        Ok(())
    }

    #[test]
    fn reload_bundle_valid_forbid_changes_decisions_and_writes_audit_row() -> Result<(), PolicyError>
    {
        let sink = std::sync::Arc::new(RecordingSink::default());
        let engine = CedarPolicyEngine::new([0u8; 32])?.with_audit_sink(sink.clone());
        assert!(matches!(write_verdict(&engine)?, PolicyVerdict::Permit));

        let digest = engine.stage_bundle(FORBID_WRITE.as_bytes())?;
        engine.reload_bundle(digest)?;

        assert!(matches!(
            write_verdict(&engine)?,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            engine.evaluate(&agent_request("ReadFile"), 1_000)?.verdict,
            PolicyVerdict::Permit
        ));
        assert_eq!(engine.loaded_bundle_digests(), vec![digest]);

        let log = engine.bundle_audit_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].bundle_digest, digest);
        assert_eq!(log[0].outcome, BundleReloadOutcome::Applied);
        assert_eq!(log[0].forbid_statements, 1);
        assert_eq!(log[0].combined_overlay_bytes, FORBID_WRITE.len() as u64);
        let sunk = sink.rows.lock().map(|r| r.clone()).unwrap_or_default();
        assert_eq!(sunk, log);

        // A repeated reload is idempotent and never loosens the active set.
        let again = engine.reload_bundle_bytes(FORBID_WRITE.as_bytes(), digest)?;
        assert_eq!(again.outcome, BundleReloadOutcome::AlreadyLoaded);
        assert_eq!(engine.loaded_bundle_digests(), vec![digest]);
        assert!(matches!(
            write_verdict(&engine)?,
            PolicyVerdict::Forbid { .. }
        ));

        // A later rejected bundle keeps the earlier tightening in force.
        assert!(
            engine
                .reload_bundle_bytes(PERMIT_WRITE.as_bytes(), sha256(PERMIT_WRITE.as_bytes()))
                .is_err()
        );
        assert!(matches!(
            write_verdict(&engine)?,
            PolicyVerdict::Forbid { .. }
        ));
        Ok(())
    }

    #[test]
    fn reload_bundle_is_atomic_under_concurrent_evaluation() -> Result<(), PolicyError> {
        let engine = std::sync::Arc::new(CedarPolicyEngine::new([0u8; 32])?);
        let digest = sha256(FORBID_WRITE.as_bytes());
        let reader = {
            let engine = std::sync::Arc::clone(&engine);
            std::thread::spawn(move || {
                let mut saw_forbid = false;
                for _ in 0..200 {
                    match write_verdict(&engine) {
                        Ok(PolicyVerdict::Forbid { .. }) => saw_forbid = true,
                        Ok(PolicyVerdict::Permit) => {
                            // Tighten-only: once forbidden, never permitted again.
                            if saw_forbid {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                }
                true
            })
        };
        engine.reload_bundle_bytes(FORBID_WRITE.as_bytes(), digest)?;
        assert!(reader.join().unwrap_or(false));
        assert!(matches!(
            write_verdict(&engine)?,
            PolicyVerdict::Forbid { .. }
        ));
        Ok(())
    }

    #[test]
    fn reload_bundle_rejects_bidi_and_control_chars_in_forbid_overlay() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;
        for bad in [
            format!("{FORBID_WRITE}// \u{202e}hidden\n"),
            format!("{FORBID_WRITE}// null\0byte\n"),
        ] {
            let res = engine.reload_bundle_bytes(bad.as_bytes(), sha256(bad.as_bytes()));
            assert!(matches!(res, Err(PolicyError::SchemaValidation(_))));
        }
        assert!(matches!(write_verdict(&engine)?, PolicyVerdict::Permit));
        Ok(())
    }

    #[test]
    fn loaded_bundle_digests_survives_audit_log_eviction() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;
        let digest = sha256(FORBID_WRITE.as_bytes());
        engine.reload_bundle_bytes(FORBID_WRITE.as_bytes(), digest)?;
        for i in 0..(MAX_BUNDLE_AUDIT_ROWS + 5) {
            let bad = format!("{PERMIT_WRITE}// {i}\n");
            assert!(
                engine
                    .reload_bundle_bytes(bad.as_bytes(), sha256(bad.as_bytes()))
                    .is_err()
            );
        }
        assert_eq!(engine.bundle_audit_log().len(), MAX_BUNDLE_AUDIT_ROWS);
        assert!(
            engine
                .bundle_audit_log()
                .iter()
                .all(|row| row.outcome == BundleReloadOutcome::Rejected)
        );
        assert_eq!(engine.loaded_bundle_digests(), vec![digest]);
        Ok(())
    }

    #[test]
    fn reload_bundle_enforces_active_overlay_count_cap() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0u8; 32])?;
        for i in 0..MAX_ACTIVE_OVERLAYS {
            let bundle = format!("{FORBID_WRITE}// cap-{i}\n");
            engine.reload_bundle_bytes(bundle.as_bytes(), sha256(bundle.as_bytes()))?;
        }
        let extra = format!("{FORBID_WRITE}// cap-overflow\n");
        let res = engine.reload_bundle_bytes(extra.as_bytes(), sha256(extra.as_bytes()));
        assert!(matches!(res, Err(PolicyError::SchemaValidation(_))));
        assert_eq!(engine.loaded_bundle_digests().len(), MAX_ACTIVE_OVERLAYS);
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

    #[test]
    fn deep_link_invariants_enforce_strict_fail_closed_rules() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0x55u8; 32])?;
        let base_req = |principal_type: &str, egress: EgressTier, voice: bool| PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: if principal_type == "User" {
                "operator".to_owned()
            } else {
                "sess-1".to_owned()
            },
            action: "InvokeDeepLink".to_owned(),
            resource_type: "DeepLink".to_owned(),
            resource_id: "dl-1".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: egress,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::UntrustedExternal,
                action_risk: ActionRisk::ExternalMutation,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: voice,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::DesktopGui,
                peer_role: "Member".to_owned(),
                peer_verified: false,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let attrs = |verb: &str, mode: &str, source: &str, receipt: bool| DeepLinkEntityAttrs {
            scheme: "srx".to_owned(),
            verb: verb.to_owned(),
            mode: mode.to_owned(),
            source: source.to_owned(),
            host: "localhost".to_owned(),
            has_approval_receipt: receipt,
        };

        // Valid User open/stage pass.
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::AirgapLocal, false),
                    &attrs("open-workspace", "open", "OsHandler", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Permit
        ));
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::AirgapLocal, false),
                    &attrs("stage", "stage", "DesktopUi", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Permit
        ));
        // Non-User denied (inv-17a).
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("Agent", EgressTier::InternetRelay, false),
                    &attrs("open-workspace", "open", "DesktopUi", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        // Unknown mode denied (inv-17b).
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, false),
                    &attrs("run", "run", "OsHandler", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        // TerminalOsc8 Stage and Confirm denied (inv-17c), Open allowed.
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, false),
                    &attrs("stage", "stage", "TerminalOsc8", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, false),
                    &attrs("thread", "confirm", "TerminalOsc8", true),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::AirgapLocal, false),
                    &attrs("open-session", "open", "TerminalOsc8", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Permit
        ));
        // Confirm without approval receipt denied (inv-17d), with receipt allowed.
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, false),
                    &attrs("thread", "confirm", "OsHandler", false),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, false),
                    &attrs("thread", "confirm", "OsHandler", true),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Permit
        ));
        // thread under AirgapLocal denied (inv-17e).
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::AirgapLocal, false),
                    &attrs("thread", "confirm", "OsHandler", true),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        // Voice-only denied (inv-4).
        assert!(matches!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, true),
                    &attrs("thread", "confirm", "OsHandler", true),
                    1_000,
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        // Invalid source fails closed at entity construction.
        assert!(
            engine
                .evaluate_with_deep_link_attrs(
                    &base_req("User", EgressTier::InternetRelay, false),
                    &attrs("open-workspace", "open", "Unknown", false),
                    1_000,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn update_release_policy_and_mirror_origin_guards() -> Result<(), PolicyError> {
        let engine = CedarPolicyEngine::new([0x77u8; 32])?;
        let mk_req = |principal_type: &str, egress: EgressTier| PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: "operator".to_owned(),
            action: "UpdateRelease".to_owned(),
            resource_type: "Repo".to_owned(),
            resource_id: "sharbh".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: egress,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                source_trust_rank: TrustRank::OperatorSigned,
                action_risk: ActionRisk::ExternalMutation,
                target_is_pinned_llm_provider: false,
                has_verified_tier3_override: false,
                human_approved: true,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                declassification: None,
                expected_source_digest: None,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::DesktopGui,
                peer_role: "Member".to_owned(),
                peer_verified: false,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
            },
        };
        let online_ok = UpdateReleasePolicyContext {
            below_min_semver: false,
            update_channel: "stable".to_owned(),
            update_mirror_origin: "https://github.com/Tantrh/sharbh/releases/download/".to_owned(),
            update_from_dir: false,
            update_cohort: "default".to_owned(),
            update_rollout_held: false,
            update_pqc_verified: false,
            update_pqc_required: false,
        };
        assert!(matches!(
            engine
                .evaluate_with_update_release(
                    &mk_req("Agent", EgressTier::InternetRelay),
                    &online_ok,
                    1_000
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            engine
                .evaluate_with_update_release(
                    &mk_req("User", EgressTier::AirgapLocal),
                    &online_ok,
                    1_000
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        assert!(matches!(
            engine
                .evaluate_with_update_release(
                    &mk_req("User", EgressTier::InternetRelay),
                    &online_ok,
                    1_000
                )?
                .verdict,
            PolicyVerdict::Permit
        ));
        let below_floor = UpdateReleasePolicyContext {
            below_min_semver: true,
            ..online_ok.clone()
        };
        assert!(matches!(
            engine
                .evaluate_with_update_release(
                    &mk_req("User", EgressTier::InternetRelay),
                    &below_floor,
                    1_000
                )?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
        let offline_ok = UpdateReleasePolicyContext {
            update_from_dir: true,
            ..online_ok
        };
        assert!(matches!(
            engine
                .evaluate_with_update_release(
                    &mk_req("User", EgressTier::AirgapLocal),
                    &offline_ok,
                    1_000
                )?
                .verdict,
            PolicyVerdict::Permit
        ));
        let rollout_held = UpdateReleasePolicyContext {
            update_rollout_held: true,
            ..offline_ok
        };
        assert!(matches!(
            engine
                .evaluate_with_update_release(
                    &mk_req("User", EgressTier::AirgapLocal),
                    &rollout_held,
                    1_000
                )?
                .verdict,
            PolicyVerdict::Forbid { ref rule_id, .. }
                if rule_id == "inv-update-4-forbid-rollout-held"
        ));
        assert!(match_approved_mirror_origin(
            "https://mirror.corp.example/sharbh/v0.2.0/app.tar.gz",
            "https://mirror.corp.example/sharbh"
        )?);
        assert!(match_approved_mirror_origin(
            "https://mirror.corp.example:443/sharbh/v0.2.0/app.tar.gz",
            "https://mirror.corp.example/sharbh/"
        )?);
        assert!(!match_approved_mirror_origin(
            "https://mirror.corp.example.evil.com/sharbh/app.tar.gz",
            "https://mirror.corp.example/sharbh"
        )?);
        assert!(!match_approved_mirror_origin(
            "https://mirror.corp.example/sharbh-evil/app.tar.gz",
            "https://mirror.corp.example/sharbh"
        )?);
        assert!(
            match_approved_mirror_origin(
                "https://user@mirror.corp.example/sharbh/app.tar.gz",
                "https://mirror.corp.example/sharbh"
            )
            .is_err()
        );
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
