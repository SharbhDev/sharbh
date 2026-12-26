#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `Cedar` policy engine, receipt verification, protected-path guards, and `K-INV-12` secret matcher.

mod engine;
pub mod gate;
pub mod gateway;
pub mod hub;
mod paths;
pub mod quorum;
pub mod relay;
mod report;
mod secrets;
pub mod sigstore;

pub const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

// Canonical shared contracts re-exported from srx-proto (see specs/proto.md).
pub use srx_proto::PluginCrlState;
pub use srx_proto::{
    ActionRisk, AgentMode, AirgapExportReceipt, AutonomyMode, ChangeId, ConfigLayer, ContentDigest,
    DeclassificationReceipt, EgressTier, ExportScanClass, HostRadioAdvisory, IdempotencyKey,
    IpEgress, ProximityPosture, QuarantineLane, ReportBoundsError, ReportDraft, ReportKind,
    ReportReceipt, ReportSymptomKind, ReportValidationResult, SandboxTier, SessionId,
    SessionTierOverride, Sha256Digest, SurfaceKind, TrustRank,
};

pub use engine::{
    AirgapEvalAttrs, CEDAR_BASELINE_POLICIES_SRC, CEDAR_SCHEMA_SRC, CedarPolicyEngine,
    IdentityPolicyContext, MAX_CEDAR_POLICY_SOURCE_BYTES, MAX_COMBINED_OVERLAY_BYTES,
    MeshPolicyContext, ParsedCedarPolicyMeta, PluginEntityAttrs, PolicyContext, PolicyDecision,
    PolicyEngine, PolicyError, PolicyRequest, PolicyVerdict, inspect_cedar_policies,
    verify_declassification_receipt, verify_session_tier_override,
};
pub use gate::{
    AgentPolicyGate, AgentToolPolicyInput, LiveEmbedKind, LiveEmbedRequest, LiveEmbedVerdict,
    MAX_ACTIVE_LIVE_EMBEDS, PTC_READ_ONLY_TOOLS, classify_agent_tool, evaluate_live_embed_policy,
    is_ptc_readonly_tool,
};
pub use gateway::{
    GatewayAttestationError, MAX_ROUTE_ATTESTATION_HEADER_BYTES, encode_route_attestation_header,
    evaluate_pack_job_admission, format_attestation_ext_jcs, route_attestation_signing_bytes,
    sign_route_attestation, verify_route_attestation_header,
};
pub use hub::{
    HubSnapshotSigningKeys, HubSnapshotVersions, HubTrustError, HubVerifyOptions,
    VerifiedHubSnapshot, VerifiedManifestEntry, authorize_user_pinned_weight,
    build_signed_hub_snapshot, decode_base64_bounded, dsse_pae, encode_base64, is_allowed_hub_spdx,
    mirror_locator, sha256_hex_lower, sha256_hex_lower_reader, sign_dsse_envelope,
    sign_dsse_envelope_from_seed, validate_wasi_capability_proof, verify_dsse_threshold,
    verify_single_dsse_ed25519, verify_static_hub_snapshot, verify_wasi_plugin_capability_proof,
};
pub use paths::{
    ActorPrincipal, FileMeta, PathCheckFs, PathPolicyError, TRANSIENT_GIT_RELPATH_ALLOWLIST,
    is_allowlisted_transient_git_relpath, is_blob_pointer_path, is_protected_path,
    is_protected_write_path, is_safe_vault_rel_path, is_sensitive_search_path,
    validate_linked_worktree_gitfile,
};
pub use quorum::{
    ALLOWED_FREEZE_SCOPES, MAX_ORG_MDM_V2_CEDAR_BYTES, MAX_ORG_SCOPE_BYTES, MAX_PRICING_OVERRIDES,
    MAX_PRICING_RATE_CARD_TTL_NS, MAX_PRICING_RATE_MICRO_USD_PER_MTOK, MAX_SPEND_LEASE_TTL_NS,
    ORG_FREEZE_CLEAR_V1_DOMAIN, ORG_FREEZE_V1_DOMAIN, ORG_MDM_V2_DOMAIN, ORG_QUORUM_COOLDOWN_NS,
    ORG_QUORUM_V1_DOMAIN, OrgLeaseGraceMode, OrgLeaseState, OrgQuorumError,
    OrgQuorumRotationOutcome, OrgQuorumTrustRoot, PRICING_RATE_CARD_V1_DOMAIN,
    SPEND_LEASE_CLOCK_SKEW_NS, SPEND_LEASE_V1_DOMAIN, evaluate_org_lease,
    org_freeze_clear_v1_signing_bytes, org_freeze_v1_signing_bytes, org_mdm_v2_signing_bytes,
    org_quorum_rotate_v1_signing_bytes, pricing_rate_card_v1_sha256_hex,
    pricing_rate_card_v1_signing_bytes, sign_org_freeze_clear_v1, sign_org_freeze_v1,
    sign_org_mdm_v2, sign_org_quorum_rotate_v1, sign_pricing_rate_card_v1, sign_spend_lease_v1,
    spend_lease_v1_signing_bytes, validate_org_quorum_trust_root,
    validate_pricing_rate_card_v1_fields, verify_org_freeze_clear_v1, verify_org_freeze_v1,
    verify_org_mdm_v2, verify_org_quorum_rotate_v1, verify_pricing_rate_card_v1,
    verify_spend_lease_v1,
};
pub use relay::{
    RelayAuthorityError, ValidatedRelayUrl, is_forbidden_relay_ip, validate_relay_authority,
};
pub use report::{ReportPolicyError, authorize_report_submission, validate_report_draft};
pub use secrets::{
    LinearSecretMatcher, PolicySecretBytes, ScrubStatus, SecretMatcher,
    redact_json_leaves_in_place, redact_json_value, redact_json_with,
};
pub use sigstore::{
    MAX_SIGSTORE_BUNDLE_BYTES, MAX_SIGSTORE_PROOF_HASHES, OFFLINE_SIGSTORE_SCHEMA_VERSION,
    OfflineSigstoreBundle, OfflineSigstoreTrustedRoot, REKOR_CHECKPOINT_DOMAIN,
    RekorInclusionProof, SIGSTORE_ARTIFACT_DOMAIN, SigstoreError, TrustedSignerIdentity,
    VerifiedSigstoreBundle, build_rfc6962_inclusion_proof, canonical_rekor_log_entry_jcs,
    compute_rfc6962_leaf_hash, compute_rfc6962_node_hash, compute_rfc6962_tree_root,
    rekor_checkpoint_signing_bytes, sign_offline_sigstore_bundle, sigstore_artifact_signing_bytes,
    verify_offline_sigstore_bundle, verify_rfc6962_inclusion_proof,
};

#[cfg(test)]
mod tests {
    use super::is_invisible_format;

    #[test]
    fn invisible_format_blocks_separators_hangul_filler_and_tags() {
        for ch in ['\u{3164}', '\u{2028}', '\u{2029}', '\u{E0001}'] {
            assert!(
                is_invisible_format(ch),
                "expected invisible format: U+{:04X}",
                ch as u32
            );
        }
        for ch in ['a', ' '] {
            assert!(
                !is_invisible_format(ch),
                "expected visible char: U+{:04X}",
                ch as u32
            );
        }
    }
}
