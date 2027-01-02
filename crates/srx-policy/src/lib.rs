#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `Cedar` policy engine, receipt verification, protected-path guards, and `K-INV-12` secret matcher.

pub mod context_ir;
mod engine;
pub mod gate;
pub mod gateway;
pub mod hub;
pub mod json_guard;
pub mod local_rules;
mod paths;
pub mod quorum;
pub mod relay;
pub mod release;
pub mod report;
pub mod roam;
pub mod scrub;
mod secrets;
pub mod ship;
pub mod sigstore;
pub mod stream_scrub;

pub use srx_proto::{is_bidi_override, is_invisible_format};

// Canonical shared contracts re-exported from srx-proto (see specs/proto.md).
pub use srx_proto::PluginCrlState;
pub use srx_proto::{
    ActionRisk, AgentMode, AirgapExportReceipt, AutonomyMode, ChangeId, ConfigLayer, ContentDigest,
    DeclassificationReceipt, EgressTier, ExportScanClass, HostRadioAdvisory, IdempotencyKey,
    IpEgress, ProximityPosture, QuarantineLane, ReportBoundsError, ReportDraft, ReportKind,
    ReportReceipt, ReportSymptomKind, ReportValidationResult, SandboxTier, SessionId,
    SessionTierOverride, Sha256Digest, SurfaceKind, TrustRank,
};

pub use context_ir::{
    CONTEXT_IR_DEFAULT_MAX_TOKENS, CONTEXT_IR_HARD_MAX_TOKENS, CONTEXT_IR_SCHEMA_VER,
    approx_ir_tokens, compile_context_ir_packet, dedup_preserve_order,
    strip_provider_reasoning_blocks,
};
pub use engine::{
    AirgapEvalAttrs, BotProfilePolicyContext, BrowserTakeoverPolicyContext, BundleReloadOutcome,
    CEDAR_BASELINE_POLICIES_SRC, CEDAR_SCHEMA_SRC, CedarPolicyEngine, CheckerPolicyContext,
    ContractPolicyContext, DeepLinkEntityAttrs, EnvelopePolicyContext, EvolutionPolicyContext,
    GroundingPolicyContext, HavoPolicyContext, IdentityPolicyContext, MAX_BUNDLE_AUDIT_ROWS, MAX_CEDAR_POLICY_SOURCE_BYTES,
    MAX_COMBINED_OVERLAY_BYTES, MAX_STAGED_BUNDLES, MeshPolicyContext, ParsedCedarPolicyMeta,
    PluginEntityAttrs, PolicyAuditSink, PolicyBundleAudit, PolicyContext, PolicyDecision,
    PolicyEngine, PolicyError, PolicyRequest, PolicyVerdict, ReproPolicyContext,
    ReviewPolicyContext, ScheduledGrantPolicyContext, SpacePolicyContext, SpeculatePolicyContext,
    TaskEnvPolicyContext, TwinPolicyContext, UpdateReleasePolicyContext,
    canonical_declassification_bytes, inspect_cedar_policies, match_approved_mirror_origin,
    verify_declassification_receipt, verify_session_tier_override,
};
pub use gate::{
    AgentPolicyGate, AgentToolPolicyInput, ExpectedWebviewApproval, LiveEmbedKind,
    LiveEmbedRequest, LiveEmbedVerdict, MAX_ACTIVE_LIVE_EMBEDS, MAX_WEBVIEW_APPROVAL_NONCES,
    MAX_WEBVIEW_APPROVAL_TTL_NS, PTC_READ_ONLY_TOOLS, WEBVIEW_ACTION_DIGEST_DOMAIN,
    WEBVIEW_ACTION_DIGEST_V2_DOMAIN, WEBVIEW_APPROVAL_RECEIPT_DOMAIN, WebviewApprovalError,
    WebviewApprovalReceipt, classify_agent_tool, ed25519_verifying_key_from_seed,
    evaluate_live_embed_policy, is_ptc_readonly_tool, sign_webview_approval_receipt_from_seed,
    verify_webview_approval_receipt, webview_action_digest, webview_action_digest_v2,
    webview_approval_signing_bytes, webview_origin_sha256,
};
pub use gateway::{
    GatewayAttestationError, MAX_ROUTE_ATTESTATION_HEADER_BYTES, encode_route_attestation_header,
    evaluate_pack_job_admission, format_attestation_ext_jcs, route_attestation_signing_bytes,
    sign_route_attestation, verify_route_attestation_header,
};
pub use hub::{
    CLI_CATALOG_ARTIFACT_CLASS_ID, DEFAULT_RELEASE_TUF_ROOT_JSON, DEFAULT_RELEASE_TUF_ROOT_V2_JSON,
    DEFAULT_TRINITY_TUF_ROOT_JSON, HubSnapshotSigningKeys, HubSnapshotVersions, HubTrustError,
    HubVerifyOptions, RELEASE_ARTIFACT_CLASS_ID, RELEASE_MAX_CLOCK_SKEW_SECS,
    RELEASE_ROOT_MAX_TTL_SECS, RELEASE_SNAPSHOT_MAX_TTL_SECS, RELEASE_TARGETS_MAX_TTL_SECS,
    RELEASE_TIMESTAMP_MAX_TTL_SECS, ROLLOUT_BUCKET_DOMAIN, ReleasePqcBudget, ReleasePqcPolicy,
    ReleasePqcSigner, ReleasePqcVerifier, ReleaseVerifyMode, ReleaseVerifyOptions,
    RolloutEligibility, VerifiedHubSnapshot, VerifiedManifestEntry, VerifiedReleaseBundle,
    attach_pqc_envelope_to_release_bundle, authorize_user_pinned_weight, build_signed_hub_snapshot,
    build_signed_release_trust_bundle, cli_catalog_artifact_class, compute_rollout_bucket,
    decode_base64_bounded, default_release_tuf_root, default_release_tuf_root_v2,
    default_trinity_tuf_root, dsse_pae, ed25519_pubkey_sha256_hex, encode_base64,
    evaluate_rollout_cohorts, is_allowed_hub_spdx, is_valid_cohort_name, mirror_locator,
    release_artifact_class, sha256_hex_lower, sha256_hex_lower_reader, sign_dsse_envelope,
    sign_dsse_envelope_from_seed, validate_standalone_wasi_capability_proof,
    validate_wasi_capability_proof, verify_cli_catalog_bundle, verify_dsse_threshold,
    verify_release_trust_bundle, verify_release_trust_bundle_with_pqc, verify_single_dsse_ed25519,
    verify_static_hub_snapshot, verify_wasi_plugin_capability_proof,
};
pub use json_guard::{
    MAX_JSON_DEPTH, UnicodeScanMode, has_forbidden_unicode, parse_json_no_duplicate_keys,
};
pub use local_rules::{
    LocalRuleError, MAX_DETECTOR_ID_BYTES, MAX_LOCAL_RULE_ID_BYTES, MAX_LOCAL_RULE_PATTERN_BYTES,
    TwoHalvesLivenessReceipt, is_local_rule_storage_isolated, promote_local_rule_two_halves,
    promote_local_rule_with_receipt, quarantine_local_rule, validate_local_rule_draft,
    validate_two_halves_receipt,
};
pub use paths::{
    ActorPrincipal, FileMeta, PathCheckFs, PathPolicyError, TRANSIENT_GIT_RELPATH_ALLOWLIST,
    is_allowlisted_transient_git_relpath, is_blob_pointer_path, is_bootstrap_protected_path,
    is_protected_path, is_protected_write_path, is_review_protected_path, is_safe_vault_rel_path,
    is_sensitive_search_path, validate_linked_worktree_gitfile,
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
pub use roam::{
    RoamPolicyError, check_roam_a2a_dispatch, check_roam_elevation,
    enforce_roam_plugin_dependencies, is_roam_host_allowed, resolve_roam_plugin_discovery,
    roam_role_allows_tick, sanitize_roam_handoff, scrub_roam_text, validate_public_host_entry,
    validate_roam_plugin_manifest, validate_roam_plugin_name,
};
pub use scrub::{REDACTED_MARKER, scrub_text_value, strip_control_and_bidi};
pub use secrets::{
    BrokerSecretRef, BrokerSecretRefError, LinearSecretMatcher, MAX_BROKER_REF_BYTES,
    PolicySecretBytes, ScrubStatus, SecretMatchHit, SecretMatcher, parse_broker_secret_ref,
    redact_json_leaves_in_place, redact_json_value, redact_json_with,
};
pub use sigstore::{
    MAX_SIGSTORE_BUNDLE_BYTES, MAX_SIGSTORE_PROOF_HASHES, OFFLINE_SIGSTORE_SCHEMA_VERSION,
    OfflineSigstoreBundle, OfflineSigstoreTrustedRoot, REKOR_CHECKPOINT_DOMAIN,
    RekorInclusionProof, SIGSTORE_ARTIFACT_DOMAIN, SigstoreError, TrustedSignerIdentity,
    VerifiedSigstoreBundle, build_rfc6962_inclusion_proof, canonical_rekor_log_entry_jcs,
    compute_rfc6962_leaf_hash, compute_rfc6962_node_hash, compute_rfc6962_tree_root,
    ed25519_public_key_hex, rekor_checkpoint_signing_bytes, sign_offline_sigstore_bundle,
    sigstore_artifact_signing_bytes, verify_offline_sigstore_bundle,
    verify_rfc6962_inclusion_proof,
};
pub use stream_scrub::{StreamingSecretScrubber, StreamingTokenRedactor};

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
