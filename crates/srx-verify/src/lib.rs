#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust risk-tiered verification lanes and soundness controls (`srx-verify`).

pub mod advisory;
pub mod antigaming;
pub mod bench;
pub mod cedar_smt;
pub mod dsse;
pub mod engine;
pub mod formal;
pub mod gates;
pub mod lanes;
pub mod lattice;
pub mod pqc;
pub mod quality;
pub mod replay;
pub mod sarif;
pub mod sbom;
pub mod types;

pub use advisory::{
    AdvisoryCache, AdvisoryCacheKey, AdvisoryRecord, AdvisoryScanOutcome, AdvisoryStore,
    CallGraphEvidence, MAX_ADVISORY_CACHE_ENTRIES, ReachabilityGap, ReachabilityState,
    ReachabilityVerdict, evaluate_sca_reachability,
};
pub use antigaming::{
    AntiGamingFinding, AntiGamingReport, AntiGamingRule, QUICK_CHECK_MAX_MS, QuickCheckPlan,
    QuickCheckTier, detect_quick_check_plan, scan_patch_antigaming,
};
pub use bench::{
    ADEBENCH_MAX_ABSTENTION_PTS, ADEBENCH_MAX_DOOR_PTS, ADEBENCH_MAX_TIME_PTS,
    ADEBENCH_MAX_TOTAL_PTS, ADEBENCH_MAX_UPDATES_PTS, ADEMARK_MAX_COLD_START_MS,
    ADEMARK_MAX_HELLO_TAX_TOKENS, ADEMARK_MAX_SRXD_IDLE_RSS_MIB, ADEMARK_MAX_STUB_TOKENS,
    ADEMARK_MAX_TUI_IDLE_RSS_MIB, ADEMARK_MAX_TYPING_LAG_P95_MS, ADEMARK_MAX_UI_IDLE_RSS_MIB,
    ALLOWED_UNSAFE_LEAF_CRATES, AdeBenchSample, AdebenchMemorySample, AdemarkBudget, AdemarkSample,
    BenchSuite, MiriBoundarySample, UnsafeSafetyAuditFinding, UnsafeSafetyAuditReport,
    audit_unsafe_leaf_safety_comments, evaluate_ade_bench, evaluate_adebench_memory,
    evaluate_ademark, evaluate_miri_boundary, extract_tree_borrows_advisories,
};
pub use cedar_smt::{
    BASELINE_ADVICE_INVARIANT_ID, BASELINE_FORBID_INVARIANT_IDS, CedarFormalProofOutcome,
    CedarSmtError, Cvc5BinaryPin, Cvc5RunnerConfig, DEFAULT_CVC5_TIMEOUT_MS, MAX_CVC5_BINARY_BYTES,
    MAX_CVC5_EXTRA_ARGS, MAX_CVC5_TIMEOUT_MS, MAX_SMT2_SCRIPT_BYTES, MAX_SOLVER_OUTPUT_BYTES,
    MIN_CVC5_TIMEOUT_MS, OrgOverlayProofOutcome, Smt2ProofArtifact, emit_cedar_invariants_smt2,
    run_cedar_invariant_witness_checks, run_cvc5_formal_proof, verify_cvc5_binary_pin,
    verify_org_forbid_overlay_smt, verify_org_mdm_v2_overlay_formal,
};
pub use dsse::{
    DsseEnvelope, DsseSignature, IN_TOTO_DSSE_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1, InTotoStatement,
    InTotoSubject, MAX_BUNDLE_JSON_BYTES, MAX_DSSE_PAYLOAD_BYTES, MAX_DSSE_SIGNATURES,
    MAX_REPLAY_NONCES, NonceReplayStore, OFFLINE_BUNDLE_SCHEMA_VERSION, OfflineProofBundle,
    ReleaseArtifactDigest, ReleaseAttestationPredicate, ReleaseInTotoStatement,
    SHARBH_RELEASE_PREDICATE_V1, SHARBH_VERIFY_PREDICATE_V1, VerificationPredicate,
    decode_base64_strict, dsse_pae, encode_base64, export_offline_proof_bundle,
    export_offline_proof_bundle_json, export_release_attestation_bundle_json,
    verify_offline_proof_bundle, verify_offline_proof_bundle_json,
    verify_release_attestation_bundle_json,
};
pub use engine::{
    MAX_VERIFY_CACHE_ENTRIES, MAX_VERIFY_HASH_FILE_BYTES, MAX_VERIFY_PATHS, SteLintBackend,
    VerifyCache, VerifyScheduler, hash_confined_tree_sha384, is_valid_rfc3339_utc,
};
pub use formal::{
    MAX_REPLAY_TOKEN_LEN, ReplayTokenRunSample, SmtOutcome, SmtPolicyProofSample, SmtSolverKind,
    TPBT1_PREFIX, TPBT2_PREFIX, VerusOutcome, VerusProofSample, evaluate_replay_token_run,
    evaluate_smt_policy_proof, evaluate_verus_proof, is_valid_tpbt_token,
};
pub use gates::{
    MAX_PROMOTION_SIGNATURES, RulePromotionTracker, evaluate_assertion_balance,
    evaluate_diff_scope, verify_trust_root,
};
pub use lanes::{
    MAX_VERIFY_CACHE_JSON_BYTES, SqliteVerifyCache, StructuralAssertionScanner, VerifyCacheStats,
    check_deferred_ratchet, compute_file_assertion_delta, evaluate_bug_refutation,
    evaluate_lean4_proof_report, evaluate_migration_sql, evaluate_mutation_report,
    evaluate_mutation_report_envelope, mutation_tree_digest, parse_deferred_register,
    scan_disallowed_method_allows, strip_comments_and_strings, validate_lean4_proof_source,
};
pub use lattice::{
    compute_disposition, enforce_bucket_cap, is_transient_unknown, verify_override_allowed,
};
#[cfg(feature = "pqc-archive")]
pub use pqc::{ArchiveMlDsa65Verifier, ArchiveSlhDsaShake192sVerifier};
pub use pqc::{
    COMPSIG_MLDSA65_ED25519_LABEL, DetachedSlhDsaSig, ED25519_SIG_BYTES, ED25519_VK_BYTES,
    G17_2_DUDECT_MAX_ABS_T_MILLI, G17_2_DUDECT_MIN_TRACES, G17_4_RP2350_MAX_FLASH_BYTES,
    G17_4_RP2350_MAX_SRAM_BYTES, G17_4_RP2350_MIN_SOAK_SECS, HybridManifestArtifact,
    HybridReleaseManifest, HybridSignerKey, MAX_MANIFEST_ARTIFACTS, MLDSA65_SIG_BYTES,
    MLDSA65_VK_BYTES, MlDsa65Verifier, OID_MLDSA65_ED25519_SHA512, PQC_MIN_ENVELOPE_VERSION,
    PQC_RELEASE_MANIFEST_SCHEMA_V1, PqcConstantTimeSample, Rp2350BudgetSample, Rp2350Isa,
    Rp2350PqcRole, SLH_DSA_MIN_SIG_BYTES, SlhDsaVerifier, SqliteNonceReplayStore,
    canonical_manifest_signing_bytes, composite_mldsa65_ed25519_prehash,
    evaluate_pqc_constant_time, evaluate_rp2350_pqc_budget, verify_hybrid_release_manifest,
    verify_hybrid_release_manifest_persistent,
};
pub use quality::{
    AiBlameSpan, HunkSnapshot, InlineSuppressionHit, MAX_SECRET_SCAN_BYTES, NewCodeGateVerdict,
    SecretScanOutcome, SuppressionActor, SuppressionEvent, SuppressionVerdict,
    evaluate_new_code_gate, evaluate_suppression_event, is_fixture_positive_scope,
    normalized_code_token_hash, scan_inline_suppressions, scan_secrets_lane0,
    sign_suppression_event, suppression_signing_bytes,
};
pub use replay::{
    MAX_REPLAY_TURNS, MAX_TURN_OUTPUT_BYTES, REPLAY_TAPE_SCHEMA_VERSION, RawTurnInput,
    ReplayOutcome, ReplayTape, ReplayTurn, record_replay_tape, replay_tape_offline,
};
pub use sarif::{
    FindingLocation, IncidentAlert, MAX_INCIDENT_PAYLOAD_BYTES, MAX_SARIF_BYTES, MAX_SARIF_RESULTS,
    MAX_SARIF_RUNS, MAX_SARIF_URI_BYTES, SarifFinding, SarifIngestReport, ingest_incident_alert,
    ingest_sarif_bytes,
};
pub use sbom::{
    ALLOWED_BASE_SPDX, CYCLONEDX_BOM_FORMAT, CYCLONEDX_SPEC_VERSION, CycloneDxBom,
    CycloneDxComponent, CycloneDxExternalRef, CycloneDxHash, CycloneDxLicense, CycloneDxMetadata,
    CycloneDxProperty, CycloneDxRootComponent, FORBIDDEN_BINARY_SYMBOLS,
    FORBIDDEN_BUNDLED_COMPONENTS, SymbolAuditReport, WorkspaceCrateComponent,
    audit_non_cargo_components, audit_spdx_expression, audit_strict_spdx_expression,
    audit_symbol_table, generate_cyclonedx_16_sbom, generate_cyclonedx_16_sbom_json,
    generate_workspace_cyclonedx_16_sbom_json, parse_cargo_metadata_components,
};
pub use types::{
    AssertionBalanceGate, AttestationRecord, CacheKey, DeferredEntry, DiffScopeCeiling,
    DiffScopeVerdict, FailureAttribution, FileAssertionDelta, FixturePair, LivenessReport,
    MigrationCheck, MigrationCheckResult, MutationReport, MutationRunner, NonCargoComponent,
    StructuralRuleEngine, SupplyChainError, TrustRoot, TrustRootSigner, VerificationFinding,
    VerifierBackend, VerifyError, VerifyReport, VerifyRequest,
};
