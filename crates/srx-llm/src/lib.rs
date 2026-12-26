#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Airgap-safe LLM router, sticky credential pool, VRAM lease guard, offline catalog, and loopback probe.

pub mod cas;
pub mod catalog;
#[cfg(unix)]
pub mod client;
pub mod fit;
pub mod gateway;
#[cfg(feature = "local-infer")]
pub mod gguf_engine;
#[cfg(feature = "local-infer")]
pub mod gqa;
pub mod guard;
pub mod http;
pub mod ipc;
#[cfg(feature = "local-infer")]
pub mod kv;
pub mod lease;
pub mod pipeline;
pub mod pool;
pub mod probe;
pub mod ptc_grammar;
pub mod quota;
pub mod router;
pub mod speculative;
pub mod sse;
pub mod types;

pub use cas::{
    BundleFileEntry, SAFETENSORS_BUNDLE_SCHEMA_VERSION, SafetensorsBundleSidecar, WeightCasStore,
    WeightSidecar, default_weights_dir, estimate_model_mib, import_model,
    import_model_with_provenance, import_safetensors_bundle,
    import_safetensors_bundle_move_from_staging, read_weight_provenance,
    validate_weight_provenance, verify_model, verify_safetensors_bundle, write_weight_provenance,
};
pub use catalog::{
    CatalogEntry, ModelPreferences, OverrideModelCatalog, ProviderProfile, STATIC_PROVIDERS,
    StaticModelCatalog, has_dynamic_aggregator_suffix,
};
#[cfg(unix)]
pub use client::{
    SrxdWorkerClient, WorkerFrame, encode_req_id, encode_req_id_and_trace_ctx, extract_req_id,
    extract_trace_ctx,
};
pub use fit::{
    AcceleratorKind, FitEstimate, FitVerdict, GgufHeaderSummary, HardwareProfile, KvQuantMode,
    LOCAL_MODEL_CATALOG, LocalModelSpec, ModelRecommendation, QUANT_LADDER, QuantLevel,
    ScoreBreakdown, UseCase, compute_hardware_budgets, detect_hardware,
    gguf_header_tokenizer_sha256, infer_amd_bandwidth_gb_s, infer_apple_silicon_bandwidth_gb_s,
    infer_nvidia_bandwidth_gb_s, open_verified_regular_readonly, parse_gguf_header,
    parse_nvidia_smi_csv, parse_proc_meminfo_total_mib, predict_fit,
    predict_fit_calibrated_with_kv_quant, predict_fit_from_summary,
    predict_fit_from_summary_with_kv_quant, recommend_models, recommend_models_with_kv_quant,
};
pub use gateway::{
    AmberBackpressureController, CanaryProbeSpec, GatewayAttestationVerifier,
    check_pack_bulk_admission, evaluate_canary_response, parse_gateway_response_headers,
};
#[cfg(feature = "local-infer")]
pub use gqa::{
    ArchSpec, GqaModel, GqaSpecVerifierSession, GqaStage, GqaStageSession, StageWireOutput,
    gguf_tokenizer_sha256, validate_stage_plan,
};
#[cfg(all(feature = "local-infer", unix))]
pub use gqa::{
    bind_spec_verifier_uds, bind_stage_session_uds, serve_spec_verifier_listener,
    serve_stage_session_listener, serve_stage_session_uds,
};
pub use guard::{
    AirgapLlmGate, DEFAULT_SOFT_UNLOAD_MS, GrammarValidator, ModelResidencyRequest,
    SPIKE_RESERVE_MIB, TWO_TIER_HYSTERESIS_MS, UNIFIED_16GB_MB, VramLeaseGuard,
};
pub use http::{
    DEFAULT_HTTP_TIMEOUT_MS, DEFAULT_STREAM_IDLE_TIMEOUT_MS, EngineKind, HyperLocalClient,
    derive_child_traceparent, parse_gateway_headers_from_map, strip_untrusted_policy_attributes,
    strip_untrusted_policy_headers,
};
pub use ipc::{
    MAX_WORKER_MODEL_PATH_BYTES, WorkerEvent, WorkerPipeClient, WorkerRequest, decode_worker_event,
    decode_worker_request, encode_worker_event, encode_worker_request, validate_worker_infer_caps,
    validate_worker_model_path,
};
#[cfg(feature = "local-infer")]
pub use kv::KvQuant;
pub use lease::{
    SpendLeaseLedger, SpendLeaseSnapshot, SpendReservationGuard, SpendReservationSink,
    estimate_max_request_cost_micros,
};
pub use pipeline::{
    ACTIVATION_WIRE_HEADER_LEN, FINAL_LOGITS_HEADER_LEN, FleetNodeSpec, FleetPipelineOptions,
    FleetPipelinePlan, FleetStageAssignment, MAX_ACTIVATION_WIRE_BYTES, MAX_FLEET_PIPELINE_NODES,
    PipelineRejectReason, QuantizedActivationBlock, SRXT_HEADER_LEN, SRXT_MAGIC, SRXT_VERSION,
    SrxtFrame, SrxtFrameKind, build_fleet_pipeline_plan, check_wired_pipeline_gate,
    decode_final_logits_wire, decode_quantized_activation_wire, dequantize_activation_group_i8,
    encode_final_logits_wire, encode_quantized_activation_wire, parse_fleet_node_spec,
    plan_pipeline_stages, quantize_activation_group_i8, read_srxt_frame, write_srxt_frame,
};
pub use pool::{
    ACCOUNT_ID_DOMAIN, DEFAULT_REFRESH_TIMEOUT_MS, MAX_ACCOUNTS_PER_PROVIDER,
    MAX_CONSECUTIVE_FAULTS, MAX_PROVIDERS, MAX_RETRY_ATTEMPTS, MAX_RETRY_WALL_MS,
    MAX_ROTATION_LEDGER, MAX_STICKY_PINS, PoolSyncSink, PoolSyncUpdate, PoolTelemetrySnapshot,
    RotationDecisionRecord, RotationTrigger, StickyCredentialPool, TokenRefresher, TrustRing, account_fingerprint,
    canonical_account_id, derive_account_id, scrub_handle_label,
};
pub use probe::{
    DEFAULT_PROBE_PORTS, DiscoveredLocalEngine, LocalEndpointProbe, MAX_HTTP_HEADER_BYTES,
    MAX_HTTP_HEADER_COUNT, MAX_HTTP_RESPONSE_BYTES, MAX_PROBE_BUDGET_MS, MAX_PROBE_TARGETS,
    engine_grammar_capability, validate_engine_grammar_output,
};
pub use ptc_grammar::{
    PTC_JS_V1_GRAMMAR_ID, PTC_JS_V1_LARK_GRAMMAR, PTC_JS_V1_PARITY_CORPUS, PTC_JS_V1_REJECT_CORPUS,
    ptc_js_v1_grammar_constraint,
};
pub use quota::{
    DEFAULT_FALLBACK_RESET_MS, DEFAULT_LOW_RATIO_BPS, DEFAULT_MAX_PAUSE_MS,
    DEFAULT_MAX_TRACKED_KEYS, DEFAULT_MIN_REMAINING_REQUESTS, DEFAULT_MIN_REMAINING_TOKENS,
    MAX_HEADER_VALUE_BYTES, MAX_PARSED_DURATION_MS, MAX_QUOTA_KEY_BYTES, MAX_QUOTA_WINDOW_MS,
    QuotaDecision, QuotaPolicy, QuotaSnapshot, QuotaSource, QuotaTracker, QuotaWindow,
    RateLimitHeaders, parse_duration_ms, parse_limit_kind, parse_quota_window_ms,
    parse_reset_delay_ms, quota_key,
};
pub use router::{
    CacheSwitchEstimate, DEFAULT_CACHE_WRITE_SURCHARGE_BPS, DEFAULT_CACHED_INPUT_DISCOUNT_BPS,
    DEFAULT_TTL_EXPIRY_NS, FallbackLadder, LlmRouter, MAX_POOL_ROTATIONS_PER_CANDIDATE,
    MAX_ROUTE_ATTEMPTS, MAX_TRACKED_SESSIONS, RouteCandidate, RouteDecision, RouteOutcome,
    RouterState, donor_preemption_hold, estimate_cost_micros, estimate_cost_micros_for_provider,
    estimate_cost_micros_with_cache_write, select_route,
};
pub use speculative::{
    BPS_ONE, FleetSpecPlan, FleetVerifierSpec, MAX_FLEET_VERIFIERS, SPEC_FLAG_FRONTIER_SYNC,
    SPEC_FLAG_OK, SPEC_FLAG_VERIFY_BATCH, SPEC_FLAG_VERIFY_GREEDY, SRXM_HEADER_LEN,
    SpecPlanOptions, SpecVerifierAssignment, SpeculativeAdmission, SpeculativeGateConfig,
    SpeculativeRejectReason, SrxmSpecFrame, build_fleet_spec_plan, build_frontier_replay,
    check_speculative_admission, deterministic_spec_draws_bps, parse_fleet_verifier_spec,
    read_spec_srxm_frame, verify_draft_tokens_bps, write_spec_srxm_frame,
};
pub use srx_proto::{HubTrustTier, WeightProvenance};
pub use sse::{
    ChunkedDecoder, MAX_SSE_EVENT_BYTES, ParsedSseDelta, SseEvent, SseParser, WireProtocol,
    build_provider_request_body, build_provider_request_body_ext, merge_stream_usage,
    parse_non_stream_response, parse_sse_event,
};
pub use types::{
    AccountHandle, AccountLeaseGuard, AuthKind, BillingClass, BlobDigest, CacheMissReason,
    CacheRetention, CancelToken, CredentialPool, EngineCapabilities, GrammarConstraint,
    GrammarTier, KvResidencyStats, LeaseRevoke, LeaseRevokeAck, LlmAttachment, LlmError,
    LlmRequest, LlmRequestExtras, LlmTransport, LlmUsage, MAX_ATTACHMENT_BASE64_BYTES,
    ModelCatalog, ModelIntent, QuarantineState, QuotaWindowKind, RotationStrategy, RuntimeClass,
    StreamChunk, WorkerInferReq, ZdrAssurance,
};
