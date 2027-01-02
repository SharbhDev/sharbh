#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::await_holding_lock)]

//! Pure-Rust router for MCP JSON-RPC 2.0, shared manager, `SKILL.md` installer, and DB guard.

pub mod app_control;
pub mod customizations;
pub mod db;
pub mod http;
pub mod inbound;
pub mod manager;
pub mod plugin;
pub mod policy;
pub mod remote;
pub mod serve;
pub mod skill;
pub mod stdio;
pub mod wire;

pub use app_control::{
    APP_CONTROL_SERVER_ID, AppControlApprovalInfo, AppControlAutopilotExplain, AppControlBackend,
    AppControlBgTaskEntry, AppControlBgTasksSummary, AppControlCallContext,
    AppControlChatBackendInfo, AppControlChatBackendList, AppControlChatDeleteResult,
    AppControlChatNode, AppControlChatSession, AppControlChatSessionDetail,
    AppControlCheckpointInfo, AppControlCheckpointRevertResult, AppControlCommitResult,
    AppControlCustomizationEntry, AppControlCustomizationList, AppControlDiagSummary,
    AppControlDiffComment, AppControlDiffCommentResolveResult, AppControlDiffFileSummary,
    AppControlDiffHunk, AppControlGateInfo, AppControlMachineInfo, AppControlMailboxMessage,
    AppControlPairRevokeResult, AppControlPairedDevice, AppControlReceipt, AppControlRunInfo,
    AppControlScheduleDeleteResult, AppControlScheduleInfo, AppControlScheduleRecord,
    AppControlServer, AppControlSessionForkResult, AppControlSessionInfo,
    AppControlSessionKillResult, AppControlSettingEntry, AppControlSkillInstallResult,
    AppControlSubagentInfo, AppControlSubagentKillResult, AppControlSubagentMessageResult,
    AppControlTaskInfo, AppControlThreadHandoffResult, AppControlThreadInfo,
    AppControlThreadQueueItem, AppControlUsageSummary, AppControlWakeupExplain,
    AppControlWakeupRule, AppControlWorkerDispatchInfo, AppControlWorkspaceFileEntry,
    AppControlWorkspaceFileList, AppControlWorkspaceFileRead, AppControlWorktreeCardInfo,
    AppControlWorktreeDiffFile, AppControlWorktreeDiffSummary, AppControlWorktreeInfo,
    AppControlWorktreePrDraft, AppControlWorktreeRemoveResult, AppControlWorktreeStatus,
    DaemonAppControlBackend, InMemoryAppControlBackend, MAX_APP_CONTROL_ARGS_BYTES,
    MAX_APP_CONTROL_LABEL_BYTES, MAX_APP_CONTROL_LIST_ITEMS, MAX_APP_CONTROL_RECEIPTS,
    MAX_APP_CONTROL_VALUE_BYTES, is_locked_app_setting_key,
};
pub use customizations::{
    CustomizationKind, CustomizationLayer, CustomizationSnapshot, DiscoveredCustomization,
    HookDecision, LifecycleHookEvent, LifecycleHookRule, MAX_CUSTOMIZATION_MANIFEST_BYTES,
    MAX_DISCOVERY_ANCESTORS, MAX_HOOK_COMMAND_BYTES, MAX_HOOK_COMMANDS, MAX_PLUGIN_ITEMS_PER_FIELD,
    MAX_PLUGIN_SIDECARS, MAX_REGISTERED_PLUGINS, MAX_SIDECAR_ARG_BYTES, MAX_SIDECAR_ARGS,
    MAX_SIDECAR_ENV_KEYS, MAX_SIDECAR_PERMISSIONS, PluginBundleManifest, PluginRegistry,
    RuleTrigger, SidecarManifest, discover_customizations, evaluate_hooks_for_event,
    validate_lifecycle_hook_rule, validate_sidecar_manifest,
};
pub use db::{
    DbIntrospect, DbIntrospectError, DbObjectKind, DbObjectSummary, DbSchemaSnapshot,
    MAX_SQL_BYTES, ReadOnlyDbGuard,
};
pub use http::{
    DEFAULT_SSE_IDLE_TIMEOUT, InboundOAuthConfig, InboundOAuthTokenSpec, InboundSseConfig,
    LoopbackHttpServer, MAX_METADATA_CONNECTIONS, MAX_SSE_CONNECTIONS, MAX_SSE_EVENT_BYTES,
    MAX_SSE_QUEUE_PER_SESSION, MCP_CAP_TOKEN_DOMAIN, MCP_HTTP_PATH, OAUTH_PROTECTED_RESOURCE_PATH,
    VerifiedMcpCapToken, generate_bearer_token, verify_offline_mcp_cap_token,
};
pub use inbound::InboundMcpServer;
pub use manager::{
    DEFAULT_LINEAR_PERMIT_TTL_NS, MAX_STDERR_RING_BYTES, MAX_STREAMABLE_HTTP_MCP_BYTES,
    ManagedServerConfig, ManagedServerRecord, McpManager, McpTransportKind, ProcessReapRecord,
    ReapReason, RemoteMcpEndpoint, ServerLifecycleState, ServerPoolKey, StderrRingBuffer,
    StreamableHttpMcpClient, ToolGrant, build_streamable_http_request,
    build_streamable_http_request_with_headers, build_streamable_http_sse_resume_request,
    parse_streamable_http_response, parse_streamable_http_response_with_event_id,
    validate_remote_endpoint,
};
pub use plugin::{
    DEFAULT_AGE_GATE_SECS, DeclarativePluginAssetsSummary, ForeignImportBucket, ForeignImportItem,
    ForeignImportReport, ForeignVendor, MAX_ARCHIVE_COMPRESSION_RATIO, MAX_BUNDLE_DEPTH,
    MAX_BUNDLE_FILES, MAX_BUNDLE_TOTAL_BYTES, MAX_LANGUAGE_QUERY_BYTES, MAX_LSP_ARG_BYTES,
    MAX_LSP_ARGS, MAX_LSP_PROFILE_BYTES, MAX_LSP_STDIO_RSS_BYTES, MAX_OCI_REF_BYTES,
    MAX_PLUGIN_JCS_DEPTH, MAX_PLUGIN_MANIFEST_BYTES, MAX_THEME_FILE_BYTES,
    MIN_THEME_WCAG_CONTRAST_RATIO, OciPluginRef, PLUGIN_MANIFEST_SCHEMA_VERSION,
    ParsedPluginManifest, PluginLockEntry, PluginLockfile, PluginLspProfile, PluginManifestToml,
    RepoPluginPin, RepoPluginsConfig, SAFETY_CAPSULE_LOCKED_KEYS, TranspilerLockTuple,
    WitnessAgeGateInput, WitnessAgeGateOutcome, WitnessSource, build_plugin_lock_entry,
    canonical_jcs_json, compute_bundle_merkle_blake3, evaluate_witness_age_gate,
    from_legacy_plugin_json, import_foreign_bundle, parse_oci_plugin_ref, parse_plugin_lsp_profile,
    parse_plugin_toml, parse_plugins_lock, parse_repo_plugins_toml,
    repo_plugin_forbids_theme_activation, safe_git_fetch_args, serialize_plugins_lock,
    validate_archive_expansion_bounds, validate_declarative_plugin_assets_bundle,
    validate_language_plugin_bundle, validate_language_plugin_manifest, validate_plugin_id,
    validate_plugins_lock, validate_theme_plugin_bundle, validate_theme_plugin_manifest,
    validate_theme_token_document, validate_wasm_components_bundle, wcag_contrast_ratio_hex,
};
pub use policy::{
    DEFAULT_STDIO_MAX_CONCURRENCY, MAX_TOOL_STUB_TOKENS, McpAppManifest, McpCallAuthRequest,
    McpError, McpLinearPermit, McpPolicyPermit, McpPromptEntry, McpResourceEntry, McpRouter,
    McpScopePolicy, McpServerSpec, McpToolEntry, McpToolOutput, McpTransport,
    REDACTED_ENCODED_SECRET, ServerConcurrencyGuard, ToolStub, compute_schema_digest,
    compute_tool_fingerprint, estimate_tokens, format_tool_dts, is_blocked_mcp_env_key,
    scrub_mcp_json_value, scrub_mcp_text, validate_app_manifest, validate_launcher,
};
pub use remote::{
    OAUTH_PROXY_GRANT_TIMEOUT_SECS, ProxyOAuthRefreshOutcome, ProxyOAuthRefreshPlan,
    RemoteMcpTransport, TaintedReverseRpcFrame, build_remote_pkce_authorize_url,
    gate_inbound_reverse_rpc, invoke_proxy_oauth_refresh, prepare_proxy_oauth_refresh,
    prepare_proxy_oauth_refresh_for_endpoint, prepare_remote_oauth_discovery,
    resolve_remote_bearer_from_vault,
};
pub use serve::{ServedToolDef, ServedToolGate, ServedToolGateConfig};
pub use skill::{
    InstallAuditPhase, InstallFaultPoint, InstalledSkillRecord, MAX_SINGLE_SKILL_STUB_TOKENS,
    MAX_SKILL_BUNDLE_FILES, MAX_SKILL_BUNDLE_TOTAL_BYTES, MAX_SKILL_DOC_BYTES,
    MAX_SKILL_FRONTMATTER_BYTES, MAX_SKILL_NAME_LEN, MAX_ZONE0_SKILL_STUBS, MAX_ZONE0_SKILL_TOKENS,
    SkillActivePointer, SkillBundleFileEntry, SkillBundleManifest, SkillError, SkillFrontmatter,
    SkillInstallActor, SkillInstallRequest, SkillInstaller, SkillRegistry, SkillSourceTrust,
    SkillStubEntry, VerifiedCasFile, VerifiedSkillBody, Zone0SkillSlice,
    compute_bundle_manifest_digest, parse_plugin_skill_frontmatter, parse_skill_frontmatter,
    validate_skill_id,
};
pub use stdio::{
    DEFAULT_MCP_REQUEST_TIMEOUT, MAX_MCP_REQUEST_TIMEOUT, MCP_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_LATEST, MIN_MCP_REQUEST_TIMEOUT, StdioMcpClient, StdioMcpTransport,
    check_outbound_json_secrets, read_bounded_ndjson_line, scrub_inbound_json_value,
    verify_pinned_stdio_binary,
};
pub use wire::{
    HEADER_POLICY_APPLIED, HEADER_TELEMETRY_ROLE, JSONRPC_ERR_REVERSE_RPC_DENIED,
    JsonRpcControlRequest, JsonRpcError, JsonRpcRequest, JsonRpcResponse, MAX_JSON_NESTING_DEPTH,
    MAX_JSONRPC_FRAME_BYTES, MAX_REMOTE_HEADER_LEN, MAX_REMOTE_MCP_HEADERS, McpControlMethod,
    McpMethod, McpReverseRpcPolicy, McpServerReverseMethod, build_remote_mcp_headers,
    check_json_depth, decode_request_frame, decode_response_frame, encode_control_request_frame,
    encode_request_frame, encode_response_frame, evaluate_server_reverse_rpc,
    extract_tool_call_structured_content, negotiate_mcp_protocol_version, tool_call_is_error,
};
