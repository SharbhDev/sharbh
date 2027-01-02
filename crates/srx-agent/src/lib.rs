#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Event-sourced pure-Rust agent loop, CAS checkpoints, hash-anchored edits, and taint lanes.

pub mod a2a;
pub mod acp_client;
pub mod acp_worker;
pub mod ag_ui;
pub mod cas;
pub mod catalog;
pub mod codemode;
pub mod contract;
pub mod decision;
pub mod edit;
pub mod forges;
pub mod framing;
pub mod goal;
pub mod https;
pub mod ingress;
pub mod ipc;
pub mod keys;
pub mod loop_exec;
pub mod orchestrator;
pub mod prompt;
pub mod providers;
pub mod runtime;
pub mod trackers;
pub mod types;
pub mod undo;
pub mod usage;

pub use a2a::{
    A2A_PROTOCOL_VERSION, A2A_WELL_KNOWN_PATH, A2aAgentCard, A2aCapabilities, A2aError, A2aMessage,
    A2aPart, A2aSkill, A2aTask, A2aTaskDispatcher, A2aTaskState, MAX_A2A_CARD_BYTES,
    MAX_A2A_FRAME_BYTES, MAX_A2A_TASKS, PreparedA2aContractStep, parse_and_validate_agent_card,
    prepare_a2a_contract_step,
};
pub use acp_client::{
    ACP_PROTOCOL_VERSION_V1, AcpClientConfig, AcpClientError, AcpInitializeResult,
    AcpPromptOutcome, AcpPromptUpdate, AcpStreamClient, ExternalAcpExecutor,
    MAX_ACP_DRAINED_UPDATES, MAX_ACP_FRAME_BYTES, SandboxedAcpSession,
};
pub use acp_worker::{
    ACP_IDLE_REAP_SECS, AcpCliKind, AcpConfinementProfile, AcpStreamScrubber, AcpSubprocessAdapter,
    MAX_ACP_CHILDREN_PER_SESSION, MAX_ACP_JSONRPC_LINE_BYTES, spill_tool_output_if_needed,
    translate_acp_jsonrpc_line, translate_acp_jsonrpc_line_streaming,
};
pub use ag_ui::{AgUiEvent, MAX_AG_UI_EVENT_BYTES, decode_ag_ui_sse_frame, encode_ag_ui_sse_frame};
pub use cas::{
    CheckpointLedger, DEFAULT_MAX_CAS_BLOBS, DEFAULT_MAX_CAS_BYTES, FileTurnCheckpoint,
    MAX_CHECKPOINT_ENTRIES, MemoryCasStore, open_turn_checkpoints, sha256_blob,
};
pub use catalog::{
    CliCatalogError, MANAGED_CLI_CATALOG_COUNT, MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE,
    MANAGED_CLI_DSSE_PAYLOAD_TYPE, MAX_CLI_BUNDLE_BYTES, MAX_CLI_BUNDLE_FILES,
    MAX_MANAGED_CLI_DSSE_PAYLOAD_BYTES, ManagedCliCatalogEntry, ManagedCliCveAdvisory,
    ManagedCliInstallKind, ManagedCliInstallPlan, ManagedCliReleaseCandidate,
    ManagedCliReleasePayload, WITNESS_MIN_RELEASE_AGE_HOURS, WITNESS_MIN_RELEASE_AGE_SECS,
    WitnessClass, WitnessTimestamp, build_cli_catalog_status, build_sandboxed_acp_config,
    builtin_managed_cli_catalog, compute_cli_bundle_merkle, evaluate_managed_cli_install,
    evaluate_managed_cli_install_with_advisory, find_managed_cli, pin_managed_cli_binary,
    select_authoritative_witness, verify_managed_cli_cve_advisory, verify_managed_cli_tuf_bundle,
};
pub use codemode::{
    AgentCodemodeClient, DEFAULT_PTC_OUTPUT_BYTES, MAX_PTC_RPC_PAYLOAD_BYTES, PtcDispatcher,
    ToolOutputEnvelope, build_ptc_output_envelope, ptc_local_grammar_constraint,
};
pub use contract::{ContractError, SrxContract, TOOL_ENVELOPE_DELIM, split_tool_envelope};
pub use decision::{
    AbortOutcome, AbortPhase, Bps, CANCELLED_BY_USER_STEER_STATUS, CommittedToolCall,
    DECISION_TIMEOUT_MS, DecisionAction, DecisionCategory, DecisionContext, DecisionModel,
    DecisionReceipt, DecisionReceiptBatcher, DecisionRequest, DeterministicDecisionModel,
    HardAbortController, KvCachePlan, KvFourZoneLayout, KvFourZonePlan, KvZoneLayout,
    MAX_PENDING_DECISION_RECEIPTS, MAX_REVERSIBILITY_PROMPT_BATCH, ReversibilityPromptBatch,
    SessionDeliveryState, SyntheticToolResult, UndoToast, ZONE0_FROZEN_MAX_TOKENS,
    ZONE2_IMMUTABLE_WATERMARK_PCT, classify_reversibility,
};
pub use edit::{
    AnnotationAnchorStatus, EditFallbackMode, FreshAnchor, HashAnchorOutcome,
    HashAnchoredAnnotation, HashAnchoredEdit, MAX_ANNOTATION_REANCHOR_HASH_BYTES,
    apply_hash_anchored_edit, compute_annotation_line_prefix, compute_line_anchor,
    format_annotation_for_agent_inbox, fresh_anchors, reanchor_annotation,
};
pub use forges::{
    AzureDevOpsForgeClient, BitbucketForgeClient, ForgeHttpMethod, ForgeHttpRequest,
    ForgeHttpResponse, ForgeHttpTransport, GitHubForgeClient, GitLabForgeClient, GiteaForgeClient,
    MutationContext, StackBranch, StackMergePlan, build_github_project_v2_status_mutation,
    execute_pinned_request, plan_stack_merge_through, validate_outbound_forge_request,
    verify_mutation_approval,
};
pub use framing::{MAX_UNTRUSTED_DIFF_BYTES, frame_untrusted_diff};
pub use goal::{
    AgentSessionSnapshot, BtwOutcome, CompactionReport, GoalHaltReason, GoalRunOutcome,
    GoalStartRequest, MAX_FILE_HISTORY_DIGESTS, MAX_SNAPSHOT_FILE_BYTES, MAX_TOOL_CALLS_PER_TURN,
    ModeTransitionAuthority, ModeTransitionRecord, READ_ONLY_TOOLS,
    SESSION_SNAPSHOT_SCHEMA_VERSION, SteerHandle, TranscriptEntry, is_context_overflow_error,
};
pub use https::{HttpsRoute, PRESET_PROVIDERS, RouteProxy};
pub use ingress::{
    CONTENT_VALUE_KEYS, MAX_TOOL_ARGS_BYTES, build_ingress_denial_ext_jcs,
    build_memory_amplification_denial_ext_jcs, canonicalize_tool_args, validate_tool_call_identity,
    validate_tool_why_in_args,
};
pub use ipc::{AgentIpcClient, default_worker_sock};
pub use keys::{KeychainCheckpointKeys, os_checkpoint_keys};
pub use loop_exec::{
    AgentLoopConfig, AgentLoopRunner, AgentRunOutcome, AgentToolCall, AgentTurnEvent, ApprovalGate,
    ApprovalGateDecision, ApprovalGateRequest, BuiltinWorkspaceTools, FileApprovalGate,
    ORCHESTRATOR_SYSTEM_PROMPT, OsCommandRunner, build_context_receipt_ext_v1, extract_tool_calls,
    merge_context_receipt_into_ext_jcs,
};
pub use orchestrator::{
    AskQuestionAnswer, AskQuestionBatch, AskQuestionItem, ForkLineage, ForkTarget,
    LearnArtifactKind, LearnProposal, MAX_ACTIVE_SUBAGENTS, MAX_ASK_OPTIONS,
    MAX_SUBAGENT_INBOX_MESSAGES, MIN_ASK_OPTIONS, PlanExecuteSession, PlanHandoffArtifact,
    PlanPhase, SubagentInstance, SubagentManager, SubagentState, SubagentTypeDef,
    SubagentWorkspaceMode, distill_learn_proposal, fork_session_snapshot, is_tool_allowed_in_phase,
};
pub use prompt::{
    AssembledPrompt, BtwResponse, BtwRunner, CrossAgentDiscovery, DiscoveredProfile,
    InstructionPayload, MAX_INLINE_SKILL_STUBS, MAX_INLINE_SKILL_TOKENS, MAX_ZONE0_TOOLS_TOKENS,
    MINIMAL_HELLO_TAX_TOKENS, PromptAssembler, RuleLoader, ScopedRule, SkillStub, TaintLane,
    TaintTracker, ZONE0_FROZEN_TOOLS, approx_tokens, cached_secret_matcher, zone0_tools_json,
};
pub use providers::{
    AccountSlot, CliReleaseCandidate, CliUpdatePolicy, CliUpdateVerdict,
    DEFAULT_MIN_RELEASE_AGE_SECS, MultiAccountRegistry, evaluate_cli_update,
    parse_provider_quota_headers,
};
pub use runtime::dispatch_intent;
pub use runtime::{
    CONTEXT_IR_DEFAULT_MAX_TOKENS, CONTEXT_IR_HARD_MAX_TOKENS, CONTEXT_IR_SCHEMA_VER,
    COUNCIL_COLD_AUDIT_RESERVE_PCT, COUNCIL_LOCAL_MAX_LENSES, COUNCIL_LOCAL_MAX_SEATS,
    COUNCIL_MAX_ROUNDS, ChangeValueRanker, CompactionGuard, CouncilConfig, CouncilFirewallOutcome,
    CouncilRuntime, CouncilSeatDraft, ForgeOriginPolicy, GoalLoopGuard, HyperplanOutcome,
    HyperplanRequest, HyperplanRuntime, InboxMessage, LoopThrashGuard, LoopThrashSnapshot,
    MAX_EDIT_REVERT_CYCLES, MAX_FAILURE_DIGEST_SUMMARY_BYTES, MAX_IDENTICAL_ERRORS,
    MAX_PTC_SYNTAX_STREAK, OVERFLOW_RETRY_FACTORS, ObserverInspectionGuard,
    ObserverInspectionRequest, RankedBranchCandidate, ReportDraftGuard, ReportRoute, ScoutArtifact,
    SessionInbox, Stage2AuditInput, ToolExecJournal, UnifiedLoopDriver, UnifiedLoopSnapshot,
    UnifiedLoopStepOutcome, V01_GOAL_MAX_ROUNDS, V01_GOAL_MAX_STALLS, V02_LOOP_MAX_GENERATIONS,
    compile_context_ir_packet, execute_hyperplan_worker, execute_loop_tick_worker,
    execute_work_wave_worker, prune_search_branches_within_budget, strip_provider_reasoning_blocks,
};
pub use trackers::{
    JiraIssue, LinearIssue, adf_to_markdown, build_jira_update_payload,
    build_linear_update_mutation, import_tracker_issue_to_plan_markdown, markdown_to_adf,
    parse_jira_issue_json, parse_linear_issues_graphql,
};
pub use types::{
    ALL_ACCOUNT_PROVIDERS, AccountHandle, AccountProfileStore, AccountProvider, AcpClient,
    AcpEvent, AgentError, AgentStreamHandle, BlobDigest, BrowserSnapshotRef, ByoExecutionTier,
    CacheMissReason, CacheRetention, CancelToken, CasStore, CommandRunner, CreatedIssue,
    DEFAULT_AGENT_STREAM_CAPACITY, DefaultPreCompressHook, FencedPivotDirection, FencedPivotError,
    FencedSessionPivot, FinishReason, ForgeKind, ForgeProvider, GrammarConstraint, InboxMode,
    IssueSummary, IssueTrackerProvider, LlmError, LlmRequest, LlmTransport, LlmUsage,
    LoopbackProxyTransport, MapCompleteness, MapNodeSummary, MapProvider, MapQueryRequest,
    MapQueryResponse, McpBridge, McpScopePolicy, ModelIntent, OSC7501_FALLBACK_WINDOW_MS,
    OnnxProvider, PivotSource, PreCompressHook, PreCompressSnapshot, PromptBudget,
    PullRequestSummary, QuotaTracker, QuotaWindow, RedactedSessionId, RepoInspector, RuleApplyMode,
    StreamChunk, StreamEvent, SwarmRoleDescriptor, SwarmRoleId, SwarmRoleRegistry, ToolExecRecord,
    ToolExecState, ToolProvider, ToolResult, ToolStub, UsageSource, WireProtocol,
};
pub use undo::{UndoReport, parse_undo_command};
pub use usage::{
    MAX_USAGE_FIELD_BYTES, MAX_USAGE_LINE_BYTES, MAX_USAGE_LINES, MAX_USAGE_LOG_BYTES,
    MAX_USAGE_SUMMARY_BYTES, ParsedUsageEvent, UsageParseReport, UsageSourceTool, UsageTotals,
    parse_usage_log_file, parse_usage_log_str,
};
