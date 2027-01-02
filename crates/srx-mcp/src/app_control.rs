//! Policy-gated first-party app-control MCP server (`srx-app-control`).
//!
//! Replaces unrestricted self-steering app-control relays with bounded schemas,
//! `TrustRank` non-amplification, `SafetyCapsuleLock` key protection, single-hop
//! `Cedar` evaluation, secret scrubbing, and an auditable receipt ring.

use crate::policy::{
    McpError, McpToolEntry, ToolStub, compute_schema_digest, scrub_mcp_json_value,
};
use crate::skill::validate_skill_id;
use crate::wire::{
    JsonRpcRequest, JsonRpcResponse, MAX_JSON_NESTING_DEPTH, McpMethod, check_json_depth,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use srx_policy::{PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, SurfaceKind,
    TrustRank, is_invisible_format,
};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical server identifier for the built-in app-control MCP server.
pub const APP_CONTROL_SERVER_ID: &str = "srx-app-control";
/// Maximum entries returned or retained per collection in [`InMemoryAppControlBackend`].
pub const MAX_APP_CONTROL_LIST_ITEMS: usize = 128;
/// Maximum byte length allowed for one app-control string value.
pub const MAX_APP_CONTROL_VALUE_BYTES: usize = 4_096;
/// Maximum byte length allowed for one app-control label, name, or identifier.
pub const MAX_APP_CONTROL_LABEL_BYTES: usize = 128;
/// Maximum audit receipts retained by [`AppControlServer`].
pub const MAX_APP_CONTROL_RECEIPTS: usize = 1_024;
/// Maximum serialized JSON byte size permitted for one tool invocation's `arguments`.
pub const MAX_APP_CONTROL_ARGS_BYTES: usize = 16 * 1024;

const MAX_APP_CONTROL_RECEIPT_REASON_BYTES: usize = 256;
const JSONRPC_ERR_INVALID_REQUEST: i32 = -32600;
const JSONRPC_ERR_METHOD_NOT_FOUND: i32 = -32601;
const JSONRPC_ERR_INVALID_PARAMS: i32 = -32602;
const JSONRPC_ERR_POLICY_DENIED: i32 = -32001;

const LOCKED_SETTING_PREFIXES: &[&str] = &[
    "safety.",
    "policy.",
    "sandbox.",
    "cedar.",
    "trust.",
    "audit.",
    "airgap.",
    "security.",
    "auth.",
    "signing.",
];

struct ToolSpec {
    name: &'static str,
    summary: &'static str,
    schema_json: &'static str,
    action_risk: ActionRisk,
}

const APP_CONTROL_TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "srx.session.list",
        summary: "List active Sharbh sessions.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.session.create",
        summary: "Create one Sharbh session.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.worktree.list",
        summary: "List managed Git worktrees.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.worktree.create",
        summary: "Create one Git worktree.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["slug","base_ref"],"properties":{"slug":{"type":"string"},"base_ref":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.git.commit",
        summary: "Record one commit inside a worktree.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id","message"],"properties":{"worktree_id":{"type":"string"},"message":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.schedule.create",
        summary: "Create one scheduled automation task.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["name","cron_expr","prompt"],"properties":{"name":{"type":"string"},"cron_expr":{"type":"string"},"prompt":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.skill.install",
        summary: "Install one digest-pinned skill with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["skill_id","source_digest_hex"],"properties":{"skill_id":{"type":"string"},"source_digest_hex":{"type":"string"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.settings.get",
        summary: "Read one application setting key.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["key"],"properties":{"key":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.settings.set",
        summary: "Set one non-locked application setting key.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["key","value"],"properties":{"key":{"type":"string"},"value":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.protocols.surface",
        summary: "Read sanitized live A2A, AG-UI, and LSP protocol surface state.",
        schema_json: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.thread.list",
        summary: "List Thread Hub threads.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.thread.create",
        summary: "Create one Thread Hub thread.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["title","provider","model"],"properties":{"title":{"type":"string"},"provider":{"type":"string"},"model":{"type":"string"},"worktree_id":{"type":"string"},"branch":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.thread.handoff",
        summary: "Hand off one thread to another provider and model with secret scrubbing.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["source_thread_id","target_provider","target_model"],"properties":{"source_thread_id":{"type":"string"},"target_provider":{"type":"string"},"target_model":{"type":"string"},"summary":{"type":"string"},"create_worktree":{"type":"boolean"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.checkpoint.list",
        summary: "List turn checkpoints for a thread.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id"],"properties":{"thread_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.checkpoint.create",
        summary: "Save one Git tree checkpoint for a thread turn.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id","turn_index"],"properties":{"thread_id":{"type":"string"},"turn_index":{"type":"integer","minimum":0},"label":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.checkpoint.revert",
        summary: "Revert a thread to a checkpoint with shared-checkout protection.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id","checkpoint_id"],"properties":{"thread_id":{"type":"string"},"checkpoint_id":{"type":"string"},"revert_files":{"type":"boolean"},"expected_tree_oid":{"type":"string"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.thread.archive",
        summary: "Archive a Thread Hub thread.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id"],"properties":{"thread_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.thread.settle",
        summary: "Settle a Thread Hub thread while keeping it searchable.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id"],"properties":{"thread_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.thread.unsettle",
        summary: "Reopen a settled Thread Hub thread back to active.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id"],"properties":{"thread_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.thread.switch_model",
        summary: "Switch provider and model on an active thread.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id","provider","model"],"properties":{"thread_id":{"type":"string"},"provider":{"type":"string"},"model":{"type":"string"},"reason":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.thread.queue_push",
        summary: "Queue or steer a prompt onto an active thread with secret scrubbing.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id","prompt"],"properties":{"thread_id":{"type":"string"},"mode":{"type":"string","enum":["steer","queue"]},"prompt":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.thread.queue_list",
        summary: "List queued and steering prompts for a thread.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["thread_id"],"properties":{"thread_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.usage.summary",
        summary: "Read live token, cost, session, and circuit-breaker usage summary.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.schedule.list",
        summary: "List persisted scheduled automation tasks.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.schedule.toggle",
        summary: "Enable or disable a scheduled automation task.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["automation_id","enabled"],"properties":{"automation_id":{"type":"string"},"enabled":{"type":"boolean"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.schedule.delete",
        summary: "Delete a scheduled automation task with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["automation_id"],"properties":{"automation_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.schedule.run_now",
        summary: "Trigger a scheduled automation task immediately.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["automation_id"],"properties":{"automation_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.subagent.list",
        summary: "List active delegated subagents.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.subagent.spawn",
        summary: "Spawn a delegated subagent with secret scrubbing.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["type_name","role","prompt"],"properties":{"type_name":{"type":"string"},"role":{"type":"string"},"prompt":{"type":"string"},"workspace_mode":{"type":"string","enum":["inherit","share","branch"]}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.subagent.message",
        summary: "Send a secret-scrubbed message to a delegated subagent.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["conversation_id","message"],"properties":{"conversation_id":{"type":"string"},"message":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.subagent.kill",
        summary: "Terminate one or all delegated subagents with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{"conversation_id":{"type":"string"},"kill_all":{"type":"boolean"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.worktree.diff_summary",
        summary: "Read per-file diff statistics for a worktree.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id"],"properties":{"worktree_id":{"type":"string"},"base_ref":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.worktree.pr_draft",
        summary: "Generate an offline structured pull request draft for a worktree.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id"],"properties":{"worktree_id":{"type":"string"},"base_branch":{"type":"string"},"title":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.worktree.remove",
        summary: "Remove a worktree with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id"],"properties":{"worktree_id":{"type":"string"},"force":{"type":"boolean"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.session.kill",
        summary: "Terminate a PTY session with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.approval.list",
        summary: "List pending and decided human approvals (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.pair.list",
        summary: "List paired remote devices with ticket codes redacted.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.pair.create",
        summary: "Create a redacted device pairing ticket with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["surface"],"properties":{"surface":{"type":"string","enum":["mobile","web","tablet","desktop","tui"]},"ttl_secs":{"type":"integer","minimum":30,"maximum":120}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.pair.revoke",
        summary: "Revoke a paired remote device with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["device_id"],"properties":{"device_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.worktree.diff_file",
        summary: "Return unified diff hunks for one worktree file (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id","rel_path"],"properties":{"worktree_id":{"type":"string"},"rel_path":{"type":"string"},"base_ref":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.diff_comment.list",
        summary: "List hash-anchored diff review comments (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{"file_path":{"type":"string"},"session_id":{"type":"string"},"worktree_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.diff_comment.add",
        summary: "Add a hash-anchored diff review comment.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["file_path","content_hash","line_start","line_end","author","body"],"properties":{"worktree_id":{"type":"string"},"file_path":{"type":"string"},"content_hash":{"type":"string"},"line_start":{"type":"integer","minimum":1},"line_end":{"type":"integer","minimum":1},"author":{"type":"string"},"body":{"type":"string"},"session_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.diff_comment.resolve",
        summary: "Mark a hash-anchored diff review comment resolved or reopened.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["annotation_id","resolved"],"properties":{"annotation_id":{"type":"string"},"resolved":{"type":"boolean"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.customization.list",
        summary: "List discovered rules, skills, plugins, MCP servers, hooks, and sidecars.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.diag.bundle",
        summary: "Return redacted local runtime diagnostic summary (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.workspace.file_list",
        summary: "List immediate entries in a worktree directory (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id"],"properties":{"worktree_id":{"type":"string"},"rel_dir":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":512},"cursor":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.workspace.file_read",
        summary: "Read a bounded scrubbed UTF-8 slice of a worktree file (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id","rel_path"],"properties":{"worktree_id":{"type":"string"},"rel_path":{"type":"string"},"offset":{"type":"integer","minimum":0},"max_bytes":{"type":"integer","minimum":1,"maximum":65536}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.worktree.status",
        summary: "Return Git status metadata for a worktree (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id"],"properties":{"worktree_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.session.fork",
        summary: "Fork a session in place or into an isolated worktree.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"},"turn_index":{"type":"integer","minimum":0},"isolated_worktree":{"type":"boolean"},"worktree_slug":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.bg_tasks.summary",
        summary: "Summarize active and failed background tasks (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{"include_completed":{"type":"boolean"},"limit":{"type":"integer","minimum":1,"maximum":200}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.machine.list",
        summary: "List configured remote SSH, WSL, relay, or iroh machines (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.chat.list",
        summary: "List durable chat sessions (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{"include_archived":{"type":"boolean"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.chat.create",
        summary: "Create a durable chat session.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{"title":{"type":"string"},"agent_mode":{"type":"string","enum":["build","plan","general","explore"]},"parent_session_id":{"type":"string"},"worktree_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.chat.get",
        summary: "Read one durable chat session with bounded nodes (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.chat.update",
        summary: "Update title, archive flag, or mode of a chat session.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"},"title":{"type":"string"},"archived":{"type":"boolean"},"agent_mode":{"type":"string","enum":["build","plan","general","explore"]}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.chat.delete",
        summary: "Delete a durable chat session with human approval.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::DestructiveOrPrivilege,
    },
    ToolSpec {
        name: "srx.chat.backends",
        summary: "List discovered chat backends with keyring slot names redacted.",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.run.list",
        summary: "List orchestration DAG runs (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.run.create",
        summary: "Create a new orchestration DAG run.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"},"worktree_id":{"type":"string"},"max_depth":{"type":"integer","minimum":1,"maximum":8}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.run.update",
        summary: "Update an orchestration DAG run status.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id","status"],"properties":{"run_id":{"type":"string"},"status":{"type":"string","enum":["active","stopped","completed"]}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.task.list",
        summary: "List tasks belonging to an orchestration run (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id"],"properties":{"run_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.task.create",
        summary: "Create a DAG task inside an orchestration run.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id","title","spec"],"properties":{"run_id":{"type":"string"},"title":{"type":"string"},"spec":{"type":"string"},"depends_on":{"type":"array","items":{"type":"string"},"maxItems":32}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.worker.list",
        summary: "List dispatched workers for an orchestration run (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id"],"properties":{"run_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.gate.list",
        summary: "List human-in-the-loop gates for an orchestration run (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id"],"properties":{"run_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.gate.create",
        summary: "Raise a human-in-the-loop gate for an orchestration run.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id","question","options"],"properties":{"run_id":{"type":"string"},"task_id":{"type":"string"},"question":{"type":"string"},"options":{"type":"array","items":{"type":"string"},"minItems":2,"maxItems":8}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.mailbox.send",
        summary: "Send a secret-scrubbed message to a run mailbox.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id","sender","recipient","body"],"properties":{"run_id":{"type":"string"},"sender":{"type":"string"},"recipient":{"type":"string"},"body":{"type":"string"}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.mailbox.check",
        summary: "Read messages in a run mailbox without marking them read.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["run_id","recipient"],"properties":{"run_id":{"type":"string"},"recipient":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.worktree.update_card",
        summary: "Update the board card state for a managed worktree.",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["worktree_id","card_state"],"properties":{"worktree_id":{"type":"string"},"card_state":{"type":"string","enum":["todo","in-progress","in-review","completed"]}}}"#,
        action_risk: ActionRisk::LocalStateWrite,
    },
    ToolSpec {
        name: "srx.wakeup.list",
        summary: "List wakeup rules for a workspace UUID (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["workspace_id"],"properties":{"workspace_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.wakeup.explain",
        summary: "Explain decision and breaker state for a wakeup rule UUID (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["wakeup_id"],"properties":{"wakeup_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
    ToolSpec {
        name: "srx.autopilot.explain",
        summary: "Explain schedule budget and pause state for an automation UUID (read-only).",
        schema_json: r#"{"type":"object","additionalProperties":false,"required":["automation_id"],"properties":{"automation_id":{"type":"string"}}}"#,
        action_risk: ActionRisk::ReadOnly,
    },
];

/// Returns `true` when `key` is malformed or protected by `SafetyCapsuleLock` rules.
#[must_use]
pub fn is_locked_app_setting_key(key: &str) -> bool {
    if key.is_empty()
        || key != key.trim()
        || key.len() > MAX_APP_CONTROL_LABEL_BYTES
        || key.starts_with('.')
        || key.ends_with('.')
        || key.contains("..")
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || key
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c) || c.is_whitespace())
    {
        return true;
    }
    let lower = key.to_ascii_lowercase();
    if crate::plugin::SAFETY_CAPSULE_LOCKED_KEYS.contains(&lower.as_str()) {
        return true;
    }
    if LOCKED_SETTING_PREFIXES.iter().any(|prefix| {
        let stem = prefix.trim_end_matches('.');
        lower == stem || lower.starts_with(prefix)
    }) {
        return true;
    }
    lower.split('.').any(|seg| {
        matches!(
            seg,
            "secret"
                | "secrets"
                | "token"
                | "tokens"
                | "password"
                | "passwd"
                | "api_key"
                | "apikey"
                | "private_key"
                | "credential"
                | "credentials"
        )
    })
}

fn scrub_text(raw: &str) -> String {
    let (val, _) = scrub_mcp_json_value(&Value::String(raw.to_owned()));
    val.as_str().map(str::to_owned).unwrap_or_default()
}

fn sanitize_bounded_text(raw: &str, max_bytes: usize) -> String {
    let scrubbed = scrub_text(raw);
    let cleaned: String = scrubbed
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .collect();
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let mut end = max_bytes;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_owned()
}

fn validate_git_ref(field: &str, value: &str) -> Result<(), McpError> {
    validate_text(field, value, MAX_APP_CONTROL_LABEL_BYTES)?;
    if value.starts_with('-')
        || value.starts_with('/')
        || value.ends_with('/')
        || value.starts_with('.')
        || value.ends_with('.')
        || value.ends_with(".lock")
        || value.contains("..")
        || value.contains("//")
        || value.contains("@{")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(McpError::FrameInvalid {
            reason: format!("{field} is not a valid safe Git ref"),
        });
    }
    Ok(())
}

fn validate_cron_expr(value: &str) -> Result<(), McpError> {
    validate_text("cron_expr", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    let fields: Vec<&str> = value.split_ascii_whitespace().collect();
    if fields.len() != 5
        || fields.iter().any(|f| {
            f.is_empty()
                || !f
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b'/' | b',' | b'-'))
        })
    {
        return Err(McpError::FrameInvalid {
            reason: "cron_expr must contain 5 standard cron fields".to_owned(),
        });
    }
    Ok(())
}

fn validate_text(field: &str, value: &str, max_bytes: usize) -> Result<(), McpError> {
    if value.trim().is_empty()
        || value != value.trim()
        || value.len() > max_bytes
        || value
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(McpError::FrameInvalid {
            reason: format!(
                "{field} must be 1..={max_bytes} trimmed bytes without control or invisible chars"
            ),
        });
    }
    Ok(())
}

fn validate_identifier(field: &str, value: &str) -> Result<(), McpError> {
    validate_text(field, value, MAX_APP_CONTROL_LABEL_BYTES)?;
    if value.starts_with('-')
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || value.chars().any(char::is_whitespace)
    {
        return Err(McpError::FrameInvalid {
            reason: format!("{field} contains forbidden path, flag, or whitespace chars"),
        });
    }
    Ok(())
}

fn validate_digest_hex(value: &str) -> Result<(), McpError> {
    if value.len() != 64
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
        || value.bytes().all(|b| b == b'0')
    {
        return Err(McpError::FrameInvalid {
            reason: "source_digest_hex must be 64 non-zero ASCII hex characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_thread_provider(field: &str, value: &str) -> Result<String, McpError> {
    validate_text(field, value, MAX_APP_CONTROL_LABEL_BYTES)?;
    let lower = value.trim().to_ascii_lowercase();
    match lower.as_str() {
        "claude" | "codex" | "cursor" | "grok" | "opencode" | "antigravity" | "acp" | "local" => {
            Ok(lower)
        }
        _ => Err(McpError::FrameInvalid {
            reason: format!(
                "{field} must be one of claude, codex, cursor, grok, opencode, antigravity, acp, local"
            ),
        }),
    }
}

fn validate_git_oid(field: &str, value: &str) -> Result<(), McpError> {
    let valid_len = value.len() == 40 || value.len() == 64;
    if !valid_len
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
        || value.bytes().all(|b| b == b'0')
    {
        return Err(McpError::FrameInvalid {
            reason: format!("{field} must be 40 or 64 non-zero ASCII hex characters"),
        });
    }
    Ok(())
}

fn validate_thread_queue_mode(value: &str) -> Result<srx_proto::ThreadQueueMode, McpError> {
    validate_text("mode", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    srx_proto::ThreadQueueMode::parse_slug(value).ok_or_else(|| McpError::FrameInvalid {
        reason: "mode must be 'steer' or 'queue'".to_owned(),
    })
}

fn validate_workspace_mode(value: &str) -> Result<&'static str, McpError> {
    validate_text("workspace_mode", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    match value.trim() {
        "inherit" => Ok("inherit"),
        "share" => Ok("share"),
        "branch" => Ok("branch"),
        _ => Err(McpError::FrameInvalid {
            reason: "workspace_mode must be 'inherit', 'share', or 'branch'".to_owned(),
        }),
    }
}

fn validate_pair_surface(value: &str) -> Result<&'static str, McpError> {
    validate_text("surface", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    match value.trim() {
        "mobile" => Ok("mobile"),
        "web" => Ok("web"),
        "tablet" => Ok("tablet"),
        "desktop" => Ok("desktop"),
        "tui" => Ok("tui"),
        _ => Err(McpError::FrameInvalid {
            reason: "surface must be one of mobile, web, tablet, desktop, or tui".to_owned(),
        }),
    }
}

fn validate_run_status(value: &str) -> Result<&'static str, McpError> {
    validate_text("status", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    match value.trim() {
        "active" => Ok("active"),
        "stopped" => Ok("stopped"),
        "completed" => Ok("completed"),
        _ => Err(McpError::FrameInvalid {
            reason: "status must be one of active, stopped, or completed".to_owned(),
        }),
    }
}

fn parse_worktree_card_state(value: &str) -> Result<srx_proto::WorktreeCardState, McpError> {
    validate_text("card_state", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    match value.trim() {
        "todo" => Ok(srx_proto::WorktreeCardState::Todo),
        "in-progress" => Ok(srx_proto::WorktreeCardState::InProgress),
        "in-review" => Ok(srx_proto::WorktreeCardState::InReview),
        "completed" => Ok(srx_proto::WorktreeCardState::Completed),
        _ => Err(McpError::FrameInvalid {
            reason: "card_state must be one of todo, in-progress, in-review, or completed"
                .to_owned(),
        }),
    }
}

fn validate_rel_path(field: &str, value: &str) -> Result<(), McpError> {
    validate_text(field, value, 512)?;
    if value.starts_with('/')
        || value.starts_with('-')
        || value.contains('\\')
        || value.contains("..")
    {
        return Err(McpError::FrameInvalid {
            reason: format!("{field} must be a relative path without '..', '\\', or leading '-'"),
        });
    }
    Ok(())
}

/// Checks a daemon-issued `file_list` cursor as opaque bounded text.
///
/// The cursor is the `rel_path` of the last entry on the previous page, and `srxd` uses it only
/// in a string comparison. Path rules such as the `..` and leading `-` checks do not apply, so a
/// page that ends on a name like `a..b` or `-x` can continue.
fn validate_cursor(value: &str) -> Result<(), McpError> {
    if value.is_empty()
        || value.len() > MAX_FILE_LIST_CURSOR_BYTES
        || value
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(McpError::FrameInvalid {
            reason: format!(
                "cursor must be 1..={MAX_FILE_LIST_CURSOR_BYTES} bytes without control or invisible chars"
            ),
        });
    }
    Ok(())
}

fn validate_chat_agent_mode(value: &str) -> Result<&'static str, McpError> {
    validate_text("agent_mode", value, MAX_APP_CONTROL_LABEL_BYTES)?;
    match value.trim().to_ascii_lowercase().as_str() {
        "build" => Ok("Build"),
        "plan" => Ok("Plan"),
        "general" => Ok("General"),
        "explore" => Ok("Explore"),
        _ => Err(McpError::FrameInvalid {
            reason: "agent_mode must be one of build, plan, general, or explore".to_owned(),
        }),
    }
}

/// Upper bound on a daemon-issued `file_list` cursor (a `rel_dir` of up to `512` bytes plus a
/// file name).
const MAX_FILE_LIST_CURSOR_BYTES: usize = 2048;
const MAX_IN_MEMORY_SUBAGENTS: usize = 16;
const MAX_IN_MEMORY_SUBAGENT_INBOX: u32 = 64;

fn check_shared_checkout_conflict(
    threads: &[AppControlThreadInfo],
    target_thread_id: &str,
) -> Result<(), McpError> {
    let Some(target) = threads.iter().find(|t| t.thread_id == target_thread_id) else {
        return Err(McpError::FrameInvalid {
            reason: format!("thread not found: {target_thread_id}"),
        });
    };
    if let Some(other) = threads.iter().find(|other| {
        other.thread_id != target_thread_id
            && other.status.eq_ignore_ascii_case("active")
            && other.worktree_id == target.worktree_id
    }) {
        return Err(McpError::PolicyDenied {
            reason: format!(
                "checkpoint file revert blocked: active peer thread '{}' shares checkout; isolate in a worktree or archive peer thread first",
                other.thread_id
            ),
        });
    }
    Ok(())
}

fn hex_digest_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Summary of one Sharbh session returned by `srx.session.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSessionInfo {
    pub session_id: String,
    pub name: String,
}

/// Summary of one managed Git worktree returned by `srx.worktree.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreeInfo {
    pub worktree_id: String,
    pub slug: String,
    pub base_ref: String,
}

/// Result returned by `srx.git.commit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlCommitResult {
    pub worktree_id: String,
    pub commit_id: String,
    pub message: String,
}

/// Result returned by `srx.schedule.create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlScheduleInfo {
    pub schedule_id: String,
    pub name: String,
    pub cron_expr: String,
}

/// Result returned by `srx.skill.install`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSkillInstallResult {
    pub skill_id: String,
    pub source_digest_hex: String,
    pub installed: bool,
}

/// Entry returned by `srx.settings.get` and `srx.settings.set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSettingEntry {
    pub key: String,
    pub value: Option<String>,
}

/// Summary of one Thread Hub thread returned by `srx.thread.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlThreadInfo {
    pub thread_id: String,
    pub title: String,
    pub provider: String,
    pub model: String,
    pub worktree_id: Option<String>,
    pub status: String,
    pub turn_count: u32,
}

/// Result returned by `srx.thread.handoff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlThreadHandoffResult {
    pub source_thread_id: String,
    pub target_thread: AppControlThreadInfo,
    pub scrubbed_summary: String,
}

/// Summary of one saved turn checkpoint returned by `srx.checkpoint.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlCheckpointInfo {
    pub checkpoint_id: String,
    pub thread_id: String,
    pub turn_index: u32,
    pub label: String,
    pub tree_oid: String,
    pub diff_summary: String,
    pub reverted: bool,
}

/// Result returned by `srx.checkpoint.revert`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlCheckpointRevertResult {
    pub checkpoint_id: String,
    pub thread_id: String,
    pub reverted_files: bool,
    pub restored_tree_oid: String,
}

/// Summary of one queued or steering prompt returned by `srx.thread.queue_*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlThreadQueueItem {
    pub item_id: String,
    pub thread_id: String,
    pub mode: String,
    pub prompt: String,
    pub delivered: bool,
}

/// Live usage and budget summary returned by `srx.usage.summary`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlUsageSummary {
    pub active_model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_usd_micros: u64,
    pub task_usd_cap_micros: u64,
    pub campaign_usd_cap_micros: u64,
    pub active_sessions: u32,
    pub active_schedules: u32,
    pub circuit_breaker_state: String,
}

/// Persisted scheduled automation record returned by `srx.schedule.list/toggle/run_now`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlScheduleRecord {
    pub automation_id: String,
    pub repo_root: String,
    pub cron_expr: String,
    pub prompt_text: String,
    pub enabled: bool,
    pub last_run_ns: Option<i64>,
    pub created_ns: i64,
}

/// Result returned by `srx.schedule.delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlScheduleDeleteResult {
    pub automation_id: String,
    pub deleted: bool,
}

/// Per-file diff stat returned inside [`AppControlWorktreeDiffSummary`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlDiffFileSummary {
    pub rel_path: String,
    pub added_lines: u32,
    pub removed_lines: u32,
    pub hunk_count: u16,
    pub binary: bool,
}

/// Worktree diff summary returned by `srx.worktree.diff_summary`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreeDiffSummary {
    pub worktree_id: String,
    pub files: Vec<AppControlDiffFileSummary>,
    pub truncated: bool,
}

/// Offline PR draft returned by `srx.worktree.pr_draft`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreePrDraft {
    pub worktree_id: String,
    pub head_branch: String,
    pub base_branch: String,
    pub title: String,
    pub body_markdown: String,
    pub files_changed: u32,
    pub insertions: u32,
    pub deletions: u32,
}

/// Result returned by `srx.worktree.remove`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreeRemoveResult {
    pub worktree_id: String,
    pub removed: bool,
}

/// Result returned by `srx.session.kill`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSessionKillResult {
    pub session_id: String,
    pub killed: bool,
}

/// Read-only approval record returned by `srx.approval.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlApprovalInfo {
    pub id: String,
    pub session_id: Option<String>,
    pub title: String,
    pub scope: String,
    pub status: String,
    pub created_ns: i64,
    pub decided_ns: Option<i64>,
}

/// Redacted paired-device record returned by `srx.pair.list` and `srx.pair.create`.
/// Intentionally omits `ticket_code` so pairing secrets never enter agent context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlPairedDevice {
    pub id: String,
    pub surface: String,
    pub approved: bool,
    pub revoked: bool,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub ticket_issued: bool,
}

/// Result returned by `srx.pair.revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlPairRevokeResult {
    pub device_id: String,
    pub revoked: bool,
}

/// One unified diff hunk returned by `srx.worktree.diff_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlDiffHunk {
    pub hunk_hash: String,
    pub old_start: u32,
    pub old_lines: u32,
    pub new_start: u32,
    pub new_lines: u32,
    pub unified_patch: String,
}

/// Per-file diff response returned by `srx.worktree.diff_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreeDiffFile {
    pub worktree_id: String,
    pub rel_path: String,
    pub hunks: Vec<AppControlDiffHunk>,
    pub truncated: bool,
}

/// Hash-anchored diff review comment returned by `srx.diff_comment.list` and `add`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlDiffComment {
    pub annotation_id: String,
    pub file_path: String,
    pub base_oid_hex: String,
    pub line_start: u32,
    pub line_end: u32,
    pub line_blake3_prefix_hex: String,
    pub trust_rank: u8,
    pub author: String,
    pub body: String,
    pub created_ns: i64,
    pub resolved: bool,
    pub session_id: Option<String>,
    pub worktree_id: Option<String>,
}

/// Result returned by `srx.diff_comment.resolve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlDiffCommentResolveResult {
    pub annotation_id: String,
    pub resolved: bool,
    pub updated: bool,
}

/// One discovered customization entry returned by `srx.customization.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlCustomizationEntry {
    pub name: String,
    pub path: String,
    pub scope: String,
    pub trigger: Option<String>,
    pub enabled: bool,
}

/// Read-only customization inventory returned by `srx.customization.list`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlCustomizationList {
    pub rules: Vec<AppControlCustomizationEntry>,
    pub skills: Vec<AppControlCustomizationEntry>,
    pub plugins: Vec<AppControlCustomizationEntry>,
    pub mcp_servers: Vec<AppControlCustomizationEntry>,
    pub hooks: Vec<AppControlCustomizationEntry>,
    pub sidecars: Vec<AppControlCustomizationEntry>,
}

/// Redacted diagnostic summary returned by `srx.diag.bundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlDiagSummary {
    pub schema_version: u32,
    pub srx_version: String,
    pub os: String,
    pub arch: String,
    pub autonomy_mode: String,
    pub sandbox_tier: String,
    pub egress_tier: String,
    pub audit_db_present: bool,
    pub audit_chain_ok: bool,
    pub audit_table_counts: BTreeMap<String, u64>,
    pub sandbox_backend: String,
    pub egress_enforcement: String,
    pub can_enforce_airgap_alone: bool,
    pub cedar_schema_valid: bool,
}

/// One directory entry returned by `srx.workspace.file_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorkspaceFileEntry {
    pub rel_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Directory listing returned by `srx.workspace.file_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorkspaceFileList {
    pub entries: Vec<AppControlWorkspaceFileEntry>,
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

/// Bounded UTF-8 file slice returned by `srx.workspace.file_read`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorkspaceFileRead {
    pub rel_path: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    pub content_utf8: String,
}

/// Git status summary returned by `srx.worktree.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreeStatus {
    pub worktree_id: String,
    pub slug: String,
    pub branch: String,
    pub path: String,
    pub exists: bool,
    pub dirty_files: u32,
    pub head_oid: Option<String>,
}

/// Fork result returned by `srx.session.fork`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSessionForkResult {
    pub new_session_id: String,
    pub parent_session_id: String,
    pub turn_index: Option<u32>,
    pub workspace_path: String,
    pub worktree_slug: Option<String>,
}

/// One background task entry returned by `srx.bg_tasks.summary`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlBgTaskEntry {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub state: String,
    pub failed: bool,
}

/// Background task rollup returned by `srx.bg_tasks.summary`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlBgTasksSummary {
    pub active_count: u16,
    pub failed_count: u16,
    pub entries: Vec<AppControlBgTaskEntry>,
    pub truncated: bool,
}

/// Configured remote machine summary returned by `srx.machine.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlMachineInfo {
    pub machine_id: String,
    pub label: String,
    pub transport: String,
    pub host: String,
    pub user: Option<String>,
    pub verified: bool,
}

/// Durable chat session summary returned by `srx.chat.list/create/update`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlChatSession {
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub repo_id: String,
    pub title: String,
    pub agent_mode: String,
    pub autonomy_mode: String,
    pub sandbox_tier: String,
    pub egress_tier: String,
    pub tainted: bool,
    pub archived: bool,
    pub created_ns: i64,
    pub updated_ns: i64,
    pub worktree_id: Option<String>,
}

/// Bounded chat node returned inside [`AppControlChatSessionDetail`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlChatNode {
    pub node_id: String,
    pub turn_index: u32,
    pub role: String,
    pub content: String,
    pub model_id: Option<String>,
    pub trust_rank: u8,
    pub tainted: bool,
    pub created_ns: i64,
}

/// Chat session detail returned by `srx.chat.get`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlChatSessionDetail {
    pub session: AppControlChatSession,
    pub node_count: usize,
    pub inbox_count: usize,
    pub nodes: Vec<AppControlChatNode>,
}

/// Result returned by `srx.chat.delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlChatDeleteResult {
    pub session_id: String,
    pub deleted: bool,
}

/// Redacted chat backend summary returned by `srx.chat.backends`.
/// Intentionally omits `keyring_ref` so credential slot names never enter agent context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlChatBackendInfo {
    pub profile_id: String,
    pub label: String,
    pub provider_id: String,
    pub trust_tier: String,
    pub available: bool,
    pub models: Vec<String>,
    pub has_keyring_ref: bool,
    pub detail: Option<String>,
}

/// Backend inventory returned by `srx.chat.backends`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlChatBackendList {
    pub egress_tier: String,
    pub backends: Vec<AppControlChatBackendInfo>,
}

/// Orchestration DAG run summary returned by `srx.run.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlRunInfo {
    pub id: String,
    pub name: String,
    pub worktree_id: Option<String>,
    pub max_depth: u32,
    pub status: String,
    pub created_ns: i64,
}

/// Orchestration DAG task summary returned by `srx.task.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlTaskInfo {
    pub id: String,
    pub run_id: String,
    pub title: String,
    pub spec: String,
    pub depends_on: Vec<String>,
    pub status: String,
    pub note: Option<String>,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Worker dispatch summary returned by `srx.worker.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorkerDispatchInfo {
    pub dispatch_id: String,
    pub run_id: String,
    pub task_id: String,
    pub worktree_id: Option<String>,
    pub session_id: Option<String>,
    pub agent: String,
    pub depth: u32,
    pub status: String,
    pub summary: Option<String>,
    pub created_ns: i64,
    pub settled_ns: Option<i64>,
}

/// Human-in-the-loop gate summary returned by `srx.gate.*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlGateInfo {
    pub id: String,
    pub run_id: String,
    pub task_id: Option<String>,
    pub question: String,
    pub options: Vec<String>,
    pub status: String,
    pub decision: Option<String>,
    pub resolved_by: Option<String>,
    pub note: Option<String>,
    pub created_ns: i64,
    pub resolved_ns: Option<i64>,
}

/// Run mailbox message returned by `srx.mailbox.send` and `srx.mailbox.check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlMailboxMessage {
    pub id: String,
    pub run_id: String,
    pub sender: String,
    pub recipient: String,
    pub body: String,
    pub read: bool,
    pub created_ns: i64,
}

/// Worktree board card summary returned by `srx.worktree.update_card`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWorktreeCardInfo {
    pub id: String,
    pub slug: String,
    pub branch: String,
    pub card_state: String,
    pub updated_ns: i64,
}

/// Wakeup rule summary returned by `srx.wakeup.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWakeupRule {
    pub wakeup_id: String,
    pub workspace_id: String,
    pub task_id: String,
    pub trigger_kind: String,
    pub predicate_jcs: String,
    pub max_fires: u32,
    pub cooldown_secs: u32,
    pub deadline_ns: Option<i64>,
    pub enabled: bool,
    pub breaker_paused: bool,
    pub last_eval_ns: i64,
    pub last_decision_code: String,
    pub consecutive_skips: u32,
    pub pass_count: u32,
    pub next_fire_ns: Option<i64>,
    pub created_ns: i64,
}

/// Wakeup decision explanation returned by `srx.wakeup.explain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlWakeupExplain {
    pub wakeup_id: String,
    pub last_decision_code: String,
    pub pass_count: u32,
    pub workspace_hour_fires: u32,
    pub breaker_paused: bool,
}

/// Autopilot schedule explanation returned by `srx.autopilot.explain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlAutopilotExplain {
    pub automation_id: String,
    pub timezone: Option<String>,
    pub last_scheduled_utc_ns: Option<i64>,
    pub max_usd_per_day_micro_usd: Option<u64>,
    pub draft_only: bool,
    pub paused_reason: Option<String>,
}

/// Delegated subagent summary returned by `srx.subagent.list/spawn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSubagentInfo {
    pub conversation_id: String,
    pub type_name: String,
    pub role: String,
    pub state: String,
    pub workspace_mode: String,
    pub inbox_len: u32,
    pub created_ns: i64,
}

/// Result returned by `srx.subagent.message`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSubagentMessageResult {
    pub conversation_id: String,
    pub inbox_len: u32,
}

/// Result returned by `srx.subagent.kill`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlSubagentKillResult {
    pub killed_count: u32,
}

/// Caller security context evaluated before every app-control tool call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppControlCallContext {
    pub session_id: SessionId,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub agent_mode: AgentMode,
    pub source_trust_rank: TrustRank,
    pub tainted_by_untrusted_read: bool,
    pub human_approved: bool,
    pub surface_kind: SurfaceKind,
    pub now_ns: i64,
}

/// Immutable audit record emitted for every app-control invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppControlReceipt {
    pub receipt_id: u64,
    pub tool_name: String,
    pub action_risk: ActionRisk,
    pub allowed: bool,
    pub reason: String,
    pub args_digest: [u8; 32],
    pub timestamp_ns: i64,
}

/// First-party backend executed after policy and argument checks succeed.
pub trait AppControlBackend: Send + Sync {
    fn list_sessions(&self) -> Result<Vec<AppControlSessionInfo>, McpError>;
    fn create_session(&self, name: &str) -> Result<AppControlSessionInfo, McpError>;
    fn list_worktrees(&self) -> Result<Vec<AppControlWorktreeInfo>, McpError>;
    fn create_worktree(
        &self,
        slug: &str,
        base_ref: &str,
    ) -> Result<AppControlWorktreeInfo, McpError>;
    fn git_commit(
        &self,
        worktree_id: &str,
        message: &str,
    ) -> Result<AppControlCommitResult, McpError>;
    fn create_schedule(
        &self,
        name: &str,
        cron_expr: &str,
        prompt: &str,
    ) -> Result<AppControlScheduleInfo, McpError>;
    fn install_skill(
        &self,
        skill_id: &str,
        source_digest_hex: &str,
    ) -> Result<AppControlSkillInstallResult, McpError>;
    fn get_setting(&self, key: &str) -> Result<AppControlSettingEntry, McpError>;
    fn set_setting(&self, key: &str, value: &str) -> Result<AppControlSettingEntry, McpError>;
    fn protocol_surface(&self) -> Result<srx_proto::ProtocolSurfaceState, McpError> {
        Ok(srx_proto::ProtocolSurfaceState::default())
    }
    fn list_threads(&self) -> Result<Vec<AppControlThreadInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.list".to_owned(),
        })
    }
    fn create_thread(
        &self,
        _title: &str,
        _provider: &str,
        _model: &str,
        _worktree_id: Option<&str>,
        _branch: Option<&str>,
    ) -> Result<AppControlThreadInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.create".to_owned(),
        })
    }
    fn handoff_thread(
        &self,
        _source_thread_id: &str,
        _target_provider: &str,
        _target_model: &str,
        _summary: Option<&str>,
        _create_worktree: bool,
    ) -> Result<AppControlThreadHandoffResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.handoff".to_owned(),
        })
    }
    fn list_checkpoints(
        &self,
        _thread_id: &str,
    ) -> Result<Vec<AppControlCheckpointInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.checkpoint.list".to_owned(),
        })
    }
    fn create_checkpoint(
        &self,
        _thread_id: &str,
        _turn_index: u32,
        _label: Option<&str>,
    ) -> Result<AppControlCheckpointInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.checkpoint.create".to_owned(),
        })
    }
    fn revert_checkpoint(
        &self,
        _thread_id: &str,
        _checkpoint_id: &str,
        _revert_files: bool,
        _expected_tree_oid: Option<&str>,
    ) -> Result<AppControlCheckpointRevertResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.checkpoint.revert".to_owned(),
        })
    }
    fn archive_thread(&self, _thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.archive".to_owned(),
        })
    }
    fn settle_thread(&self, _thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.settle".to_owned(),
        })
    }
    fn unsettle_thread(&self, _thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.unsettle".to_owned(),
        })
    }
    fn switch_thread_model(
        &self,
        _thread_id: &str,
        _provider: &str,
        _model: &str,
        _reason: Option<&str>,
    ) -> Result<AppControlThreadInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.switch_model".to_owned(),
        })
    }
    fn push_thread_queue(
        &self,
        _thread_id: &str,
        _mode: srx_proto::ThreadQueueMode,
        _prompt: &str,
    ) -> Result<AppControlThreadQueueItem, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.queue_push".to_owned(),
        })
    }
    fn list_thread_queue(
        &self,
        _thread_id: &str,
    ) -> Result<Vec<AppControlThreadQueueItem>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.thread.queue_list".to_owned(),
        })
    }
    fn usage_summary(&self) -> Result<AppControlUsageSummary, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.usage.summary".to_owned(),
        })
    }
    fn list_schedules(&self) -> Result<Vec<AppControlScheduleRecord>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.schedule.list".to_owned(),
        })
    }
    fn toggle_schedule(
        &self,
        _automation_id: &str,
        _enabled: bool,
    ) -> Result<AppControlScheduleRecord, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.schedule.toggle".to_owned(),
        })
    }
    fn delete_schedule(
        &self,
        _automation_id: &str,
    ) -> Result<AppControlScheduleDeleteResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.schedule.delete".to_owned(),
        })
    }
    fn run_schedule_now(&self, _automation_id: &str) -> Result<AppControlScheduleRecord, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.schedule.run_now".to_owned(),
        })
    }
    fn list_subagents(&self) -> Result<Vec<AppControlSubagentInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.subagent.list".to_owned(),
        })
    }
    fn spawn_subagent(
        &self,
        _type_name: &str,
        _role: &str,
        _prompt: &str,
        _workspace_mode: Option<&str>,
    ) -> Result<AppControlSubagentInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.subagent.spawn".to_owned(),
        })
    }
    fn message_subagent(
        &self,
        _conversation_id: &str,
        _message: &str,
    ) -> Result<AppControlSubagentMessageResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.subagent.message".to_owned(),
        })
    }
    fn kill_subagent(
        &self,
        _conversation_id: Option<&str>,
        _kill_all: bool,
    ) -> Result<AppControlSubagentKillResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.subagent.kill".to_owned(),
        })
    }
    fn worktree_diff_summary(
        &self,
        _worktree_id: &str,
        _base_ref: Option<&str>,
    ) -> Result<AppControlWorktreeDiffSummary, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worktree.diff_summary".to_owned(),
        })
    }
    fn worktree_pr_draft(
        &self,
        _worktree_id: &str,
        _base_branch: Option<&str>,
        _title: Option<&str>,
    ) -> Result<AppControlWorktreePrDraft, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worktree.pr_draft".to_owned(),
        })
    }
    fn remove_worktree(
        &self,
        _worktree_id: &str,
        _force: bool,
    ) -> Result<AppControlWorktreeRemoveResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worktree.remove".to_owned(),
        })
    }
    fn kill_session(&self, _session_id: &str) -> Result<AppControlSessionKillResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.session.kill".to_owned(),
        })
    }
    fn list_approvals(&self) -> Result<Vec<AppControlApprovalInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.approval.list".to_owned(),
        })
    }
    fn list_paired_devices(&self) -> Result<Vec<AppControlPairedDevice>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.pair.list".to_owned(),
        })
    }
    fn create_pair(
        &self,
        _surface: &str,
        _ttl_secs: Option<u32>,
    ) -> Result<AppControlPairedDevice, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.pair.create".to_owned(),
        })
    }
    fn revoke_pair(&self, _device_id: &str) -> Result<AppControlPairRevokeResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.pair.revoke".to_owned(),
        })
    }
    fn worktree_diff_file(
        &self,
        _worktree_id: &str,
        _rel_path: &str,
        _base_ref: Option<&str>,
    ) -> Result<AppControlWorktreeDiffFile, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worktree.diff_file".to_owned(),
        })
    }
    fn list_diff_comments(
        &self,
        _file_path: Option<&str>,
        _session_id: Option<&str>,
        _worktree_id: Option<&str>,
    ) -> Result<Vec<AppControlDiffComment>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.diff_comment.list".to_owned(),
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn add_diff_comment(
        &self,
        _worktree_id: Option<&str>,
        _file_path: &str,
        _content_hash: &str,
        _line_start: u32,
        _line_end: u32,
        _author: &str,
        _body: &str,
        _session_id: Option<&str>,
    ) -> Result<AppControlDiffComment, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.diff_comment.add".to_owned(),
        })
    }
    fn resolve_diff_comment(
        &self,
        _annotation_id: &str,
        _resolved: bool,
    ) -> Result<AppControlDiffCommentResolveResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.diff_comment.resolve".to_owned(),
        })
    }
    fn list_customizations(&self) -> Result<AppControlCustomizationList, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.customization.list".to_owned(),
        })
    }
    fn diag_bundle(&self) -> Result<AppControlDiagSummary, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.diag.bundle".to_owned(),
        })
    }
    fn workspace_file_list(
        &self,
        _worktree_id: &str,
        _rel_dir: &str,
        _limit: u16,
        _cursor: Option<&str>,
    ) -> Result<AppControlWorkspaceFileList, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.workspace.file_list".to_owned(),
        })
    }
    fn workspace_file_read(
        &self,
        _worktree_id: &str,
        _rel_path: &str,
        _offset: u64,
        _max_bytes: u32,
    ) -> Result<AppControlWorkspaceFileRead, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.workspace.file_read".to_owned(),
        })
    }
    fn worktree_status(&self, _worktree_id: &str) -> Result<AppControlWorktreeStatus, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worktree.status".to_owned(),
        })
    }
    fn fork_session(
        &self,
        _session_id: &str,
        _turn_index: Option<u32>,
        _isolated_worktree: bool,
        _worktree_slug: Option<&str>,
    ) -> Result<AppControlSessionForkResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.session.fork".to_owned(),
        })
    }
    fn bg_tasks_summary(
        &self,
        _include_completed: bool,
        _limit: u16,
    ) -> Result<AppControlBgTasksSummary, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.bg_tasks.summary".to_owned(),
        })
    }
    fn list_machines(&self) -> Result<Vec<AppControlMachineInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.machine.list".to_owned(),
        })
    }
    fn list_chat_sessions(
        &self,
        _include_archived: bool,
    ) -> Result<Vec<AppControlChatSession>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.chat.list".to_owned(),
        })
    }
    fn create_chat_session(
        &self,
        _title: Option<&str>,
        _agent_mode: Option<&str>,
        _parent_session_id: Option<&str>,
        _worktree_id: Option<&str>,
    ) -> Result<AppControlChatSession, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.chat.create".to_owned(),
        })
    }
    fn get_chat_session(&self, _session_id: &str) -> Result<AppControlChatSessionDetail, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.chat.get".to_owned(),
        })
    }
    fn update_chat_session(
        &self,
        _session_id: &str,
        _title: Option<&str>,
        _archived: Option<bool>,
        _agent_mode: Option<&str>,
    ) -> Result<AppControlChatSession, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.chat.update".to_owned(),
        })
    }
    fn delete_chat_session(
        &self,
        _session_id: &str,
    ) -> Result<AppControlChatDeleteResult, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.chat.delete".to_owned(),
        })
    }
    fn list_chat_backends(&self) -> Result<AppControlChatBackendList, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.chat.backends".to_owned(),
        })
    }
    fn list_runs(&self) -> Result<Vec<AppControlRunInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.run.list".to_owned(),
        })
    }
    fn create_run(
        &self,
        _name: &str,
        _worktree_id: Option<&str>,
        _max_depth: Option<u32>,
    ) -> Result<AppControlRunInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.run.create".to_owned(),
        })
    }
    fn update_run(&self, _run_id: &str, _status: &str) -> Result<AppControlRunInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.run.update".to_owned(),
        })
    }
    fn list_tasks(&self, _run_id: &str) -> Result<Vec<AppControlTaskInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.task.list".to_owned(),
        })
    }
    fn create_task(
        &self,
        _run_id: &str,
        _title: &str,
        _spec: &str,
        _depends_on: &[String],
    ) -> Result<AppControlTaskInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.task.create".to_owned(),
        })
    }
    fn list_workers(&self, _run_id: &str) -> Result<Vec<AppControlWorkerDispatchInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worker.list".to_owned(),
        })
    }
    fn list_gates(&self, _run_id: &str) -> Result<Vec<AppControlGateInfo>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.gate.list".to_owned(),
        })
    }
    fn create_gate(
        &self,
        _run_id: &str,
        _task_id: Option<&str>,
        _question: &str,
        _options: &[String],
    ) -> Result<AppControlGateInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.gate.create".to_owned(),
        })
    }
    fn send_mailbox(
        &self,
        _run_id: &str,
        _sender: &str,
        _recipient: &str,
        _body: &str,
    ) -> Result<AppControlMailboxMessage, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.mailbox.send".to_owned(),
        })
    }
    fn check_mailbox(
        &self,
        _run_id: &str,
        _recipient: &str,
    ) -> Result<Vec<AppControlMailboxMessage>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.mailbox.check".to_owned(),
        })
    }
    fn update_worktree_card(
        &self,
        _worktree_id: &str,
        _card_state: srx_proto::WorktreeCardState,
    ) -> Result<AppControlWorktreeCardInfo, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.worktree.update_card".to_owned(),
        })
    }
    fn list_wakeups(&self, _workspace_id: &str) -> Result<Vec<AppControlWakeupRule>, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.wakeup.list".to_owned(),
        })
    }
    fn explain_wakeup(&self, _wakeup_id: &str) -> Result<AppControlWakeupExplain, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.wakeup.explain".to_owned(),
        })
    }
    fn explain_autopilot(
        &self,
        _automation_id: &str,
    ) -> Result<AppControlAutopilotExplain, McpError> {
        Err(McpError::ToolNotFound {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            tool_name: "srx.autopilot.explain".to_owned(),
        })
    }
}

#[derive(Default)]
struct InMemoryBackendState {
    next_id: u64,
    sessions: Vec<AppControlSessionInfo>,
    worktrees: Vec<AppControlWorktreeInfo>,
    commits: Vec<AppControlCommitResult>,
    schedules: Vec<AppControlScheduleInfo>,
    schedule_records: Vec<AppControlScheduleRecord>,
    subagents: Vec<AppControlSubagentInfo>,
    approvals: Vec<AppControlApprovalInfo>,
    paired_devices: Vec<AppControlPairedDevice>,
    diff_comments: Vec<AppControlDiffComment>,
    machines: Vec<AppControlMachineInfo>,
    chat_sessions: Vec<AppControlChatSession>,
    runs: Vec<AppControlRunInfo>,
    tasks: Vec<AppControlTaskInfo>,
    workers: Vec<AppControlWorkerDispatchInfo>,
    gates: Vec<AppControlGateInfo>,
    mailbox: Vec<AppControlMailboxMessage>,
    worktree_cards: BTreeMap<String, String>,
    wakeups: Vec<AppControlWakeupRule>,
    skills: Vec<AppControlSkillInstallResult>,
    settings: BTreeMap<String, String>,
    threads: Vec<AppControlThreadInfo>,
    checkpoints: Vec<AppControlCheckpointInfo>,
    thread_queue: Vec<AppControlThreadQueueItem>,
    protocol_surface: srx_proto::ProtocolSurfaceState,
}

/// Bounded in-memory [`AppControlBackend`] for tests, dry runs, and standalone embedding.
pub struct InMemoryAppControlBackend {
    state: Mutex<InMemoryBackendState>,
}

impl Default for InMemoryAppControlBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAppControlBackend {
    /// Creates an empty bounded in-memory app-control backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(InMemoryBackendState::default()),
        }
    }

    /// Replaces the in-memory protocol surface projection after sanitization.
    pub fn set_protocol_surface(
        &self,
        state: srx_proto::ProtocolSurfaceState,
    ) -> Result<(), McpError> {
        self.lock_state()?.protocol_surface =
            srx_proto::ProtocolSurfaceState::sanitized_from(state);
        Ok(())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, InMemoryBackendState>, McpError> {
        self.state.lock().map_err(|_| McpError::TransportFailed {
            detail: "app-control backend lock poisoned".to_owned(),
        })
    }

    fn next_id(st: &mut InMemoryBackendState, prefix: &str) -> String {
        st.next_id = st.next_id.saturating_add(1);
        format!("{prefix}-{}", st.next_id)
    }

    fn check_cap(len: usize, label: &str) -> Result<(), McpError> {
        if len >= MAX_APP_CONTROL_LIST_ITEMS {
            return Err(McpError::PolicyDenied {
                reason: format!("{label} limit {MAX_APP_CONTROL_LIST_ITEMS} reached"),
            });
        }
        Ok(())
    }
}

impl AppControlBackend for InMemoryAppControlBackend {
    fn list_sessions(&self) -> Result<Vec<AppControlSessionInfo>, McpError> {
        Ok(self.lock_state()?.sessions.clone())
    }

    fn create_session(&self, name: &str) -> Result<AppControlSessionInfo, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.sessions.len(), "sessions")?;
        let item = AppControlSessionInfo {
            session_id: Self::next_id(&mut st, "sess"),
            name: scrub_text(name),
        };
        st.sessions.push(item.clone());
        Ok(item)
    }

    fn list_worktrees(&self) -> Result<Vec<AppControlWorktreeInfo>, McpError> {
        Ok(self.lock_state()?.worktrees.clone())
    }

    fn create_worktree(
        &self,
        slug: &str,
        base_ref: &str,
    ) -> Result<AppControlWorktreeInfo, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.worktrees.len(), "worktrees")?;
        let item = AppControlWorktreeInfo {
            worktree_id: Self::next_id(&mut st, "wt"),
            slug: slug.to_owned(),
            base_ref: base_ref.to_owned(),
        };
        st.worktrees.push(item.clone());
        Ok(item)
    }

    fn git_commit(
        &self,
        worktree_id: &str,
        message: &str,
    ) -> Result<AppControlCommitResult, McpError> {
        let mut st = self.lock_state()?;
        if !st.worktrees.iter().any(|w| w.worktree_id == worktree_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("unknown worktree_id '{worktree_id}'"),
            });
        }
        Self::check_cap(st.commits.len(), "commits")?;
        let id = Self::next_id(&mut st, "commit");
        let item = AppControlCommitResult {
            worktree_id: worktree_id.to_owned(),
            commit_id: id,
            message: scrub_text(message),
        };
        st.commits.push(item.clone());
        Ok(item)
    }

    fn create_schedule(
        &self,
        name: &str,
        cron_expr: &str,
        prompt: &str,
    ) -> Result<AppControlScheduleInfo, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.schedules.len(), "schedules")?;
        let schedule_id = Self::next_id(&mut st, "sched");
        let created_ns = i64::try_from(st.next_id).unwrap_or(1);
        let item = AppControlScheduleInfo {
            schedule_id: schedule_id.clone(),
            name: scrub_text(name),
            cron_expr: cron_expr.to_owned(),
        };
        st.schedules.push(item.clone());
        st.schedule_records.push(AppControlScheduleRecord {
            automation_id: schedule_id,
            repo_root: "/workspace".to_owned(),
            cron_expr: cron_expr.to_owned(),
            prompt_text: scrub_text(prompt),
            enabled: true,
            last_run_ns: None,
            created_ns,
        });
        Ok(item)
    }

    fn install_skill(
        &self,
        skill_id: &str,
        source_digest_hex: &str,
    ) -> Result<AppControlSkillInstallResult, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.skills.len(), "skills")?;
        let item = AppControlSkillInstallResult {
            skill_id: skill_id.to_owned(),
            source_digest_hex: source_digest_hex.to_ascii_lowercase(),
            installed: true,
        };
        st.skills.push(item.clone());
        Ok(item)
    }

    fn get_setting(&self, key: &str) -> Result<AppControlSettingEntry, McpError> {
        if is_locked_app_setting_key(key) {
            return Err(McpError::PolicyDenied {
                reason: format!("setting '{key}' is locked by SafetyCapsuleLock"),
            });
        }
        let st = self.lock_state()?;
        Ok(AppControlSettingEntry {
            key: key.to_owned(),
            value: st.settings.get(key).cloned(),
        })
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<AppControlSettingEntry, McpError> {
        if is_locked_app_setting_key(key) {
            return Err(McpError::PolicyDenied {
                reason: format!("setting '{key}' is locked by SafetyCapsuleLock"),
            });
        }
        let mut st = self.lock_state()?;
        if !st.settings.contains_key(key) {
            Self::check_cap(st.settings.len(), "settings")?;
        }
        let scrubbed_value = scrub_text(value);
        st.settings.insert(key.to_owned(), scrubbed_value.clone());
        Ok(AppControlSettingEntry {
            key: key.to_owned(),
            value: Some(scrubbed_value),
        })
    }

    fn protocol_surface(&self) -> Result<srx_proto::ProtocolSurfaceState, McpError> {
        Ok(srx_proto::ProtocolSurfaceState::sanitized_from(
            self.lock_state()?.protocol_surface.clone(),
        ))
    }

    fn list_threads(&self) -> Result<Vec<AppControlThreadInfo>, McpError> {
        Ok(self.lock_state()?.threads.clone())
    }

    fn create_thread(
        &self,
        title: &str,
        provider: &str,
        model: &str,
        worktree_id: Option<&str>,
        _branch: Option<&str>,
    ) -> Result<AppControlThreadInfo, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.threads.len(), "threads")?;
        let item = AppControlThreadInfo {
            thread_id: Self::next_id(&mut st, "thr"),
            title: scrub_text(title),
            provider: provider.to_owned(),
            model: scrub_text(model),
            worktree_id: worktree_id.map(str::to_owned),
            status: "active".to_owned(),
            turn_count: 0,
        };
        st.threads.push(item.clone());
        Ok(item)
    }

    fn handoff_thread(
        &self,
        source_thread_id: &str,
        target_provider: &str,
        target_model: &str,
        summary: Option<&str>,
        create_worktree: bool,
    ) -> Result<AppControlThreadHandoffResult, McpError> {
        let mut st = self.lock_state()?;
        let Some(source) = st
            .threads
            .iter()
            .find(|t| t.thread_id == source_thread_id)
            .cloned()
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {source_thread_id}"),
            });
        };
        Self::check_cap(st.threads.len(), "threads")?;
        let id = Self::next_id(&mut st, "thr");
        let worktree_id = if create_worktree {
            Some(format!("wt-handoff-{}", st.next_id))
        } else {
            source.worktree_id
        };
        let target_thread = AppControlThreadInfo {
            thread_id: id,
            title: format!("{} ({target_provider})", source.title),
            provider: target_provider.to_owned(),
            model: scrub_text(target_model),
            worktree_id,
            status: "active".to_owned(),
            turn_count: 0,
        };
        let scrubbed_summary = summary.map(scrub_text).unwrap_or_default();
        st.threads.push(target_thread.clone());
        Ok(AppControlThreadHandoffResult {
            source_thread_id: source.thread_id,
            target_thread,
            scrubbed_summary,
        })
    }

    fn list_checkpoints(&self, thread_id: &str) -> Result<Vec<AppControlCheckpointInfo>, McpError> {
        let st = self.lock_state()?;
        if !st.threads.iter().any(|t| t.thread_id == thread_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        }
        Ok(st
            .checkpoints
            .iter()
            .filter(|c| c.thread_id == thread_id)
            .cloned()
            .collect())
    }

    fn create_checkpoint(
        &self,
        thread_id: &str,
        turn_index: u32,
        label: Option<&str>,
    ) -> Result<AppControlCheckpointInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(t_idx) = st.threads.iter().position(|t| t.thread_id == thread_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        };
        Self::check_cap(st.checkpoints.len(), "checkpoints")?;
        let checkpoint_id = Self::next_id(&mut st, "cp");
        let label_clean = label
            .map(scrub_text)
            .unwrap_or_else(|| "turn checkpoint".to_owned());
        let seed = format!("{thread_id}:{turn_index}:{label_clean}:{checkpoint_id}");
        let digest = hex_digest_bytes(seed.as_bytes());
        let tree_oid = hex_encode(&digest[..20]);
        let item = AppControlCheckpointInfo {
            checkpoint_id,
            thread_id: thread_id.to_owned(),
            turn_index,
            label: label_clean,
            tree_oid,
            diff_summary: "in-memory checkpoint".to_owned(),
            reverted: false,
        };
        st.threads[t_idx].turn_count = st.threads[t_idx].turn_count.max(turn_index);
        st.checkpoints.push(item.clone());
        Ok(item)
    }

    fn revert_checkpoint(
        &self,
        thread_id: &str,
        checkpoint_id: &str,
        revert_files: bool,
        expected_tree_oid: Option<&str>,
    ) -> Result<AppControlCheckpointRevertResult, McpError> {
        let mut st = self.lock_state()?;
        if !st.threads.iter().any(|t| t.thread_id == thread_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        }
        let Some(cp_idx) = st
            .checkpoints
            .iter()
            .position(|c| c.checkpoint_id == checkpoint_id && c.thread_id == thread_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("checkpoint not found: {checkpoint_id}"),
            });
        };
        if revert_files {
            check_shared_checkout_conflict(&st.threads, thread_id)?;
            if let Some(expected) = expected_tree_oid {
                let latest = st
                    .checkpoints
                    .iter()
                    .rev()
                    .find(|c| c.thread_id == thread_id)
                    .map(|c| c.tree_oid.as_str());
                if latest != Some(expected) {
                    return Err(McpError::FrameInvalid {
                        reason: "checkpoint revert conflict: expected_tree_oid mismatch".to_owned(),
                    });
                }
            }
        }
        let restored_tree_oid = st.checkpoints[cp_idx].tree_oid.clone();
        st.checkpoints[cp_idx].reverted = true;
        Ok(AppControlCheckpointRevertResult {
            checkpoint_id: checkpoint_id.to_owned(),
            thread_id: thread_id.to_owned(),
            reverted_files: revert_files,
            restored_tree_oid,
        })
    }

    fn archive_thread(&self, thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(thr) = st.threads.iter_mut().find(|t| t.thread_id == thread_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        };
        thr.status = "archived".to_owned();
        Ok(thr.clone())
    }

    fn settle_thread(&self, thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(thr) = st.threads.iter_mut().find(|t| t.thread_id == thread_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        };
        if thr.status == "archived" {
            return Err(McpError::FrameInvalid {
                reason: format!("cannot settle archived thread: {thread_id}"),
            });
        }
        thr.status = "settled".to_owned();
        Ok(thr.clone())
    }

    fn unsettle_thread(&self, thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(thr) = st.threads.iter_mut().find(|t| t.thread_id == thread_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        };
        if thr.status == "archived" {
            return Err(McpError::FrameInvalid {
                reason: format!("cannot unsettle archived thread: {thread_id}"),
            });
        }
        thr.status = "active".to_owned();
        Ok(thr.clone())
    }

    fn switch_thread_model(
        &self,
        thread_id: &str,
        provider: &str,
        model: &str,
        _reason: Option<&str>,
    ) -> Result<AppControlThreadInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(thr) = st.threads.iter_mut().find(|t| t.thread_id == thread_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        };
        thr.provider = provider.to_owned();
        thr.model = scrub_text(model);
        Ok(thr.clone())
    }

    fn push_thread_queue(
        &self,
        thread_id: &str,
        mode: srx_proto::ThreadQueueMode,
        prompt: &str,
    ) -> Result<AppControlThreadQueueItem, McpError> {
        let mut st = self.lock_state()?;
        let Some(thr_idx) = st.threads.iter().position(|t| t.thread_id == thread_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        };
        if st.threads[thr_idx].status == "archived" {
            return Err(McpError::FrameInvalid {
                reason: format!("cannot send or queue prompt on archived thread: {thread_id}"),
            });
        }
        Self::check_cap(st.thread_queue.len(), "thread_queue")?;
        if st.threads[thr_idx].status == "settled" {
            st.threads[thr_idx].status = "active".to_owned();
        }
        let item = AppControlThreadQueueItem {
            item_id: Self::next_id(&mut st, "tq"),
            thread_id: thread_id.to_owned(),
            mode: mode.as_str().to_owned(),
            prompt: scrub_text(prompt),
            delivered: false,
        };
        st.thread_queue.push(item.clone());
        Ok(item)
    }

    fn list_thread_queue(
        &self,
        thread_id: &str,
    ) -> Result<Vec<AppControlThreadQueueItem>, McpError> {
        let st = self.lock_state()?;
        if !st.threads.iter().any(|t| t.thread_id == thread_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("thread not found: {thread_id}"),
            });
        }
        Ok(st
            .thread_queue
            .iter()
            .filter(|q| q.thread_id == thread_id)
            .cloned()
            .collect())
    }

    fn usage_summary(&self) -> Result<AppControlUsageSummary, McpError> {
        let st = self.lock_state()?;
        Ok(AppControlUsageSummary {
            active_model: "local-default".to_owned(),
            prompt_tokens: 0,
            completion_tokens: 0,
            total_usd_micros: 0,
            task_usd_cap_micros: 0,
            campaign_usd_cap_micros: 0,
            active_sessions: u32::try_from(st.sessions.len()).unwrap_or(u32::MAX),
            active_schedules: u32::try_from(
                st.schedule_records.iter().filter(|r| r.enabled).count(),
            )
            .unwrap_or(u32::MAX),
            circuit_breaker_state: "closed".to_owned(),
        })
    }

    fn list_schedules(&self) -> Result<Vec<AppControlScheduleRecord>, McpError> {
        Ok(self.lock_state()?.schedule_records.clone())
    }

    fn toggle_schedule(
        &self,
        automation_id: &str,
        enabled: bool,
    ) -> Result<AppControlScheduleRecord, McpError> {
        let mut st = self.lock_state()?;
        let Some(rec) = st
            .schedule_records
            .iter_mut()
            .find(|r| r.automation_id == automation_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("schedule not found: {automation_id}"),
            });
        };
        rec.enabled = enabled;
        Ok(rec.clone())
    }

    fn delete_schedule(
        &self,
        automation_id: &str,
    ) -> Result<AppControlScheduleDeleteResult, McpError> {
        let mut st = self.lock_state()?;
        let before = st.schedule_records.len();
        st.schedule_records
            .retain(|r| r.automation_id != automation_id);
        st.schedules.retain(|s| s.schedule_id != automation_id);
        let deleted = st.schedule_records.len() < before;
        Ok(AppControlScheduleDeleteResult {
            automation_id: automation_id.to_owned(),
            deleted,
        })
    }

    fn run_schedule_now(&self, automation_id: &str) -> Result<AppControlScheduleRecord, McpError> {
        let mut st = self.lock_state()?;
        let run_ns = i64::try_from(st.next_id.saturating_add(1)).unwrap_or(1);
        st.next_id = st.next_id.saturating_add(1);
        let Some(rec) = st
            .schedule_records
            .iter_mut()
            .find(|r| r.automation_id == automation_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("schedule not found: {automation_id}"),
            });
        };
        rec.last_run_ns = Some(run_ns);
        Ok(rec.clone())
    }

    fn list_subagents(&self) -> Result<Vec<AppControlSubagentInfo>, McpError> {
        Ok(self.lock_state()?.subagents.clone())
    }

    fn spawn_subagent(
        &self,
        type_name: &str,
        role: &str,
        prompt: &str,
        workspace_mode: Option<&str>,
    ) -> Result<AppControlSubagentInfo, McpError> {
        let mut st = self.lock_state()?;
        if st.subagents.len() >= MAX_IN_MEMORY_SUBAGENTS {
            return Err(McpError::PolicyDenied {
                reason: format!("active subagent cap reached ({MAX_IN_MEMORY_SUBAGENTS})"),
            });
        }
        let mode = workspace_mode.unwrap_or("inherit");
        let _ = scrub_text(prompt);
        let conversation_id = Self::next_id(&mut st, "sa");
        let item = AppControlSubagentInfo {
            conversation_id,
            type_name: type_name.to_owned(),
            role: scrub_text(role),
            state: "running".to_owned(),
            workspace_mode: mode.to_owned(),
            inbox_len: 1,
            created_ns: i64::try_from(st.next_id).unwrap_or(1),
        };
        st.subagents.push(item.clone());
        Ok(item)
    }

    fn message_subagent(
        &self,
        conversation_id: &str,
        message: &str,
    ) -> Result<AppControlSubagentMessageResult, McpError> {
        let _ = scrub_text(message);
        let mut st = self.lock_state()?;
        let Some(sa) = st
            .subagents
            .iter_mut()
            .find(|s| s.conversation_id == conversation_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("subagent not found: {conversation_id}"),
            });
        };
        if sa.inbox_len >= MAX_IN_MEMORY_SUBAGENT_INBOX {
            return Err(McpError::PolicyDenied {
                reason: format!("subagent inbox cap reached ({MAX_IN_MEMORY_SUBAGENT_INBOX})"),
            });
        }
        sa.inbox_len = sa.inbox_len.saturating_add(1);
        Ok(AppControlSubagentMessageResult {
            conversation_id: sa.conversation_id.clone(),
            inbox_len: sa.inbox_len,
        })
    }

    fn kill_subagent(
        &self,
        conversation_id: Option<&str>,
        kill_all: bool,
    ) -> Result<AppControlSubagentKillResult, McpError> {
        let mut st = self.lock_state()?;
        let killed_count = if kill_all {
            let count = st.subagents.len();
            st.subagents.clear();
            u32::try_from(count).unwrap_or(u32::MAX)
        } else if let Some(cid) = conversation_id {
            let before = st.subagents.len();
            st.subagents.retain(|s| s.conversation_id != cid);
            u32::try_from(before.saturating_sub(st.subagents.len())).unwrap_or(0)
        } else {
            0
        };
        Ok(AppControlSubagentKillResult { killed_count })
    }

    fn worktree_diff_summary(
        &self,
        worktree_id: &str,
        _base_ref: Option<&str>,
    ) -> Result<AppControlWorktreeDiffSummary, McpError> {
        let st = self.lock_state()?;
        if !st
            .worktrees
            .iter()
            .any(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
        {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        }
        Ok(AppControlWorktreeDiffSummary {
            worktree_id: worktree_id.to_owned(),
            files: Vec::new(),
            truncated: false,
        })
    }

    fn worktree_pr_draft(
        &self,
        worktree_id: &str,
        base_branch: Option<&str>,
        title: Option<&str>,
    ) -> Result<AppControlWorktreePrDraft, McpError> {
        let st = self.lock_state()?;
        let Some(wt) = st
            .worktrees
            .iter()
            .find(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        };
        let draft_title = title
            .map(scrub_text)
            .unwrap_or_else(|| format!("Draft: {}", wt.slug));
        Ok(AppControlWorktreePrDraft {
            worktree_id: wt.worktree_id.clone(),
            head_branch: format!("wt/{}", wt.slug),
            base_branch: base_branch.unwrap_or("main").to_owned(),
            title: draft_title,
            body_markdown: "Offline draft summary.".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
        })
    }

    fn remove_worktree(
        &self,
        worktree_id: &str,
        _force: bool,
    ) -> Result<AppControlWorktreeRemoveResult, McpError> {
        let mut st = self.lock_state()?;
        let before = st.worktrees.len();
        st.worktrees
            .retain(|w| w.worktree_id != worktree_id && w.slug != worktree_id);
        Ok(AppControlWorktreeRemoveResult {
            worktree_id: worktree_id.to_owned(),
            removed: st.worktrees.len() < before,
        })
    }

    fn kill_session(&self, session_id: &str) -> Result<AppControlSessionKillResult, McpError> {
        let mut st = self.lock_state()?;
        let before = st.sessions.len();
        st.sessions.retain(|s| s.session_id != session_id);
        Ok(AppControlSessionKillResult {
            session_id: session_id.to_owned(),
            killed: st.sessions.len() < before,
        })
    }

    fn list_approvals(&self) -> Result<Vec<AppControlApprovalInfo>, McpError> {
        Ok(self.lock_state()?.approvals.clone())
    }

    fn list_paired_devices(&self) -> Result<Vec<AppControlPairedDevice>, McpError> {
        Ok(self.lock_state()?.paired_devices.clone())
    }

    fn create_pair(
        &self,
        surface: &str,
        ttl_secs: Option<u32>,
    ) -> Result<AppControlPairedDevice, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.paired_devices.len(), "paired_devices")?;
        let ttl = ttl_secs.unwrap_or(120).clamp(30, 120);
        let id = Self::next_id(&mut st, "dev");
        let created_ns = i64::try_from(st.next_id).unwrap_or(1);
        let dev = AppControlPairedDevice {
            id,
            surface: surface.to_owned(),
            approved: false,
            revoked: false,
            created_ns,
            expires_ns: created_ns.saturating_add(i64::from(ttl).saturating_mul(1_000_000_000)),
            ticket_issued: true,
        };
        st.paired_devices.push(dev.clone());
        Ok(dev)
    }

    fn revoke_pair(&self, device_id: &str) -> Result<AppControlPairRevokeResult, McpError> {
        let mut st = self.lock_state()?;
        let Some(dev) = st.paired_devices.iter_mut().find(|d| d.id == device_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("paired device not found: {device_id}"),
            });
        };
        dev.revoked = true;
        Ok(AppControlPairRevokeResult {
            device_id: device_id.to_owned(),
            revoked: true,
        })
    }

    fn worktree_diff_file(
        &self,
        worktree_id: &str,
        rel_path: &str,
        _base_ref: Option<&str>,
    ) -> Result<AppControlWorktreeDiffFile, McpError> {
        let st = self.lock_state()?;
        if !st
            .worktrees
            .iter()
            .any(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
        {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        }
        Ok(AppControlWorktreeDiffFile {
            worktree_id: worktree_id.to_owned(),
            rel_path: rel_path.to_owned(),
            hunks: Vec::new(),
            truncated: false,
        })
    }

    fn list_diff_comments(
        &self,
        file_path: Option<&str>,
        session_id: Option<&str>,
        worktree_id: Option<&str>,
    ) -> Result<Vec<AppControlDiffComment>, McpError> {
        let st = self.lock_state()?;
        Ok(st
            .diff_comments
            .iter()
            .filter(|c| file_path.is_none_or(|p| c.file_path == p))
            .filter(|c| session_id.is_none_or(|s| c.session_id.as_deref() == Some(s)))
            .filter(|c| worktree_id.is_none_or(|w| c.worktree_id.as_deref() == Some(w)))
            .cloned()
            .collect())
    }

    fn add_diff_comment(
        &self,
        worktree_id: Option<&str>,
        file_path: &str,
        content_hash: &str,
        line_start: u32,
        line_end: u32,
        author: &str,
        body: &str,
        session_id: Option<&str>,
    ) -> Result<AppControlDiffComment, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.diff_comments.len(), "diff_comments")?;
        let annotation_id = Self::next_id(&mut st, "ann");
        let created_ns = i64::try_from(st.next_id).unwrap_or(1);
        let oid = hex_encode(&hex_digest_bytes(content_hash.as_bytes()));
        let prefix = hex_encode(
            &hex_digest_bytes(format!("{file_path}:{line_start}:{content_hash}").as_bytes())[..8],
        );
        let rec = AppControlDiffComment {
            annotation_id,
            file_path: file_path.to_owned(),
            base_oid_hex: oid,
            line_start,
            line_end,
            line_blake3_prefix_hex: prefix,
            trust_rank: 3,
            author: scrub_text(author),
            body: scrub_text(body),
            created_ns,
            resolved: false,
            session_id: session_id.map(str::to_owned),
            worktree_id: worktree_id.map(str::to_owned),
        };
        st.diff_comments.push(rec.clone());
        Ok(rec)
    }

    fn resolve_diff_comment(
        &self,
        annotation_id: &str,
        resolved: bool,
    ) -> Result<AppControlDiffCommentResolveResult, McpError> {
        let mut st = self.lock_state()?;
        let Some(rec) = st
            .diff_comments
            .iter_mut()
            .find(|c| c.annotation_id == annotation_id)
        else {
            return Ok(AppControlDiffCommentResolveResult {
                annotation_id: annotation_id.to_owned(),
                resolved,
                updated: false,
            });
        };
        rec.resolved = resolved;
        Ok(AppControlDiffCommentResolveResult {
            annotation_id: annotation_id.to_owned(),
            resolved,
            updated: true,
        })
    }

    fn list_customizations(&self) -> Result<AppControlCustomizationList, McpError> {
        Ok(AppControlCustomizationList::default())
    }

    fn diag_bundle(&self) -> Result<AppControlDiagSummary, McpError> {
        Ok(AppControlDiagSummary {
            schema_version: 1,
            srx_version: env!("CARGO_PKG_VERSION").to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            autonomy_mode: "ask".to_owned(),
            sandbox_tier: "strict".to_owned(),
            egress_tier: "airgap_local".to_owned(),
            audit_db_present: false,
            audit_chain_ok: true,
            audit_table_counts: BTreeMap::new(),
            sandbox_backend: "in_memory".to_owned(),
            egress_enforcement: "in_process".to_owned(),
            can_enforce_airgap_alone: true,
            cedar_schema_valid: true,
        })
    }

    fn workspace_file_list(
        &self,
        worktree_id: &str,
        _rel_dir: &str,
        _limit: u16,
        _cursor: Option<&str>,
    ) -> Result<AppControlWorkspaceFileList, McpError> {
        let st = self.lock_state()?;
        if !st
            .worktrees
            .iter()
            .any(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
        {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        }
        Ok(AppControlWorkspaceFileList {
            entries: Vec::new(),
            next_cursor: None,
            truncated: false,
        })
    }

    fn workspace_file_read(
        &self,
        worktree_id: &str,
        rel_path: &str,
        offset: u64,
        _max_bytes: u32,
    ) -> Result<AppControlWorkspaceFileRead, McpError> {
        let st = self.lock_state()?;
        if !st
            .worktrees
            .iter()
            .any(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
        {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        }
        Ok(AppControlWorkspaceFileRead {
            rel_path: rel_path.to_owned(),
            offset,
            total_bytes: 0,
            eof: true,
            content_utf8: String::new(),
        })
    }

    fn worktree_status(&self, worktree_id: &str) -> Result<AppControlWorktreeStatus, McpError> {
        let st = self.lock_state()?;
        let Some(wt) = st
            .worktrees
            .iter()
            .find(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        };
        Ok(AppControlWorktreeStatus {
            worktree_id: wt.worktree_id.clone(),
            slug: wt.slug.clone(),
            branch: format!("wt/{}", wt.slug),
            path: format!("/virtual/worktrees/{}", wt.slug),
            exists: true,
            dirty_files: 0,
            head_oid: None,
        })
    }

    fn fork_session(
        &self,
        session_id: &str,
        turn_index: Option<u32>,
        isolated_worktree: bool,
        worktree_slug: Option<&str>,
    ) -> Result<AppControlSessionForkResult, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.sessions.len(), "sessions")?;
        let new_session_id = Self::next_id(&mut st, "sess");
        let (workspace_path, slug_out) = if isolated_worktree {
            Self::check_cap(st.worktrees.len(), "worktrees")?;
            let slug = worktree_slug
                .map(str::to_owned)
                .unwrap_or_else(|| format!("fork-{new_session_id}"));
            let wt_id = Self::next_id(&mut st, "wt");
            st.worktrees.push(AppControlWorktreeInfo {
                worktree_id: wt_id,
                slug: slug.clone(),
                base_ref: "HEAD".to_owned(),
            });
            (format!("/virtual/worktrees/{slug}"), Some(slug))
        } else {
            ("/virtual/workspace".to_owned(), None)
        };
        st.sessions.push(AppControlSessionInfo {
            session_id: new_session_id.clone(),
            name: format!("fork-{session_id}"),
        });
        Ok(AppControlSessionForkResult {
            new_session_id,
            parent_session_id: session_id.to_owned(),
            turn_index,
            workspace_path,
            worktree_slug: slug_out,
        })
    }

    fn bg_tasks_summary(
        &self,
        include_completed: bool,
        limit: u16,
    ) -> Result<AppControlBgTasksSummary, McpError> {
        let st = self.lock_state()?;
        let mut active_count = 0u16;
        let mut failed_count = 0u16;
        let mut entries = Vec::new();
        for sa in &st.subagents {
            let failed = sa.state.eq_ignore_ascii_case("failed");
            let active = sa.state.eq_ignore_ascii_case("running")
                || sa.state.eq_ignore_ascii_case("waiting");
            if active {
                active_count = active_count.saturating_add(1);
            }
            if failed {
                failed_count = failed_count.saturating_add(1);
            }
            if !include_completed && matches!(sa.state.as_str(), "killed" | "completed" | "stopped")
            {
                continue;
            }
            entries.push(AppControlBgTaskEntry {
                id: sa.conversation_id.clone(),
                kind: "subagent".to_owned(),
                label: sa.role.clone(),
                state: sa.state.clone(),
                failed,
            });
        }
        for sch in &st.schedule_records {
            if sch.enabled {
                active_count = active_count.saturating_add(1);
            }
            if !include_completed && !sch.enabled {
                continue;
            }
            entries.push(AppControlBgTaskEntry {
                id: sch.automation_id.clone(),
                kind: "schedule".to_owned(),
                label: sch.prompt_text.clone(),
                state: if sch.enabled { "enabled" } else { "disabled" }.to_owned(),
                failed: false,
            });
        }
        let max_len = usize::from(limit);
        let truncated = entries.len() > max_len;
        if truncated {
            entries.truncate(max_len);
        }
        Ok(AppControlBgTasksSummary {
            active_count,
            failed_count,
            entries,
            truncated,
        })
    }

    fn list_machines(&self) -> Result<Vec<AppControlMachineInfo>, McpError> {
        Ok(self.lock_state()?.machines.clone())
    }

    fn list_chat_sessions(
        &self,
        include_archived: bool,
    ) -> Result<Vec<AppControlChatSession>, McpError> {
        let st = self.lock_state()?;
        Ok(st
            .chat_sessions
            .iter()
            .filter(|c| include_archived || !c.archived)
            .cloned()
            .collect())
    }

    fn create_chat_session(
        &self,
        title: Option<&str>,
        agent_mode: Option<&str>,
        parent_session_id: Option<&str>,
        worktree_id: Option<&str>,
    ) -> Result<AppControlChatSession, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.chat_sessions.len(), "chat_sessions")?;
        if let Some(pid) = parent_session_id
            && !st.chat_sessions.iter().any(|c| c.session_id == pid)
        {
            return Err(McpError::FrameInvalid {
                reason: format!("parent chat session not found: {pid}"),
            });
        }
        let session_id = Self::next_id(&mut st, "chat");
        let now_ns = i64::try_from(st.next_id).unwrap_or(1);
        let rec = AppControlChatSession {
            session_id,
            parent_session_id: parent_session_id.map(str::to_owned),
            repo_id: "/virtual/workspace".to_owned(),
            title: title.map(scrub_text).unwrap_or_default(),
            agent_mode: agent_mode.unwrap_or("Build").to_owned(),
            autonomy_mode: "Ask".to_owned(),
            sandbox_tier: "Strict".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: now_ns,
            updated_ns: now_ns,
            worktree_id: worktree_id.map(str::to_owned),
        };
        st.chat_sessions.push(rec.clone());
        Ok(rec)
    }

    fn get_chat_session(&self, session_id: &str) -> Result<AppControlChatSessionDetail, McpError> {
        let st = self.lock_state()?;
        let Some(session) = st
            .chat_sessions
            .iter()
            .find(|c| c.session_id == session_id)
            .cloned()
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("chat session not found: {session_id}"),
            });
        };
        Ok(AppControlChatSessionDetail {
            session,
            node_count: 0,
            inbox_count: 0,
            nodes: Vec::new(),
        })
    }

    fn update_chat_session(
        &self,
        session_id: &str,
        title: Option<&str>,
        archived: Option<bool>,
        agent_mode: Option<&str>,
    ) -> Result<AppControlChatSession, McpError> {
        let mut st = self.lock_state()?;
        let bump = i64::try_from(st.next_id.saturating_add(1)).unwrap_or(1);
        st.next_id = st.next_id.saturating_add(1);
        let Some(rec) = st
            .chat_sessions
            .iter_mut()
            .find(|c| c.session_id == session_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("chat session not found: {session_id}"),
            });
        };
        if let Some(t) = title {
            rec.title = scrub_text(t);
        }
        if let Some(a) = archived {
            rec.archived = a;
        }
        if let Some(m) = agent_mode {
            rec.agent_mode = m.to_owned();
        }
        rec.updated_ns = bump;
        Ok(rec.clone())
    }

    fn delete_chat_session(
        &self,
        session_id: &str,
    ) -> Result<AppControlChatDeleteResult, McpError> {
        let mut st = self.lock_state()?;
        let before = st.chat_sessions.len();
        st.chat_sessions.retain(|c| c.session_id != session_id);
        Ok(AppControlChatDeleteResult {
            session_id: session_id.to_owned(),
            deleted: st.chat_sessions.len() < before,
        })
    }

    fn list_chat_backends(&self) -> Result<AppControlChatBackendList, McpError> {
        Ok(AppControlChatBackendList {
            egress_tier: "AirgapLocal".to_owned(),
            backends: Vec::new(),
        })
    }

    fn list_runs(&self) -> Result<Vec<AppControlRunInfo>, McpError> {
        Ok(self.lock_state()?.runs.clone())
    }

    fn create_run(
        &self,
        name: &str,
        worktree_id: Option<&str>,
        max_depth: Option<u32>,
    ) -> Result<AppControlRunInfo, McpError> {
        let mut st = self.lock_state()?;
        Self::check_cap(st.runs.len(), "runs")?;
        let id = Self::next_id(&mut st, "run");
        let created_ns = i64::try_from(st.next_id).unwrap_or(1);
        let rec = AppControlRunInfo {
            id,
            name: scrub_text(name),
            worktree_id: worktree_id.map(str::to_owned),
            max_depth: max_depth.unwrap_or(2),
            status: "active".to_owned(),
            created_ns,
        };
        st.runs.push(rec.clone());
        Ok(rec)
    }

    fn update_run(&self, run_id: &str, status: &str) -> Result<AppControlRunInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(rec) = st.runs.iter_mut().find(|r| r.id == run_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        };
        rec.status = status.to_owned();
        Ok(rec.clone())
    }

    fn list_tasks(&self, run_id: &str) -> Result<Vec<AppControlTaskInfo>, McpError> {
        let st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        Ok(st
            .tasks
            .iter()
            .filter(|t| t.run_id == run_id)
            .cloned()
            .collect())
    }

    fn create_task(
        &self,
        run_id: &str,
        title: &str,
        spec: &str,
        depends_on: &[String],
    ) -> Result<AppControlTaskInfo, McpError> {
        let mut st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        Self::check_cap(st.tasks.len(), "tasks")?;
        let id = Self::next_id(&mut st, "task");
        let now_ns = i64::try_from(st.next_id).unwrap_or(1);
        let status = if depends_on.is_empty() {
            "ready"
        } else {
            "pending"
        };
        let rec = AppControlTaskInfo {
            id,
            run_id: run_id.to_owned(),
            title: scrub_text(title),
            spec: scrub_text(spec),
            depends_on: depends_on.to_vec(),
            status: status.to_owned(),
            note: None,
            created_ns: now_ns,
            updated_ns: now_ns,
        };
        st.tasks.push(rec.clone());
        Ok(rec)
    }

    fn list_workers(&self, run_id: &str) -> Result<Vec<AppControlWorkerDispatchInfo>, McpError> {
        let st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        Ok(st
            .workers
            .iter()
            .filter(|w| w.run_id == run_id)
            .cloned()
            .collect())
    }

    fn list_gates(&self, run_id: &str) -> Result<Vec<AppControlGateInfo>, McpError> {
        let st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        Ok(st
            .gates
            .iter()
            .filter(|g| g.run_id == run_id)
            .cloned()
            .collect())
    }

    fn create_gate(
        &self,
        run_id: &str,
        task_id: Option<&str>,
        question: &str,
        options: &[String],
    ) -> Result<AppControlGateInfo, McpError> {
        let mut st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        Self::check_cap(st.gates.len(), "gates")?;
        let id = Self::next_id(&mut st, "gate");
        let created_ns = i64::try_from(st.next_id).unwrap_or(1);
        let rec = AppControlGateInfo {
            id,
            run_id: run_id.to_owned(),
            task_id: task_id.map(str::to_owned),
            question: scrub_text(question),
            options: options.iter().map(|o| scrub_text(o)).collect(),
            status: "open".to_owned(),
            decision: None,
            resolved_by: None,
            note: None,
            created_ns,
            resolved_ns: None,
        };
        st.gates.push(rec.clone());
        Ok(rec)
    }

    fn send_mailbox(
        &self,
        run_id: &str,
        sender: &str,
        recipient: &str,
        body: &str,
    ) -> Result<AppControlMailboxMessage, McpError> {
        let mut st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        Self::check_cap(st.mailbox.len(), "mailbox")?;
        let id = Self::next_id(&mut st, "msg");
        let created_ns = i64::try_from(st.next_id).unwrap_or(1);
        let msg = AppControlMailboxMessage {
            id,
            run_id: run_id.to_owned(),
            sender: scrub_text(sender),
            recipient: scrub_text(recipient),
            body: scrub_text(body),
            read: false,
            created_ns,
        };
        st.mailbox.push(msg.clone());
        Ok(msg)
    }

    fn check_mailbox(
        &self,
        run_id: &str,
        recipient: &str,
    ) -> Result<Vec<AppControlMailboxMessage>, McpError> {
        let st = self.lock_state()?;
        if !st.runs.iter().any(|r| r.id == run_id) {
            return Err(McpError::FrameInvalid {
                reason: format!("run not found: {run_id}"),
            });
        }
        let target = scrub_text(recipient);
        Ok(st
            .mailbox
            .iter()
            .filter(|m| m.run_id == run_id && m.recipient == target)
            .cloned()
            .collect())
    }

    fn update_worktree_card(
        &self,
        worktree_id: &str,
        card_state: srx_proto::WorktreeCardState,
    ) -> Result<AppControlWorktreeCardInfo, McpError> {
        let mut st = self.lock_state()?;
        let Some(wt) = st
            .worktrees
            .iter()
            .find(|w| w.worktree_id == worktree_id || w.slug == worktree_id)
            .cloned()
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("worktree not found: {worktree_id}"),
            });
        };
        st.next_id = st.next_id.saturating_add(1);
        let updated_ns = i64::try_from(st.next_id).unwrap_or(1);
        let state_str = card_state.as_str().to_owned();
        st.worktree_cards
            .insert(wt.worktree_id.clone(), state_str.clone());
        Ok(AppControlWorktreeCardInfo {
            id: wt.worktree_id,
            slug: wt.slug,
            branch: wt.base_ref,
            card_state: state_str,
            updated_ns,
        })
    }

    fn list_wakeups(&self, workspace_id: &str) -> Result<Vec<AppControlWakeupRule>, McpError> {
        let st = self.lock_state()?;
        Ok(st
            .wakeups
            .iter()
            .filter(|w| w.workspace_id == workspace_id)
            .cloned()
            .collect())
    }

    fn explain_wakeup(&self, wakeup_id: &str) -> Result<AppControlWakeupExplain, McpError> {
        let st = self.lock_state()?;
        let Some(w) = st.wakeups.iter().find(|r| r.wakeup_id == wakeup_id) else {
            return Err(McpError::FrameInvalid {
                reason: format!("wakeup not found: {wakeup_id}"),
            });
        };
        Ok(AppControlWakeupExplain {
            wakeup_id: w.wakeup_id.clone(),
            last_decision_code: w.last_decision_code.clone(),
            pass_count: w.pass_count,
            workspace_hour_fires: 0,
            breaker_paused: w.breaker_paused,
        })
    }

    fn explain_autopilot(
        &self,
        automation_id: &str,
    ) -> Result<AppControlAutopilotExplain, McpError> {
        let st = self.lock_state()?;
        let Some(rec) = st
            .schedule_records
            .iter()
            .find(|r| r.automation_id == automation_id)
        else {
            return Err(McpError::FrameInvalid {
                reason: format!("automation not found: {automation_id}"),
            });
        };
        Ok(AppControlAutopilotExplain {
            automation_id: rec.automation_id.clone(),
            timezone: Some("UTC".to_owned()),
            last_scheduled_utc_ns: rec.last_run_ns,
            max_usd_per_day_micro_usd: None,
            draft_only: true,
            paused_reason: if rec.enabled {
                None
            } else {
                Some("disabled".to_owned())
            },
        })
    }
}

const SETTINGS_STORE_FILE: &str = "app-control-settings.json";
const SKILLS_STORE_FILE: &str = "app-control-skills.json";
const MAX_STATE_JSON_BYTES: usize = 64 * 1024;

fn validate_state_dir(state_dir: &Path) -> Result<(), McpError> {
    let raw = state_dir.to_string_lossy();
    if state_dir.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw.trim() != raw
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
        || state_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(McpError::FrameInvalid {
            reason: "state_dir must be a non-empty path without control chars or '..'".to_owned(),
        });
    }
    srx_sys::validate_clean_dir_path(state_dir, "state_dir").map_err(|e| {
        McpError::FrameInvalid {
            reason: format!("invalid state_dir: {e}"),
        }
    })?;
    match fs::symlink_metadata(state_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            Err(McpError::FrameInvalid {
                reason: "state_dir must be a regular non-symlink directory".to_owned(),
            })
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(McpError::TransportFailed {
            detail: format!("cannot stat state_dir '{}': {e}", state_dir.display()),
        }),
    }
}

fn read_bounded_state_json<T>(path: &Path, default_val: T) -> Result<T, McpError>
where
    T: for<'de> Deserialize<'de>,
{
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(McpError::FrameInvalid {
                reason: "state file must be a regular non-symlink file".to_owned(),
            });
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(default_val),
        Err(e) => {
            return Err(McpError::TransportFailed {
                detail: format!("cannot stat '{}': {e}", path.display()),
            });
        }
    }
    let buf =
        srx_sys::read_regular_file_capped(path, MAX_STATE_JSON_BYTES as u64, "app-control state")
            .map_err(|e| {
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("symlink")
                || lower.contains("regular")
                || lower.contains("exceeds")
                || lower.contains("control")
                || lower.contains("traversal")
                || lower.contains("invalid")
            {
                McpError::FrameInvalid { reason: msg }
            } else {
                McpError::TransportFailed { detail: msg }
            }
        })?;
    serde_json::from_slice(&buf).map_err(|e| McpError::FrameInvalid {
        reason: format!("invalid state JSON in '{}': {e}", path.display()),
    })
}

fn write_state_json_0600<T: Serialize>(path: &Path, val: &T) -> Result<(), McpError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| McpError::FrameInvalid {
            reason: "state file path must have a parent directory".to_owned(),
        })?;
    let file_name =
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| McpError::FrameInvalid {
                reason: "state file path must end in a valid UTF-8 filename".to_owned(),
            })?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(McpError::FrameInvalid {
            reason: "state file must be a regular non-symlink file".to_owned(),
        });
    }
    let bytes = serde_json::to_vec(val).map_err(|e| McpError::FrameInvalid {
        reason: format!("failed encoding state JSON: {e}"),
    })?;
    if bytes.len() > MAX_STATE_JSON_BYTES {
        return Err(McpError::FrameInvalid {
            reason: format!("state JSON exceeds {MAX_STATE_JSON_BYTES} bytes"),
        });
    }
    let confined =
        srx_sys::ensure_private_dir(parent, "state_dir").map_err(|e| McpError::FrameInvalid {
            reason: format!("invalid state_dir: {e}"),
        })?;
    srx_sys::OsFs::write_atomic_under(&srx_sys::NativeFs, &confined, file_name, &bytes).map_err(
        |e| McpError::TransportFailed {
            detail: format!("failed writing state file: {e}"),
        },
    )
}

/// Live `srxd`-backed [`AppControlBackend`] dispatching over Unix-socket RPC plus
/// mode-`0600` symlink-safe JSON persistence for settings and skill records.
pub struct DaemonAppControlBackend {
    state_dir: PathBuf,
    repo_root: String,
    io_lock: Mutex<()>,
}

impl DaemonAppControlBackend {
    /// Creates a live backend targeting `state_dir/client.sock` and `repo_root`.
    pub fn new(state_dir: PathBuf, repo_root: impl Into<String>) -> Result<Self, McpError> {
        validate_state_dir(&state_dir)?;
        let repo_root = repo_root.into();
        validate_text("repo_root", &repo_root, MAX_APP_CONTROL_VALUE_BYTES)?;
        Ok(Self {
            state_dir,
            repo_root,
            io_lock: Mutex::new(()),
        })
    }

    #[cfg(unix)]
    fn rpc_call<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        kind: u16,
        req: &Req,
    ) -> Result<Resp, McpError> {
        validate_state_dir(&self.state_dir)?;
        let sock = self.state_dir.join("client.sock");
        if let Ok(meta) = fs::symlink_metadata(&sock)
            && meta.file_type().is_symlink()
        {
            return Err(McpError::FrameInvalid {
                reason: "daemon socket path must not be a symlink".to_owned(),
            });
        }
        let mut client = srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("cannot connect to srxd at {}: {e}", sock.display()),
            })?;
        let body = serde_json::to_vec(req).map_err(|e| McpError::FrameInvalid {
            reason: format!("failed encoding srxd RPC request: {e}"),
        })?;
        let resp_bytes = client
            .call_raw(kind, body)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("srxd RPC {kind:#06x} failed: {e}"),
            })?;
        serde_json::from_slice(&resp_bytes).map_err(|e| McpError::FrameInvalid {
            reason: format!("invalid srxd RPC response JSON: {e}"),
        })
    }

    #[cfg(not(unix))]
    fn rpc_call<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        _kind: u16,
        _req: &Req,
    ) -> Result<Resp, McpError> {
        Err(McpError::TransportFailed {
            detail: "live srxd Unix socket backend requires Unix".to_owned(),
        })
    }
}

impl AppControlBackend for DaemonAppControlBackend {
    fn list_sessions(&self) -> Result<Vec<AppControlSessionInfo>, McpError> {
        let sessions: Vec<srx_proto::LiveSessionInfo> =
            self.rpc_call(srx_proto::CMD_SESSION_LIST, &())?;
        Ok(sessions
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(|s| AppControlSessionInfo {
                session_id: s.session_id,
                name: scrub_text(&s.cwd),
            })
            .collect())
    }

    fn create_session(&self, name: &str) -> Result<AppControlSessionInfo, McpError> {
        let req = srx_proto::SessionSpawnReq {
            worktree_id: None,
            cwd: None,
            program: None,
            args: Vec::new(),
            cols: None,
            rows: None,
        };
        let spawned: srx_proto::LiveSessionInfo =
            self.rpc_call(srx_proto::CMD_SESSION_SPAWN, &req)?;
        Ok(AppControlSessionInfo {
            session_id: spawned.session_id,
            name: scrub_text(name),
        })
    }

    fn list_worktrees(&self) -> Result<Vec<AppControlWorktreeInfo>, McpError> {
        let worktrees: Vec<srx_proto::WorktreeRecord> =
            self.rpc_call(srx_proto::CMD_WORKTREE_LIST, &())?;
        Ok(worktrees
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(|w| AppControlWorktreeInfo {
                worktree_id: w.id,
                slug: w.slug,
                base_ref: w.branch,
            })
            .collect())
    }

    fn create_worktree(
        &self,
        slug: &str,
        base_ref: &str,
    ) -> Result<AppControlWorktreeInfo, McpError> {
        let req = srx_proto::WorktreeCreateReq {
            slug: slug.to_owned(),
            branch: None,
            base_ref: Some(base_ref.to_owned()),
            cow_seed: false,
        };
        let rec: srx_proto::WorktreeRecord = self.rpc_call(srx_proto::CMD_WORKTREE_CREATE, &req)?;
        Ok(AppControlWorktreeInfo {
            worktree_id: rec.id,
            slug: rec.slug,
            base_ref: rec.branch,
        })
    }

    fn git_commit(
        &self,
        worktree_id: &str,
        message: &str,
    ) -> Result<AppControlCommitResult, McpError> {
        let req = srx_proto::WorktreeCommitReq {
            worktree_id: worktree_id.to_owned(),
            message: message.to_owned(),
            stage_all: false,
        };
        let resp: srx_proto::WorktreeCommitResp =
            self.rpc_call(srx_proto::CMD_WORKTREE_COMMIT, &req)?;
        Ok(AppControlCommitResult {
            worktree_id: resp.worktree_id,
            commit_id: resp.commit_oid,
            message: scrub_text(&resp.summary),
        })
    }

    fn create_schedule(
        &self,
        name: &str,
        cron_expr: &str,
        prompt: &str,
    ) -> Result<AppControlScheduleInfo, McpError> {
        let req = srx_proto::ScheduleCreateReq {
            repo_root: self.repo_root.clone(),
            cron_expr: Some(cron_expr.to_owned()),
            one_shot_delay_secs: None,
            prompt_text: prompt.to_owned(),
            autonomy_mode: None,
            egress_tier: None,
            enabled: true,
        };
        let rec: srx_proto::ScheduleRecord = self.rpc_call(srx_proto::CMD_SCHEDULE_CREATE, &req)?;
        Ok(AppControlScheduleInfo {
            schedule_id: rec.automation_id,
            name: scrub_text(name),
            cron_expr: rec.cron_expr,
        })
    }

    fn install_skill(
        &self,
        skill_id: &str,
        source_digest_hex: &str,
    ) -> Result<AppControlSkillInstallResult, McpError> {
        let _guard = self.io_lock.lock().map_err(|_| McpError::TransportFailed {
            detail: "daemon app-control io lock poisoned".to_owned(),
        })?;
        let path = self.state_dir.join(SKILLS_STORE_FILE);
        let mut skills: Vec<AppControlSkillInstallResult> =
            read_bounded_state_json(&path, Vec::new())?;
        if skills.len() >= MAX_APP_CONTROL_LIST_ITEMS {
            return Err(McpError::PolicyDenied {
                reason: format!("skills limit {MAX_APP_CONTROL_LIST_ITEMS} reached"),
            });
        }
        let item = AppControlSkillInstallResult {
            skill_id: skill_id.to_owned(),
            source_digest_hex: source_digest_hex.to_ascii_lowercase(),
            installed: true,
        };
        skills.push(item.clone());
        write_state_json_0600(&path, &skills)?;
        Ok(item)
    }

    fn get_setting(&self, key: &str) -> Result<AppControlSettingEntry, McpError> {
        if is_locked_app_setting_key(key) {
            return Err(McpError::PolicyDenied {
                reason: format!("setting '{key}' is locked by SafetyCapsuleLock"),
            });
        }
        let _guard = self.io_lock.lock().map_err(|_| McpError::TransportFailed {
            detail: "daemon app-control io lock poisoned".to_owned(),
        })?;
        let path = self.state_dir.join(SETTINGS_STORE_FILE);
        let settings: BTreeMap<String, String> = read_bounded_state_json(&path, BTreeMap::new())?;
        Ok(AppControlSettingEntry {
            key: key.to_owned(),
            value: settings.get(key).cloned(),
        })
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<AppControlSettingEntry, McpError> {
        if is_locked_app_setting_key(key) {
            return Err(McpError::PolicyDenied {
                reason: format!("setting '{key}' is locked by SafetyCapsuleLock"),
            });
        }
        let _guard = self.io_lock.lock().map_err(|_| McpError::TransportFailed {
            detail: "daemon app-control io lock poisoned".to_owned(),
        })?;
        let path = self.state_dir.join(SETTINGS_STORE_FILE);
        let mut settings: BTreeMap<String, String> =
            read_bounded_state_json(&path, BTreeMap::new())?;
        if !settings.contains_key(key) && settings.len() >= MAX_APP_CONTROL_LIST_ITEMS {
            return Err(McpError::PolicyDenied {
                reason: format!("settings limit {MAX_APP_CONTROL_LIST_ITEMS} reached"),
            });
        }
        let scrubbed_value = scrub_text(value);
        settings.insert(key.to_owned(), scrubbed_value.clone());
        write_state_json_0600(&path, &settings)?;
        Ok(AppControlSettingEntry {
            key: key.to_owned(),
            value: Some(scrubbed_value),
        })
    }

    fn protocol_surface(&self) -> Result<srx_proto::ProtocolSurfaceState, McpError> {
        let resp: srx_proto::ProtocolSurfaceSnapshotResp =
            self.rpc_call(srx_proto::CMD_PROTOCOL_SURFACE_GET, &())?;
        Ok(srx_proto::ProtocolSurfaceState::sanitized_from(resp.state))
    }

    fn list_threads(&self) -> Result<Vec<AppControlThreadInfo>, McpError> {
        let records: Vec<srx_proto::ThreadRecord> =
            self.rpc_call(srx_proto::CMD_THREAD_LIST, &())?;
        Ok(records
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(|r| AppControlThreadInfo {
                thread_id: r.id,
                title: scrub_text(&r.title),
                provider: r.provider,
                model: scrub_text(&r.model),
                worktree_id: r.worktree_id,
                status: r.status.as_str().to_owned(),
                turn_count: r.turn_count,
            })
            .collect())
    }

    fn create_thread(
        &self,
        title: &str,
        provider: &str,
        model: &str,
        worktree_id: Option<&str>,
        branch: Option<&str>,
    ) -> Result<AppControlThreadInfo, McpError> {
        let env_mode = if worktree_id.is_some() || branch.is_some() {
            srx_proto::ThreadEnvMode::Worktree
        } else {
            srx_proto::ThreadEnvMode::Local
        };
        let req = srx_proto::ThreadCreateReq {
            title: title.to_owned(),
            provider: provider.to_owned(),
            model: model.to_owned(),
            env_mode,
            worktree_id: worktree_id.map(str::to_owned),
            branch: branch.map(str::to_owned),
        };
        let r: srx_proto::ThreadRecord = self.rpc_call(srx_proto::CMD_THREAD_CREATE, &req)?;
        Ok(AppControlThreadInfo {
            thread_id: r.id,
            title: scrub_text(&r.title),
            provider: r.provider,
            model: scrub_text(&r.model),
            worktree_id: r.worktree_id,
            status: r.status.as_str().to_owned(),
            turn_count: r.turn_count,
        })
    }

    fn handoff_thread(
        &self,
        source_thread_id: &str,
        target_provider: &str,
        target_model: &str,
        summary: Option<&str>,
        create_worktree: bool,
    ) -> Result<AppControlThreadHandoffResult, McpError> {
        let req = srx_proto::ThreadHandoffReq {
            source_thread_id: source_thread_id.to_owned(),
            target_provider: target_provider.to_owned(),
            target_model: target_model.to_owned(),
            summary: summary.map(scrub_text),
            create_worktree,
        };
        let resp: srx_proto::ThreadHandoffResp =
            self.rpc_call(srx_proto::CMD_THREAD_HANDOFF, &req)?;
        let r = resp.target_thread;
        Ok(AppControlThreadHandoffResult {
            source_thread_id: resp.source_thread_id,
            target_thread: AppControlThreadInfo {
                thread_id: r.id,
                title: scrub_text(&r.title),
                provider: r.provider,
                model: scrub_text(&r.model),
                worktree_id: r.worktree_id,
                status: r.status.as_str().to_owned(),
                turn_count: r.turn_count,
            },
            scrubbed_summary: scrub_text(&resp.scrubbed_summary),
        })
    }

    fn list_checkpoints(&self, thread_id: &str) -> Result<Vec<AppControlCheckpointInfo>, McpError> {
        let req = srx_proto::ThreadCheckpointListReq {
            thread_id: thread_id.to_owned(),
        };
        let records: Vec<srx_proto::ThreadCheckpointRecord> =
            self.rpc_call(srx_proto::CMD_THREAD_CHECKPOINT_LIST, &req)?;
        Ok(records
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(|c| AppControlCheckpointInfo {
                checkpoint_id: c.id,
                thread_id: c.thread_id,
                turn_index: c.turn_index,
                label: scrub_text(&c.label),
                tree_oid: c.tree_oid,
                diff_summary: scrub_text(&c.diff_summary),
                reverted: c.reverted,
            })
            .collect())
    }

    fn create_checkpoint(
        &self,
        thread_id: &str,
        turn_index: u32,
        label: Option<&str>,
    ) -> Result<AppControlCheckpointInfo, McpError> {
        let req = srx_proto::ThreadCheckpointCreateReq {
            thread_id: thread_id.to_owned(),
            turn_index,
            label: label.map(str::to_owned),
        };
        let c: srx_proto::ThreadCheckpointRecord =
            self.rpc_call(srx_proto::CMD_THREAD_CHECKPOINT_CREATE, &req)?;
        Ok(AppControlCheckpointInfo {
            checkpoint_id: c.id,
            thread_id: c.thread_id,
            turn_index: c.turn_index,
            label: scrub_text(&c.label),
            tree_oid: c.tree_oid,
            diff_summary: scrub_text(&c.diff_summary),
            reverted: c.reverted,
        })
    }

    fn revert_checkpoint(
        &self,
        thread_id: &str,
        checkpoint_id: &str,
        revert_files: bool,
        expected_tree_oid: Option<&str>,
    ) -> Result<AppControlCheckpointRevertResult, McpError> {
        if revert_files {
            let threads = self.list_threads()?;
            check_shared_checkout_conflict(&threads, thread_id)?;
        }
        let req = srx_proto::ThreadCheckpointRevertReq {
            thread_id: thread_id.to_owned(),
            checkpoint_id: checkpoint_id.to_owned(),
            revert_files,
            expected_tree_oid: expected_tree_oid.map(str::to_owned),
        };
        let resp: srx_proto::ThreadCheckpointRevertResp =
            self.rpc_call(srx_proto::CMD_THREAD_CHECKPOINT_REVERT, &req)?;
        Ok(AppControlCheckpointRevertResult {
            checkpoint_id: resp.checkpoint_id,
            thread_id: resp.thread_id,
            reverted_files: resp.reverted_files,
            restored_tree_oid: resp.restored_tree_oid,
        })
    }

    fn archive_thread(&self, thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        let req = srx_proto::ThreadArchiveReq {
            thread_id: thread_id.to_owned(),
        };
        let r: srx_proto::ThreadRecord = self.rpc_call(srx_proto::CMD_THREAD_ARCHIVE, &req)?;
        Ok(AppControlThreadInfo {
            thread_id: r.id,
            title: scrub_text(&r.title),
            provider: r.provider,
            model: scrub_text(&r.model),
            worktree_id: r.worktree_id,
            status: r.status.as_str().to_owned(),
            turn_count: r.turn_count,
        })
    }

    fn settle_thread(&self, thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        let req = srx_proto::ThreadSettleReq {
            thread_id: thread_id.to_owned(),
        };
        let r: srx_proto::ThreadRecord = self.rpc_call(srx_proto::CMD_THREAD_SETTLE, &req)?;
        Ok(AppControlThreadInfo {
            thread_id: r.id,
            title: scrub_text(&r.title),
            provider: r.provider,
            model: scrub_text(&r.model),
            worktree_id: r.worktree_id,
            status: r.status.as_str().to_owned(),
            turn_count: r.turn_count,
        })
    }

    fn unsettle_thread(&self, thread_id: &str) -> Result<AppControlThreadInfo, McpError> {
        let req = srx_proto::ThreadUnsettleReq {
            thread_id: thread_id.to_owned(),
        };
        let r: srx_proto::ThreadRecord = self.rpc_call(srx_proto::CMD_THREAD_UNSETTLE, &req)?;
        Ok(AppControlThreadInfo {
            thread_id: r.id,
            title: scrub_text(&r.title),
            provider: r.provider,
            model: scrub_text(&r.model),
            worktree_id: r.worktree_id,
            status: r.status.as_str().to_owned(),
            turn_count: r.turn_count,
        })
    }

    fn switch_thread_model(
        &self,
        thread_id: &str,
        provider: &str,
        model: &str,
        reason: Option<&str>,
    ) -> Result<AppControlThreadInfo, McpError> {
        let req = srx_proto::ThreadSwitchModelReq {
            thread_id: thread_id.to_owned(),
            provider: provider.to_owned(),
            model: model.to_owned(),
            reason: reason.map(scrub_text),
        };
        let r: srx_proto::ThreadRecord = self.rpc_call(srx_proto::CMD_THREAD_SWITCH_MODEL, &req)?;
        Ok(AppControlThreadInfo {
            thread_id: r.id,
            title: scrub_text(&r.title),
            provider: r.provider,
            model: scrub_text(&r.model),
            worktree_id: r.worktree_id,
            status: r.status.as_str().to_owned(),
            turn_count: r.turn_count,
        })
    }

    fn push_thread_queue(
        &self,
        thread_id: &str,
        mode: srx_proto::ThreadQueueMode,
        prompt: &str,
    ) -> Result<AppControlThreadQueueItem, McpError> {
        let req = srx_proto::ThreadQueuePushReq {
            thread_id: thread_id.to_owned(),
            mode,
            prompt: scrub_text(prompt),
        };
        let q: srx_proto::ThreadQueueItem =
            self.rpc_call(srx_proto::CMD_THREAD_QUEUE_PUSH, &req)?;
        Ok(AppControlThreadQueueItem {
            item_id: q.id,
            thread_id: q.thread_id,
            mode: q.mode.as_str().to_owned(),
            prompt: scrub_text(&q.prompt),
            delivered: q.delivered,
        })
    }

    fn list_thread_queue(
        &self,
        thread_id: &str,
    ) -> Result<Vec<AppControlThreadQueueItem>, McpError> {
        let req = srx_proto::ThreadQueueListReq {
            thread_id: thread_id.to_owned(),
        };
        let items: Vec<srx_proto::ThreadQueueItem> =
            self.rpc_call(srx_proto::CMD_THREAD_QUEUE_LIST, &req)?;
        Ok(items
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(|q| AppControlThreadQueueItem {
                item_id: q.id,
                thread_id: q.thread_id,
                mode: q.mode.as_str().to_owned(),
                prompt: scrub_text(&q.prompt),
                delivered: q.delivered,
            })
            .collect())
    }

    fn usage_summary(&self) -> Result<AppControlUsageSummary, McpError> {
        let resp: srx_proto::UsageSummaryResp = self.rpc_call(srx_proto::CMD_USAGE_SUMMARY, &())?;
        Ok(AppControlUsageSummary {
            active_model: scrub_text(&resp.active_model),
            prompt_tokens: resp.prompt_tokens,
            completion_tokens: resp.completion_tokens,
            total_usd_micros: resp.total_usd_micros,
            task_usd_cap_micros: resp.task_usd_cap_micros,
            campaign_usd_cap_micros: resp.campaign_usd_cap_micros,
            active_sessions: resp.active_sessions,
            active_schedules: resp.active_schedules,
            circuit_breaker_state: scrub_text(&resp.circuit_breaker_state),
        })
    }

    fn list_schedules(&self) -> Result<Vec<AppControlScheduleRecord>, McpError> {
        let rows: Vec<srx_proto::ScheduleRecord> =
            self.rpc_call(srx_proto::CMD_SCHEDULE_LIST, &())?;
        Ok(rows
            .into_iter()
            .map(|r| AppControlScheduleRecord {
                automation_id: r.automation_id,
                repo_root: scrub_text(&r.repo_root),
                cron_expr: r.cron_expr,
                prompt_text: scrub_text(&r.prompt_text),
                enabled: r.enabled,
                last_run_ns: r.last_run_ns,
                created_ns: r.created_ns,
            })
            .collect())
    }

    fn toggle_schedule(
        &self,
        automation_id: &str,
        enabled: bool,
    ) -> Result<AppControlScheduleRecord, McpError> {
        let req = srx_proto::ScheduleToggleReq {
            automation_id: automation_id.to_owned(),
            enabled,
        };
        let r: srx_proto::ScheduleRecord = self.rpc_call(srx_proto::CMD_SCHEDULE_TOGGLE, &req)?;
        Ok(AppControlScheduleRecord {
            automation_id: r.automation_id,
            repo_root: scrub_text(&r.repo_root),
            cron_expr: r.cron_expr,
            prompt_text: scrub_text(&r.prompt_text),
            enabled: r.enabled,
            last_run_ns: r.last_run_ns,
            created_ns: r.created_ns,
        })
    }

    fn delete_schedule(
        &self,
        automation_id: &str,
    ) -> Result<AppControlScheduleDeleteResult, McpError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DeleteResp {
            deleted: bool,
        }
        let req = srx_proto::ScheduleIdReq {
            automation_id: automation_id.to_owned(),
        };
        let resp: DeleteResp = self.rpc_call(srx_proto::CMD_SCHEDULE_DELETE, &req)?;
        Ok(AppControlScheduleDeleteResult {
            automation_id: automation_id.to_owned(),
            deleted: resp.deleted,
        })
    }

    fn run_schedule_now(&self, automation_id: &str) -> Result<AppControlScheduleRecord, McpError> {
        let req = srx_proto::ScheduleIdReq {
            automation_id: automation_id.to_owned(),
        };
        let r: srx_proto::ScheduleRecord = self.rpc_call(srx_proto::CMD_SCHEDULE_RUN_NOW, &req)?;
        Ok(AppControlScheduleRecord {
            automation_id: r.automation_id,
            repo_root: scrub_text(&r.repo_root),
            cron_expr: r.cron_expr,
            prompt_text: scrub_text(&r.prompt_text),
            enabled: r.enabled,
            last_run_ns: r.last_run_ns,
            created_ns: r.created_ns,
        })
    }

    fn list_subagents(&self) -> Result<Vec<AppControlSubagentInfo>, McpError> {
        let rows: Vec<srx_proto::SubagentDto> = self.rpc_call(srx_proto::CMD_SUBAGENT_LIST, &())?;
        Ok(rows
            .into_iter()
            .map(|s| AppControlSubagentInfo {
                conversation_id: s.conversation_id,
                type_name: s.type_name,
                role: scrub_text(&s.role),
                state: s.state,
                workspace_mode: s.workspace_mode,
                inbox_len: s.inbox_len,
                created_ns: s.created_ns,
            })
            .collect())
    }

    fn spawn_subagent(
        &self,
        type_name: &str,
        role: &str,
        prompt: &str,
        workspace_mode: Option<&str>,
    ) -> Result<AppControlSubagentInfo, McpError> {
        let req = srx_proto::SubagentSpawnReq {
            type_name: type_name.to_owned(),
            role: role.to_owned(),
            prompt: scrub_text(prompt),
            workspace_mode: workspace_mode.map(str::to_owned),
        };
        let s: srx_proto::SubagentDto = self.rpc_call(srx_proto::CMD_SUBAGENT_SPAWN, &req)?;
        Ok(AppControlSubagentInfo {
            conversation_id: s.conversation_id,
            type_name: s.type_name,
            role: scrub_text(&s.role),
            state: s.state,
            workspace_mode: s.workspace_mode,
            inbox_len: s.inbox_len,
            created_ns: s.created_ns,
        })
    }

    fn message_subagent(
        &self,
        conversation_id: &str,
        message: &str,
    ) -> Result<AppControlSubagentMessageResult, McpError> {
        let req = srx_proto::SubagentMessageReq {
            conversation_id: conversation_id.to_owned(),
            message: scrub_text(message),
        };
        let r: srx_proto::SubagentMessageResp =
            self.rpc_call(srx_proto::CMD_SUBAGENT_MESSAGE, &req)?;
        Ok(AppControlSubagentMessageResult {
            conversation_id: r.conversation_id,
            inbox_len: r.inbox_len,
        })
    }

    fn kill_subagent(
        &self,
        conversation_id: Option<&str>,
        kill_all: bool,
    ) -> Result<AppControlSubagentKillResult, McpError> {
        let req = srx_proto::SubagentKillReq {
            conversation_id: conversation_id.map(str::to_owned),
            kill_all,
        };
        let r: srx_proto::SubagentKillResp = self.rpc_call(srx_proto::CMD_SUBAGENT_KILL, &req)?;
        Ok(AppControlSubagentKillResult {
            killed_count: r.killed_count,
        })
    }

    fn worktree_diff_summary(
        &self,
        worktree_id: &str,
        base_ref: Option<&str>,
    ) -> Result<AppControlWorktreeDiffSummary, McpError> {
        let req = srx_proto::WorktreeDiffSummaryReq {
            worktree_id: worktree_id.to_owned(),
            base_ref: base_ref.map(str::to_owned),
        };
        let resp: srx_proto::WorktreeDiffSummaryResp =
            self.rpc_call(srx_proto::CMD_WORKTREE_DIFF_SUMMARY, &req)?;
        Ok(AppControlWorktreeDiffSummary {
            worktree_id: resp.worktree_id,
            files: resp
                .files
                .into_iter()
                .map(|f| AppControlDiffFileSummary {
                    rel_path: scrub_text(&f.rel_path),
                    added_lines: f.added_lines,
                    removed_lines: f.removed_lines,
                    hunk_count: f.hunk_count,
                    binary: f.binary,
                })
                .collect(),
            truncated: resp.truncated,
        })
    }

    fn worktree_pr_draft(
        &self,
        worktree_id: &str,
        base_branch: Option<&str>,
        title: Option<&str>,
    ) -> Result<AppControlWorktreePrDraft, McpError> {
        let req = srx_proto::WorktreePrDraftReq {
            worktree_id: worktree_id.to_owned(),
            base_branch: base_branch.map(str::to_owned),
            title: title.map(scrub_text),
        };
        let resp: srx_proto::WorktreePrDraftResp =
            self.rpc_call(srx_proto::CMD_WORKTREE_PR_DRAFT, &req)?;
        Ok(AppControlWorktreePrDraft {
            worktree_id: resp.worktree_id,
            head_branch: scrub_text(&resp.head_branch),
            base_branch: scrub_text(&resp.base_branch),
            title: scrub_text(&resp.title),
            body_markdown: scrub_text(&resp.body_markdown),
            files_changed: resp.files_changed,
            insertions: resp.insertions,
            deletions: resp.deletions,
        })
    }

    fn remove_worktree(
        &self,
        worktree_id: &str,
        force: bool,
    ) -> Result<AppControlWorktreeRemoveResult, McpError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RemoveResp {
            removed: bool,
        }
        let req = srx_proto::WorktreeRemoveReq {
            id: worktree_id.to_owned(),
            force,
        };
        let resp: RemoveResp = self.rpc_call(srx_proto::CMD_WORKTREE_REMOVE, &req)?;
        Ok(AppControlWorktreeRemoveResult {
            worktree_id: worktree_id.to_owned(),
            removed: resp.removed,
        })
    }

    fn kill_session(&self, session_id: &str) -> Result<AppControlSessionKillResult, McpError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct KillResp {
            killed: bool,
        }
        let req = srx_proto::SessionKillReq {
            session_id: session_id.to_owned(),
        };
        let resp: KillResp = self.rpc_call(srx_proto::CMD_SESSION_KILL, &req)?;
        Ok(AppControlSessionKillResult {
            session_id: session_id.to_owned(),
            killed: resp.killed,
        })
    }

    fn list_approvals(&self) -> Result<Vec<AppControlApprovalInfo>, McpError> {
        let rows: Vec<srx_proto::PendingApprovalRecord> =
            self.rpc_call(srx_proto::CMD_APPROVAL_LIST, &())?;
        Ok(rows
            .into_iter()
            .map(|r| AppControlApprovalInfo {
                id: r.id,
                session_id: r.session_id,
                title: scrub_text(&r.title),
                scope: scrub_text(&r.scope),
                status: scrub_text(&r.status),
                created_ns: r.created_ns,
                decided_ns: r.decided_ns,
            })
            .collect())
    }

    fn list_paired_devices(&self) -> Result<Vec<AppControlPairedDevice>, McpError> {
        let page: srx_proto::PairListPageResp = self.rpc_call(
            srx_proto::CMD_PAIR_LIST,
            &srx_proto::PairListPageReq::default(),
        )?;
        Ok(page
            .items
            .into_iter()
            .map(|d| AppControlPairedDevice {
                id: d.id,
                surface: scrub_text(&d.surface),
                approved: d.approved,
                revoked: d.revoked,
                created_ns: d.created_ns,
                expires_ns: d.expires_ns,
                ticket_issued: !d.ticket_code.is_empty(),
            })
            .collect())
    }

    fn create_pair(
        &self,
        surface: &str,
        ttl_secs: Option<u32>,
    ) -> Result<AppControlPairedDevice, McpError> {
        let req = srx_proto::PairCreateReq {
            surface: surface.to_owned(),
            ttl_secs,
        };
        let d: srx_proto::PairedDeviceRecord = self.rpc_call(srx_proto::CMD_PAIR_CREATE, &req)?;
        Ok(AppControlPairedDevice {
            id: d.id,
            surface: scrub_text(&d.surface),
            approved: d.approved,
            revoked: d.revoked,
            created_ns: d.created_ns,
            expires_ns: d.expires_ns,
            ticket_issued: !d.ticket_code.is_empty(),
        })
    }

    fn revoke_pair(&self, device_id: &str) -> Result<AppControlPairRevokeResult, McpError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RevokeResp {
            revoked: bool,
        }
        let req = srx_proto::PairRevokeReq {
            device_id: device_id.to_owned(),
        };
        let resp: RevokeResp = self.rpc_call(srx_proto::CMD_PAIR_REVOKE, &req)?;
        Ok(AppControlPairRevokeResult {
            device_id: device_id.to_owned(),
            revoked: resp.revoked,
        })
    }

    fn worktree_diff_file(
        &self,
        worktree_id: &str,
        rel_path: &str,
        base_ref: Option<&str>,
    ) -> Result<AppControlWorktreeDiffFile, McpError> {
        let req = srx_proto::WorktreeDiffFileReq {
            worktree_id: worktree_id.to_owned(),
            rel_path: rel_path.to_owned(),
            base_ref: base_ref.map(str::to_owned),
        };
        let resp: srx_proto::WorktreeDiffFileResp =
            self.rpc_call(srx_proto::CMD_WORKTREE_DIFF_FILE, &req)?;
        Ok(AppControlWorktreeDiffFile {
            worktree_id: scrub_text(&resp.worktree_id),
            rel_path: scrub_text(&resp.rel_path),
            hunks: resp
                .hunks
                .into_iter()
                .map(|h| AppControlDiffHunk {
                    hunk_hash: h.hunk_hash,
                    old_start: h.old_start,
                    old_lines: h.old_lines,
                    new_start: h.new_start,
                    new_lines: h.new_lines,
                    unified_patch: scrub_text(&h.unified_patch),
                })
                .collect(),
            truncated: resp.truncated,
        })
    }

    fn list_diff_comments(
        &self,
        file_path: Option<&str>,
        session_id: Option<&str>,
        worktree_id: Option<&str>,
    ) -> Result<Vec<AppControlDiffComment>, McpError> {
        let req = srx_proto::DiffCommentListReq {
            file_path: file_path.map(str::to_owned),
            session_id: session_id.map(str::to_owned),
            worktree_id: worktree_id.map(str::to_owned),
        };
        let rows: Vec<srx_proto::DiffCommentRecord> =
            self.rpc_call(srx_proto::CMD_DIFF_COMMENT_LIST, &req)?;
        Ok(rows.into_iter().map(map_diff_comment).collect())
    }

    fn add_diff_comment(
        &self,
        worktree_id: Option<&str>,
        file_path: &str,
        content_hash: &str,
        line_start: u32,
        line_end: u32,
        author: &str,
        body: &str,
        session_id: Option<&str>,
    ) -> Result<AppControlDiffComment, McpError> {
        let req = srx_proto::DiffCommentAddReq {
            worktree_id: worktree_id.map(str::to_owned),
            file_path: file_path.to_owned(),
            content_hash: content_hash.to_owned(),
            line_start,
            line_end,
            author: author.to_owned(),
            body: body.to_owned(),
            session_id: session_id.map(str::to_owned),
        };
        let row: srx_proto::DiffCommentRecord =
            self.rpc_call(srx_proto::CMD_DIFF_COMMENT_ADD, &req)?;
        Ok(map_diff_comment(row))
    }

    fn resolve_diff_comment(
        &self,
        annotation_id: &str,
        resolved: bool,
    ) -> Result<AppControlDiffCommentResolveResult, McpError> {
        let req = srx_proto::DiffCommentResolveReq {
            annotation_id: annotation_id.to_owned(),
            resolved,
        };
        let resp: srx_proto::DiffCommentResolveResp =
            self.rpc_call(srx_proto::CMD_DIFF_COMMENT_RESOLVE, &req)?;
        Ok(AppControlDiffCommentResolveResult {
            annotation_id: resp.annotation_id,
            resolved: resp.resolved,
            updated: resp.updated,
        })
    }

    fn list_customizations(&self) -> Result<AppControlCustomizationList, McpError> {
        let resp: srx_proto::CustomizationListResp =
            self.rpc_call(srx_proto::CMD_CUSTOMIZATION_LIST, &())?;
        let map_entries = |rows: Vec<srx_proto::CustomizationEntryDto>| {
            rows.into_iter()
                .map(|e| AppControlCustomizationEntry {
                    name: scrub_text(&e.name),
                    path: scrub_text(&e.path),
                    scope: scrub_text(&e.scope),
                    trigger: e.trigger.map(|t| scrub_text(&t)),
                    enabled: e.enabled,
                })
                .collect()
        };
        Ok(AppControlCustomizationList {
            rules: map_entries(resp.rules),
            skills: map_entries(resp.skills),
            plugins: map_entries(resp.plugins),
            mcp_servers: map_entries(resp.mcp_servers),
            hooks: map_entries(resp.hooks),
            sidecars: map_entries(resp.sidecars),
        })
    }

    fn diag_bundle(&self) -> Result<AppControlDiagSummary, McpError> {
        let dto: srx_proto::DiagBundleDto = self.rpc_call(srx_proto::CMD_DIAG_BUNDLE, &())?;
        Ok(AppControlDiagSummary {
            schema_version: dto.schema_version,
            srx_version: scrub_text(&dto.srx_version),
            os: scrub_text(&dto.os),
            arch: scrub_text(&dto.arch),
            autonomy_mode: format!("{:?}", dto.autonomy_mode),
            sandbox_tier: format!("{:?}", dto.sandbox_tier),
            egress_tier: format!("{:?}", dto.egress_tier),
            audit_db_present: dto.audit_db_present,
            audit_chain_ok: dto.audit_chain_ok,
            audit_table_counts: dto.audit_table_counts,
            sandbox_backend: scrub_text(&dto.sandbox_backend),
            egress_enforcement: scrub_text(&dto.egress_enforcement),
            can_enforce_airgap_alone: dto.can_enforce_airgap_alone,
            cedar_schema_valid: dto.cedar_schema_valid,
        })
    }

    fn workspace_file_list(
        &self,
        worktree_id: &str,
        rel_dir: &str,
        limit: u16,
        cursor: Option<&str>,
    ) -> Result<AppControlWorkspaceFileList, McpError> {
        let req = srx_proto::WorkspaceFileListReq {
            worktree_id: worktree_id.to_owned(),
            rel_dir: rel_dir.to_owned(),
            limit,
            cursor: cursor.map(str::to_owned),
        };
        let resp: srx_proto::WorkspaceFileListResp =
            self.rpc_call(srx_proto::CMD_WORKSPACE_FILE_LIST, &req)?;
        Ok(AppControlWorkspaceFileList {
            entries: resp
                .entries
                .into_iter()
                .map(|e| AppControlWorkspaceFileEntry {
                    rel_path: scrub_text(&e.rel_path),
                    is_dir: e.is_dir,
                    size_bytes: e.size_bytes,
                })
                .collect(),
            next_cursor: resp.next_cursor.map(|c| scrub_text(&c)),
            truncated: resp.truncated,
        })
    }

    fn workspace_file_read(
        &self,
        worktree_id: &str,
        rel_path: &str,
        offset: u64,
        max_bytes: u32,
    ) -> Result<AppControlWorkspaceFileRead, McpError> {
        let req = srx_proto::WorkspaceFileReadReq {
            worktree_id: worktree_id.to_owned(),
            rel_path: rel_path.to_owned(),
            offset,
            max_bytes,
        };
        let resp: srx_proto::WorkspaceFileReadResp =
            self.rpc_call(srx_proto::CMD_WORKSPACE_FILE_READ, &req)?;
        Ok(AppControlWorkspaceFileRead {
            rel_path: scrub_text(&resp.rel_path),
            offset: resp.offset,
            total_bytes: resp.total_bytes,
            eof: resp.eof,
            content_utf8: scrub_text(&resp.content_utf8),
        })
    }

    fn worktree_status(&self, worktree_id: &str) -> Result<AppControlWorktreeStatus, McpError> {
        let req = srx_proto::WorktreeStatusReq {
            id: worktree_id.to_owned(),
        };
        let resp: srx_proto::WorktreeStatusResp =
            self.rpc_call(srx_proto::CMD_WORKTREE_STATUS, &req)?;
        Ok(AppControlWorktreeStatus {
            worktree_id: resp.record.id,
            slug: scrub_text(&resp.record.slug),
            branch: scrub_text(&resp.record.branch),
            path: scrub_text(&resp.record.path),
            exists: resp.exists,
            dirty_files: resp.dirty_files,
            head_oid: resp.head_oid.map(|o| scrub_text(&o)),
        })
    }

    fn fork_session(
        &self,
        session_id: &str,
        turn_index: Option<u32>,
        isolated_worktree: bool,
        worktree_slug: Option<&str>,
    ) -> Result<AppControlSessionForkResult, McpError> {
        let req = srx_proto::SessionForkReq {
            session_id: session_id.to_owned(),
            turn_index,
            isolated_worktree,
            worktree_slug: worktree_slug.map(str::to_owned),
        };
        let resp: srx_proto::SessionForkResp = self.rpc_call(srx_proto::CMD_SESSION_FORK, &req)?;
        Ok(AppControlSessionForkResult {
            new_session_id: resp.new_session_id,
            parent_session_id: resp.parent_session_id,
            turn_index: resp.turn_index,
            workspace_path: scrub_text(&resp.workspace_path),
            worktree_slug: resp.worktree_slug.map(|s| scrub_text(&s)),
        })
    }

    fn bg_tasks_summary(
        &self,
        include_completed: bool,
        limit: u16,
    ) -> Result<AppControlBgTasksSummary, McpError> {
        let req = srx_proto::BgTasksSummaryReq {
            include_completed,
            limit,
        };
        let resp: srx_proto::BgTasksSummaryResp =
            self.rpc_call(srx_proto::CMD_BG_TASKS_SUMMARY, &req)?;
        Ok(AppControlBgTasksSummary {
            active_count: resp.active_count,
            failed_count: resp.failed_count,
            entries: resp
                .entries
                .into_iter()
                .map(|e| AppControlBgTaskEntry {
                    id: e.id,
                    kind: match e.kind {
                        srx_proto::BgTaskRollupKind::Run => "run",
                        srx_proto::BgTaskRollupKind::Task => "task",
                        srx_proto::BgTaskRollupKind::Schedule => "schedule",
                        srx_proto::BgTaskRollupKind::Subagent => "subagent",
                        srx_proto::BgTaskRollupKind::Process => "process",
                    }
                    .to_owned(),
                    label: scrub_text(&e.label),
                    state: scrub_text(&e.state),
                    failed: e.failed,
                })
                .collect(),
            truncated: resp.truncated,
        })
    }

    fn list_machines(&self) -> Result<Vec<AppControlMachineInfo>, McpError> {
        let rows: Vec<srx_proto::MachineRecord> =
            self.rpc_call(srx_proto::CMD_MACHINE_LIST, &())?;
        Ok(rows
            .into_iter()
            .map(|m| AppControlMachineInfo {
                machine_id: m.machine_id,
                label: scrub_text(&m.label),
                transport: scrub_text(&m.transport),
                host: scrub_text(&m.host),
                user: m.user.map(|u| scrub_text(&u)),
                verified: m.verified,
            })
            .collect())
    }

    fn list_chat_sessions(
        &self,
        include_archived: bool,
    ) -> Result<Vec<AppControlChatSession>, McpError> {
        let req = srx_proto::ChatSessionListReq { include_archived };
        let rows: Vec<srx_proto::ChatSessionRecord> =
            self.rpc_call(srx_proto::CMD_CHAT_SESSION_LIST, &req)?;
        Ok(rows.into_iter().map(map_chat_session).collect())
    }

    fn create_chat_session(
        &self,
        title: Option<&str>,
        agent_mode: Option<&str>,
        parent_session_id: Option<&str>,
        worktree_id: Option<&str>,
    ) -> Result<AppControlChatSession, McpError> {
        let req = srx_proto::ChatSessionCreateReq {
            repo_id: None,
            title: title.map(str::to_owned),
            agent_mode: agent_mode.map(str::to_owned),
            parent_session_id: parent_session_id.map(str::to_owned),
            worktree_id: worktree_id.map(str::to_owned),
        };
        let row: srx_proto::ChatSessionRecord =
            self.rpc_call(srx_proto::CMD_CHAT_SESSION_CREATE, &req)?;
        Ok(map_chat_session(row))
    }

    fn get_chat_session(&self, session_id: &str) -> Result<AppControlChatSessionDetail, McpError> {
        let req = srx_proto::ChatSessionIdReq {
            session_id: session_id.to_owned(),
        };
        let resp: srx_proto::ChatSessionDetailResp =
            self.rpc_call(srx_proto::CMD_CHAT_SESSION_GET, &req)?;
        let node_count = resp.nodes.len();
        let inbox_count = resp.inbox.len();
        let start = node_count.saturating_sub(MAX_APP_CONTROL_LIST_ITEMS);
        let nodes = resp
            .nodes
            .into_iter()
            .skip(start)
            .map(|n| AppControlChatNode {
                node_id: n.node_id,
                turn_index: n.turn_index,
                role: scrub_text(&n.role),
                content: scrub_text(&n.content),
                model_id: n.model_id.map(|m| scrub_text(&m)),
                trust_rank: n.trust_rank,
                tainted: n.tainted,
                created_ns: n.created_ns,
            })
            .collect();
        Ok(AppControlChatSessionDetail {
            session: map_chat_session(resp.session),
            node_count,
            inbox_count,
            nodes,
        })
    }

    fn update_chat_session(
        &self,
        session_id: &str,
        title: Option<&str>,
        archived: Option<bool>,
        agent_mode: Option<&str>,
    ) -> Result<AppControlChatSession, McpError> {
        let req = srx_proto::ChatSessionUpdateReq {
            session_id: session_id.to_owned(),
            title: title.map(str::to_owned),
            archived,
            agent_mode: agent_mode.map(str::to_owned),
        };
        let row: srx_proto::ChatSessionRecord =
            self.rpc_call(srx_proto::CMD_CHAT_SESSION_UPDATE, &req)?;
        Ok(map_chat_session(row))
    }

    fn delete_chat_session(
        &self,
        session_id: &str,
    ) -> Result<AppControlChatDeleteResult, McpError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ChatDeleteResp {
            deleted: bool,
        }
        let req = srx_proto::ChatSessionIdReq {
            session_id: session_id.to_owned(),
        };
        let resp: ChatDeleteResp = self.rpc_call(srx_proto::CMD_CHAT_SESSION_DELETE, &req)?;
        Ok(AppControlChatDeleteResult {
            session_id: session_id.to_owned(),
            deleted: resp.deleted,
        })
    }

    fn list_chat_backends(&self) -> Result<AppControlChatBackendList, McpError> {
        let resp: srx_proto::ChatBackendListResp =
            self.rpc_call(srx_proto::CMD_CHAT_BACKEND_LIST, &())?;
        Ok(AppControlChatBackendList {
            egress_tier: format!("{:?}", resp.egress_tier),
            backends: resp
                .backends
                .into_iter()
                .map(|b| AppControlChatBackendInfo {
                    profile_id: scrub_text(&b.profile_id),
                    label: scrub_text(&b.label),
                    provider_id: scrub_text(&b.provider_id),
                    trust_tier: format!("{:?}", b.trust_tier),
                    available: b.available,
                    models: b.models.into_iter().map(|m| scrub_text(&m)).collect(),
                    has_keyring_ref: b.keyring_ref.is_some(),
                    detail: b.detail.map(|d| scrub_text(&d)),
                })
                .collect(),
        })
    }

    fn list_runs(&self) -> Result<Vec<AppControlRunInfo>, McpError> {
        let rows: Vec<srx_proto::RunRecord> = self.rpc_call(srx_proto::CMD_RUN_LIST, &())?;
        Ok(rows.into_iter().map(map_run).collect())
    }

    fn create_run(
        &self,
        name: &str,
        worktree_id: Option<&str>,
        max_depth: Option<u32>,
    ) -> Result<AppControlRunInfo, McpError> {
        let req = srx_proto::RunCreateReq {
            name: name.to_owned(),
            worktree_id: worktree_id.map(str::to_owned),
            max_depth,
        };
        let row: srx_proto::RunRecord = self.rpc_call(srx_proto::CMD_RUN_CREATE, &req)?;
        Ok(map_run(row))
    }

    fn update_run(&self, run_id: &str, status: &str) -> Result<AppControlRunInfo, McpError> {
        let req = srx_proto::RunUpdateReq {
            run_id: run_id.to_owned(),
            status: status.to_owned(),
        };
        let row: srx_proto::RunRecord = self.rpc_call(srx_proto::CMD_RUN_UPDATE, &req)?;
        Ok(map_run(row))
    }

    fn list_tasks(&self, run_id: &str) -> Result<Vec<AppControlTaskInfo>, McpError> {
        let req = srx_proto::TaskListReq {
            run_id: run_id.to_owned(),
        };
        let rows: Vec<srx_proto::TaskRecord> = self.rpc_call(srx_proto::CMD_TASK_LIST, &req)?;
        Ok(rows.into_iter().map(map_task).collect())
    }

    fn create_task(
        &self,
        run_id: &str,
        title: &str,
        spec: &str,
        depends_on: &[String],
    ) -> Result<AppControlTaskInfo, McpError> {
        let req = srx_proto::TaskCreateReq {
            run_id: run_id.to_owned(),
            title: title.to_owned(),
            spec: spec.to_owned(),
            depends_on: depends_on.to_vec(),
        };
        let row: srx_proto::TaskRecord = self.rpc_call(srx_proto::CMD_TASK_CREATE, &req)?;
        Ok(map_task(row))
    }

    fn list_workers(&self, run_id: &str) -> Result<Vec<AppControlWorkerDispatchInfo>, McpError> {
        let req = srx_proto::WorkerListReq {
            run_id: run_id.to_owned(),
        };
        let rows: Vec<srx_proto::DispatchRecord> =
            self.rpc_call(srx_proto::CMD_WORKER_LIST, &req)?;
        Ok(rows
            .into_iter()
            .map(|w| AppControlWorkerDispatchInfo {
                dispatch_id: w.dispatch_id,
                run_id: w.run_id,
                task_id: w.task_id,
                worktree_id: w.worktree_id,
                session_id: w.session_id,
                agent: scrub_text(&w.agent),
                depth: w.depth,
                status: scrub_text(&w.status),
                summary: w.summary.map(|s| scrub_text(&s)),
                created_ns: w.created_ns,
                settled_ns: w.settled_ns,
            })
            .collect())
    }

    fn list_gates(&self, run_id: &str) -> Result<Vec<AppControlGateInfo>, McpError> {
        let req = srx_proto::GateListReq {
            run_id: run_id.to_owned(),
        };
        let rows: Vec<srx_proto::GateRecord> = self.rpc_call(srx_proto::CMD_GATE_LIST, &req)?;
        Ok(rows.into_iter().map(map_gate).collect())
    }

    fn create_gate(
        &self,
        run_id: &str,
        task_id: Option<&str>,
        question: &str,
        options: &[String],
    ) -> Result<AppControlGateInfo, McpError> {
        let req = srx_proto::GateCreateReq {
            run_id: run_id.to_owned(),
            task_id: task_id.map(str::to_owned),
            question: question.to_owned(),
            options: options.to_vec(),
        };
        let row: srx_proto::GateRecord = self.rpc_call(srx_proto::CMD_GATE_CREATE, &req)?;
        Ok(map_gate(row))
    }

    fn send_mailbox(
        &self,
        run_id: &str,
        sender: &str,
        recipient: &str,
        body: &str,
    ) -> Result<AppControlMailboxMessage, McpError> {
        let req = srx_proto::MailboxSendReq {
            run_id: run_id.to_owned(),
            sender: scrub_text(sender),
            recipient: scrub_text(recipient),
            body: scrub_text(body),
        };
        let row: srx_proto::MailboxMessage = self.rpc_call(srx_proto::CMD_MAILBOX_SEND, &req)?;
        Ok(map_mailbox(row))
    }

    fn check_mailbox(
        &self,
        run_id: &str,
        recipient: &str,
    ) -> Result<Vec<AppControlMailboxMessage>, McpError> {
        let req = srx_proto::MailboxCheckReq {
            run_id: run_id.to_owned(),
            recipient: scrub_text(recipient),
            mark_read: false,
        };
        let rows: Vec<srx_proto::MailboxMessage> =
            self.rpc_call(srx_proto::CMD_MAILBOX_CHECK, &req)?;
        Ok(rows
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(map_mailbox)
            .collect())
    }

    fn update_worktree_card(
        &self,
        worktree_id: &str,
        card_state: srx_proto::WorktreeCardState,
    ) -> Result<AppControlWorktreeCardInfo, McpError> {
        let req = srx_proto::WorktreeCardUpdateReq {
            id: worktree_id.to_owned(),
            card_state,
        };
        let rec: srx_proto::WorktreeRecord =
            self.rpc_call(srx_proto::CMD_WORKTREE_UPDATE_CARD, &req)?;
        Ok(AppControlWorktreeCardInfo {
            id: rec.id,
            slug: scrub_text(&rec.slug),
            branch: scrub_text(&rec.branch),
            card_state: rec.card_state.as_str().to_owned(),
            updated_ns: rec.updated_ns,
        })
    }

    fn list_wakeups(&self, workspace_id: &str) -> Result<Vec<AppControlWakeupRule>, McpError> {
        let req = srx_proto::WakeupListReq {
            workspace_id: workspace_id.to_owned(),
        };
        let rows: Vec<srx_proto::WakeupRuleDto> =
            self.rpc_call(srx_proto::CMD_WAKEUP_LIST, &req)?;
        Ok(rows
            .into_iter()
            .take(MAX_APP_CONTROL_LIST_ITEMS)
            .map(map_wakeup)
            .collect())
    }

    fn explain_wakeup(&self, wakeup_id: &str) -> Result<AppControlWakeupExplain, McpError> {
        let req = srx_proto::WakeupExplainReq {
            wakeup_id: wakeup_id.to_owned(),
        };
        let dto: srx_proto::WakeupExplainDto =
            self.rpc_call(srx_proto::CMD_WAKEUP_EXPLAIN, &req)?;
        Ok(AppControlWakeupExplain {
            wakeup_id: dto.wakeup_id,
            last_decision_code: scrub_text(&dto.last_decision_code),
            pass_count: dto.pass_count,
            workspace_hour_fires: dto.workspace_hour_fires,
            breaker_paused: dto.breaker_paused,
        })
    }

    fn explain_autopilot(
        &self,
        automation_id: &str,
    ) -> Result<AppControlAutopilotExplain, McpError> {
        let req = srx_proto::AutopilotExplainReq {
            automation_id: automation_id.to_owned(),
        };
        let dto: srx_proto::AutopilotExplainDto =
            self.rpc_call(srx_proto::CMD_AUTOPILOT_EXPLAIN, &req)?;
        Ok(AppControlAutopilotExplain {
            automation_id: dto.automation_id,
            timezone: dto.timezone.map(|t| scrub_text(&t)),
            last_scheduled_utc_ns: dto.last_scheduled_utc_ns,
            max_usd_per_day_micro_usd: dto.max_usd_per_day_micro_usd,
            draft_only: dto.draft_only,
            paused_reason: dto.paused_reason.map(|p| scrub_text(&p)),
        })
    }
}

fn map_mailbox(m: srx_proto::MailboxMessage) -> AppControlMailboxMessage {
    AppControlMailboxMessage {
        id: m.id,
        run_id: m.run_id,
        sender: scrub_text(&m.sender),
        recipient: scrub_text(&m.recipient),
        body: scrub_text(&m.body),
        read: m.read,
        created_ns: m.created_ns,
    }
}

fn map_wakeup(w: srx_proto::WakeupRuleDto) -> AppControlWakeupRule {
    AppControlWakeupRule {
        wakeup_id: w.wakeup_id,
        workspace_id: w.workspace_id,
        task_id: w.task_id,
        trigger_kind: scrub_text(&w.trigger_kind),
        predicate_jcs: scrub_text(&w.predicate_jcs),
        max_fires: w.max_fires,
        cooldown_secs: w.cooldown_secs,
        deadline_ns: w.deadline_ns,
        enabled: w.enabled,
        breaker_paused: w.breaker_paused,
        last_eval_ns: w.last_eval_ns,
        last_decision_code: scrub_text(&w.last_decision_code),
        consecutive_skips: w.consecutive_skips,
        pass_count: w.pass_count,
        next_fire_ns: w.next_fire_ns,
        created_ns: w.created_ns,
    }
}

fn map_run(r: srx_proto::RunRecord) -> AppControlRunInfo {
    AppControlRunInfo {
        id: r.id,
        name: scrub_text(&r.name),
        worktree_id: r.worktree_id.map(|w| scrub_text(&w)),
        max_depth: r.max_depth,
        status: scrub_text(&r.status),
        created_ns: r.created_ns,
    }
}

fn map_task(t: srx_proto::TaskRecord) -> AppControlTaskInfo {
    AppControlTaskInfo {
        id: t.id,
        run_id: t.run_id,
        title: scrub_text(&t.title),
        spec: scrub_text(&t.spec),
        depends_on: t.depends_on,
        status: t.status.as_str().to_owned(),
        note: t.note.map(|n| scrub_text(&n)),
        created_ns: t.created_ns,
        updated_ns: t.updated_ns,
    }
}

fn map_gate(g: srx_proto::GateRecord) -> AppControlGateInfo {
    let status = match g.status {
        srx_proto::GateStatus::Open => "open",
        srx_proto::GateStatus::Resolved => "resolved",
    };
    AppControlGateInfo {
        id: g.id,
        run_id: g.run_id,
        task_id: g.task_id,
        question: scrub_text(&g.question),
        options: g.options.into_iter().map(|o| scrub_text(&o)).collect(),
        status: status.to_owned(),
        decision: g.decision.map(|d| scrub_text(&d)),
        resolved_by: g.resolved_by.map(|r| scrub_text(&r)),
        note: g.note.map(|n| scrub_text(&n)),
        created_ns: g.created_ns,
        resolved_ns: g.resolved_ns,
    }
}

fn map_chat_session(r: srx_proto::ChatSessionRecord) -> AppControlChatSession {
    AppControlChatSession {
        session_id: r.session_id,
        parent_session_id: r.parent_session_id,
        repo_id: scrub_text(&r.repo_id),
        title: scrub_text(&r.title),
        agent_mode: scrub_text(&r.agent_mode),
        autonomy_mode: scrub_text(&r.autonomy_mode),
        sandbox_tier: scrub_text(&r.sandbox_tier),
        egress_tier: scrub_text(&r.egress_tier),
        tainted: r.tainted,
        archived: r.archived,
        created_ns: r.created_ns,
        updated_ns: r.updated_ns,
        worktree_id: r.worktree_id.map(|w| scrub_text(&w)),
    }
}

fn map_diff_comment(r: srx_proto::DiffCommentRecord) -> AppControlDiffComment {
    AppControlDiffComment {
        annotation_id: r.annotation_id,
        file_path: scrub_text(&r.file_path),
        base_oid_hex: r.base_oid_hex,
        line_start: r.line_start,
        line_end: r.line_end,
        line_blake3_prefix_hex: r.line_blake3_prefix_hex,
        trust_rank: r.trust_rank,
        author: scrub_text(&r.author),
        body: scrub_text(&r.body),
        created_ns: r.created_ns,
        resolved: r.resolved,
        session_id: r.session_id.map(|s| scrub_text(&s)),
        worktree_id: r.worktree_id.map(|w| scrub_text(&w)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSessionArgs {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWorktreeArgs {
    slug: String,
    base_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitCommitArgs {
    worktree_id: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateScheduleArgs {
    name: String,
    cron_expr: String,
    prompt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallSkillArgs {
    skill_id: String,
    source_digest_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetSettingArgs {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetSettingArgs {
    key: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateThreadArgs {
    title: String,
    provider: String,
    model: String,
    #[serde(default)]
    worktree_id: Option<String>,
    #[serde(default)]
    branch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffThreadArgs {
    source_thread_id: String,
    target_provider: String,
    target_model: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    create_worktree: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListCheckpointsArgs {
    thread_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCheckpointArgs {
    thread_id: String,
    turn_index: u32,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevertCheckpointArgs {
    thread_id: String,
    checkpoint_id: String,
    #[serde(default)]
    revert_files: bool,
    #[serde(default)]
    expected_tree_oid: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveThreadArgs {
    thread_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchThreadModelArgs {
    thread_id: String,
    provider: String,
    model: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushThreadQueueArgs {
    thread_id: String,
    #[serde(default)]
    mode: Option<String>,
    prompt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListThreadQueueArgs {
    thread_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleToggleArgs {
    automation_id: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleIdArgs {
    automation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubagentSpawnArgs {
    type_name: String,
    role: String,
    prompt: String,
    #[serde(default)]
    workspace_mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubagentMessageArgs {
    conversation_id: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubagentKillArgs {
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    kill_all: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeDiffSummaryArgs {
    worktree_id: String,
    #[serde(default)]
    base_ref: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreePrDraftArgs {
    worktree_id: String,
    #[serde(default)]
    base_branch: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeRemoveArgs {
    worktree_id: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionKillArgs {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairCreateArgs {
    surface: String,
    #[serde(default)]
    ttl_secs: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRevokeArgs {
    device_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeDiffFileArgs {
    worktree_id: String,
    rel_path: String,
    #[serde(default)]
    base_ref: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffCommentListArgs {
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    worktree_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffCommentAddArgs {
    #[serde(default)]
    worktree_id: Option<String>,
    file_path: String,
    content_hash: String,
    line_start: u32,
    line_end: u32,
    author: String,
    body: String,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffCommentResolveArgs {
    annotation_id: String,
    resolved: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceFileListArgs {
    worktree_id: String,
    #[serde(default)]
    rel_dir: String,
    #[serde(default = "default_file_list_limit")]
    limit: u16,
    #[serde(default)]
    cursor: Option<String>,
}

fn default_file_list_limit() -> u16 {
    100
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceFileReadArgs {
    worktree_id: String,
    rel_path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default = "default_file_read_max_bytes")]
    max_bytes: u32,
}

fn default_file_read_max_bytes() -> u32 {
    8192
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeStatusArgs {
    worktree_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionForkArgs {
    session_id: String,
    #[serde(default)]
    turn_index: Option<u32>,
    #[serde(default)]
    isolated_worktree: bool,
    #[serde(default)]
    worktree_slug: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BgTasksSummaryArgs {
    #[serde(default)]
    include_completed: bool,
    #[serde(default = "default_bg_tasks_limit")]
    limit: u16,
}

fn default_bg_tasks_limit() -> u16 {
    50
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatListArgs {
    #[serde(default)]
    include_archived: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatCreateArgs {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    agent_mode: Option<String>,
    #[serde(default)]
    parent_session_id: Option<String>,
    #[serde(default)]
    worktree_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatIdArgs {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatUpdateArgs {
    session_id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    archived: Option<bool>,
    #[serde(default)]
    agent_mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunCreateArgs {
    name: String,
    #[serde(default)]
    worktree_id: Option<String>,
    #[serde(default)]
    max_depth: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunUpdateArgs {
    run_id: String,
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunIdArgs {
    run_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskCreateArgs {
    run_id: String,
    title: String,
    spec: String,
    #[serde(default)]
    depends_on: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateCreateArgs {
    run_id: String,
    #[serde(default)]
    task_id: Option<String>,
    question: String,
    options: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxSendArgs {
    run_id: String,
    sender: String,
    recipient: String,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxCheckArgs {
    run_id: String,
    recipient: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorktreeUpdateCardArgs {
    worktree_id: String,
    card_state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeupListArgs {
    workspace_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeupExplainArgs {
    wakeup_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutopilotExplainArgs {
    automation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolsCallParams {
    name: String,
    #[serde(default = "default_empty_object")]
    arguments: Value,
}

fn default_empty_object() -> Value {
    json!({})
}

fn find_tool(name: &str) -> Option<&'static ToolSpec> {
    APP_CONTROL_TOOLS.iter().find(|t| t.name == name)
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: &Value) -> Result<T, McpError> {
    serde_json::from_value(args.clone()).map_err(|e| McpError::FrameInvalid {
        reason: format!("invalid tool arguments: {e}"),
    })
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, McpError> {
    serde_json::to_value(value).map_err(|e| McpError::FrameInvalid {
        reason: format!("tool output serialization failed: {e}"),
    })
}

/// First-party policy-gated app-control MCP server (`srx-app-control`).
pub struct AppControlServer<P, B> {
    policy: P,
    backend: B,
    next_receipt_id: AtomicU64,
    receipts: Mutex<VecDeque<AppControlReceipt>>,
}

/// Builds the `tools/call` result for a tool that succeeded.
///
/// MCP requires the `content` array, and an object in `structuredContent`. So
/// the array of a list tool goes into `items`.
pub(crate) fn tool_call_result(output: Value) -> Value {
    let structured = if output.is_object() {
        output
    } else {
        json!({ "items": output })
    };
    json!({
        "content": [{ "type": "text", "text": structured.to_string() }],
        "structuredContent": structured,
        "isError": false
    })
}

impl<P, B> AppControlServer<P, B>
where
    P: PolicyEngine,
    B: AppControlBackend,
{
    /// Constructs one app-control MCP server backed by `policy` and `backend`.
    pub fn new(policy: P, backend: B) -> Self {
        Self {
            policy,
            backend,
            next_receipt_id: AtomicU64::new(1),
            receipts: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns a reference to the underlying backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns deterministic metadata for all registered app-control tools.
    #[must_use]
    pub fn list_tools(&self) -> Vec<McpToolEntry> {
        APP_CONTROL_TOOLS
            .iter()
            .map(|spec| McpToolEntry {
                stub: ToolStub {
                    name: spec.name.to_owned(),
                    summary_stub: spec.summary.to_owned(),
                    schema_digest: compute_schema_digest(spec.schema_json),
                },
                schema_json: spec.schema_json.to_owned(),
                action_risk: spec.action_risk,
            })
            .collect()
    }

    /// Returns a snapshot of retained audit receipts in chronological order.
    pub fn receipts(&self) -> Result<Vec<AppControlReceipt>, McpError> {
        let guard = self
            .receipts
            .lock()
            .map_err(|_| McpError::TransportFailed {
                detail: "app-control receipt lock poisoned".to_owned(),
            })?;
        Ok(guard.iter().cloned().collect())
    }

    fn record_receipt(
        &self,
        tool_name: &str,
        action_risk: ActionRisk,
        allowed: bool,
        reason: &str,
        args_digest: [u8; 32],
        timestamp_ns: i64,
    ) {
        let receipt_id = self.next_receipt_id.fetch_add(1, Ordering::SeqCst);
        let receipt = AppControlReceipt {
            receipt_id,
            tool_name: sanitize_bounded_text(tool_name, MAX_APP_CONTROL_LABEL_BYTES),
            action_risk,
            allowed,
            reason: sanitize_bounded_text(reason, MAX_APP_CONTROL_RECEIPT_REASON_BYTES),
            args_digest,
            timestamp_ns,
        };
        if let Ok(mut guard) = self.receipts.lock() {
            while guard.len() >= MAX_APP_CONTROL_RECEIPTS {
                let _ = guard.pop_front();
            }
            guard.push_back(receipt);
        }
    }

    fn fail_with_receipt(
        &self,
        tool_name: &str,
        action_risk: ActionRisk,
        args_digest: [u8; 32],
        now_ns: i64,
        err: McpError,
    ) -> Result<Value, McpError> {
        self.record_receipt(
            tool_name,
            action_risk,
            false,
            &err.to_string(),
            args_digest,
            now_ns,
        );
        Err(err)
    }

    fn check_trust_and_mode(spec: &ToolSpec, ctx: &AppControlCallContext) -> Result<(), McpError> {
        if matches!(ctx.agent_mode, AgentMode::Plan | AgentMode::Explore)
            && spec.action_risk != ActionRisk::ReadOnly
        {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "tool '{}' is forbidden in {:?} mode",
                    spec.name, ctx.agent_mode
                ),
            });
        }
        if spec.action_risk == ActionRisk::ReadOnly {
            return Ok(());
        }
        if ctx.tainted_by_untrusted_read && !ctx.human_approved {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "tainted session requires human approval for '{}'",
                    spec.name
                ),
            });
        }
        if ctx.source_trust_rank < TrustRank::VerifiedArtifact && !ctx.human_approved {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "trust rank {:?} cannot amplify into '{}'",
                    ctx.source_trust_rank, spec.name
                ),
            });
        }
        if (spec.name == "srx.skill.install"
            || spec.action_risk == ActionRisk::DestructiveOrPrivilege)
            && !ctx.human_approved
        {
            return Err(McpError::PolicyDenied {
                reason: format!("tool '{}' requires explicit human approval", spec.name),
            });
        }
        Ok(())
    }

    fn evaluate_cedar(
        &self,
        spec: &ToolSpec,
        ctx: &AppControlCallContext,
        args_digest: [u8; 32],
    ) -> Result<(), McpError> {
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: hex_encode(&ctx.session_id.0),
            action: "CallMcp".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("{APP_CONTROL_SERVER_ID}:{}", spec.name),
            context: PolicyContext {
                session_id: ctx.session_id,
                autonomy_mode: ctx.autonomy_mode,
                sandbox_tier: ctx.sandbox_tier,
                egress_tier: ctx.egress_tier,
                agent_mode: ctx.agent_mode,
                tainted_by_untrusted_read: ctx.tainted_by_untrusted_read,
                action_consumes_tainted_input: ctx.tainted_by_untrusted_read,
                target_is_pinned_llm_provider: false,
                source_trust_rank: ctx.source_trust_rank,
                action_risk: spec.action_risk,
                human_approved: ctx.human_approved,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: ctx.surface_kind,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: Some(srx_proto::ContentDigest(args_digest)),
                declassification: None,
            },
        };
        let decision =
            self.policy
                .evaluate(&policy_req, ctx.now_ns)
                .map_err(|e| McpError::PolicyDenied {
                    reason: e.to_string(),
                })?;
        match decision.verdict {
            PolicyVerdict::Permit => Ok(()),
            other => Err(McpError::PolicyDenied {
                reason: format!("{other:?}"),
            }),
        }
    }

    fn dispatch(&self, tool_name: &str, args: &Value) -> Result<Value, McpError> {
        match tool_name {
            "srx.session.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_sessions()?)
            }
            "srx.session.create" => {
                let parsed: CreateSessionArgs = parse_args(args)?;
                validate_text("name", &parsed.name, MAX_APP_CONTROL_LABEL_BYTES)?;
                to_value(&self.backend.create_session(&parsed.name)?)
            }
            "srx.worktree.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_worktrees()?)
            }
            "srx.worktree.create" => {
                let parsed: CreateWorktreeArgs = parse_args(args)?;
                validate_identifier("slug", &parsed.slug)?;
                validate_git_ref("base_ref", &parsed.base_ref)?;
                to_value(
                    &self
                        .backend
                        .create_worktree(&parsed.slug, &parsed.base_ref)?,
                )
            }
            "srx.git.commit" => {
                let parsed: GitCommitArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                validate_text("message", &parsed.message, MAX_APP_CONTROL_VALUE_BYTES)?;
                to_value(
                    &self
                        .backend
                        .git_commit(&parsed.worktree_id, &parsed.message)?,
                )
            }
            "srx.schedule.create" => {
                let parsed: CreateScheduleArgs = parse_args(args)?;
                validate_text("name", &parsed.name, MAX_APP_CONTROL_LABEL_BYTES)?;
                validate_cron_expr(&parsed.cron_expr)?;
                validate_text("prompt", &parsed.prompt, MAX_APP_CONTROL_VALUE_BYTES)?;
                to_value(&self.backend.create_schedule(
                    &parsed.name,
                    &parsed.cron_expr,
                    &parsed.prompt,
                )?)
            }
            "srx.skill.install" => {
                let parsed: InstallSkillArgs = parse_args(args)?;
                validate_skill_id(&parsed.skill_id).map_err(|e| McpError::FrameInvalid {
                    reason: e.to_string(),
                })?;
                validate_digest_hex(&parsed.source_digest_hex)?;
                to_value(
                    &self
                        .backend
                        .install_skill(&parsed.skill_id, &parsed.source_digest_hex)?,
                )
            }
            "srx.settings.get" => {
                let parsed: GetSettingArgs = parse_args(args)?;
                if is_locked_app_setting_key(&parsed.key) {
                    return Err(McpError::PolicyDenied {
                        reason: format!("setting '{}' is locked by SafetyCapsuleLock", parsed.key),
                    });
                }
                validate_text("key", &parsed.key, MAX_APP_CONTROL_LABEL_BYTES)?;
                to_value(&self.backend.get_setting(&parsed.key)?)
            }
            "srx.settings.set" => {
                let parsed: SetSettingArgs = parse_args(args)?;
                if is_locked_app_setting_key(&parsed.key) {
                    return Err(McpError::PolicyDenied {
                        reason: format!("setting '{}' is locked by SafetyCapsuleLock", parsed.key),
                    });
                }
                validate_text("value", &parsed.value, MAX_APP_CONTROL_VALUE_BYTES)?;
                to_value(&self.backend.set_setting(&parsed.key, &parsed.value)?)
            }
            "srx.protocols.surface" => {
                let _: EmptyArgs = parse_args(args)?;
                let state = srx_proto::ProtocolSurfaceState::sanitized_from(
                    self.backend.protocol_surface()?,
                );
                to_value(&state)
            }
            "srx.thread.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_threads()?)
            }
            "srx.thread.create" => {
                let parsed: CreateThreadArgs = parse_args(args)?;
                validate_text("title", &parsed.title, MAX_APP_CONTROL_LABEL_BYTES)?;
                let provider = validate_thread_provider("provider", &parsed.provider)?;
                validate_text("model", &parsed.model, MAX_APP_CONTROL_LABEL_BYTES)?;
                if let Some(ref wt) = parsed.worktree_id {
                    validate_identifier("worktree_id", wt)?;
                }
                if let Some(ref branch) = parsed.branch {
                    validate_git_ref("branch", branch)?;
                }
                to_value(&self.backend.create_thread(
                    &parsed.title,
                    &provider,
                    &parsed.model,
                    parsed.worktree_id.as_deref(),
                    parsed.branch.as_deref(),
                )?)
            }
            "srx.thread.handoff" => {
                let parsed: HandoffThreadArgs = parse_args(args)?;
                validate_identifier("source_thread_id", &parsed.source_thread_id)?;
                let target_provider =
                    validate_thread_provider("target_provider", &parsed.target_provider)?;
                validate_text(
                    "target_model",
                    &parsed.target_model,
                    MAX_APP_CONTROL_LABEL_BYTES,
                )?;
                if let Some(ref summary) = parsed.summary {
                    validate_text("summary", summary, MAX_APP_CONTROL_VALUE_BYTES)?;
                }
                to_value(&self.backend.handoff_thread(
                    &parsed.source_thread_id,
                    &target_provider,
                    &parsed.target_model,
                    parsed.summary.as_deref(),
                    parsed.create_worktree,
                )?)
            }
            "srx.checkpoint.list" => {
                let parsed: ListCheckpointsArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                to_value(&self.backend.list_checkpoints(&parsed.thread_id)?)
            }
            "srx.checkpoint.create" => {
                let parsed: CreateCheckpointArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                if let Some(ref label) = parsed.label {
                    validate_text("label", label, MAX_APP_CONTROL_LABEL_BYTES)?;
                }
                to_value(&self.backend.create_checkpoint(
                    &parsed.thread_id,
                    parsed.turn_index,
                    parsed.label.as_deref(),
                )?)
            }
            "srx.checkpoint.revert" => {
                let parsed: RevertCheckpointArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                validate_identifier("checkpoint_id", &parsed.checkpoint_id)?;
                if let Some(ref oid) = parsed.expected_tree_oid {
                    validate_git_oid("expected_tree_oid", oid)?;
                }
                to_value(&self.backend.revert_checkpoint(
                    &parsed.thread_id,
                    &parsed.checkpoint_id,
                    parsed.revert_files,
                    parsed.expected_tree_oid.as_deref(),
                )?)
            }
            "srx.thread.archive" => {
                let parsed: ArchiveThreadArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                to_value(&self.backend.archive_thread(&parsed.thread_id)?)
            }
            "srx.thread.settle" => {
                let parsed: ArchiveThreadArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                to_value(&self.backend.settle_thread(&parsed.thread_id)?)
            }
            "srx.thread.unsettle" => {
                let parsed: ArchiveThreadArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                to_value(&self.backend.unsettle_thread(&parsed.thread_id)?)
            }
            "srx.thread.switch_model" => {
                let parsed: SwitchThreadModelArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                let provider = validate_thread_provider("provider", &parsed.provider)?;
                validate_text("model", &parsed.model, MAX_APP_CONTROL_LABEL_BYTES)?;
                if let Some(ref reason) = parsed.reason {
                    validate_text("reason", reason, MAX_APP_CONTROL_VALUE_BYTES)?;
                }
                to_value(&self.backend.switch_thread_model(
                    &parsed.thread_id,
                    &provider,
                    &parsed.model,
                    parsed.reason.as_deref(),
                )?)
            }
            "srx.thread.queue_push" => {
                let parsed: PushThreadQueueArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                let mode = match parsed.mode.as_deref() {
                    Some(raw) => validate_thread_queue_mode(raw)?,
                    None => srx_proto::ThreadQueueMode::Queue,
                };
                validate_text("prompt", &parsed.prompt, MAX_APP_CONTROL_VALUE_BYTES)?;
                to_value(&self.backend.push_thread_queue(
                    &parsed.thread_id,
                    mode,
                    &parsed.prompt,
                )?)
            }
            "srx.thread.queue_list" => {
                let parsed: ListThreadQueueArgs = parse_args(args)?;
                validate_identifier("thread_id", &parsed.thread_id)?;
                to_value(&self.backend.list_thread_queue(&parsed.thread_id)?)
            }
            "srx.usage.summary" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.usage_summary()?)
            }
            "srx.schedule.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_schedules()?)
            }
            "srx.schedule.toggle" => {
                let parsed: ScheduleToggleArgs = parse_args(args)?;
                validate_identifier("automation_id", &parsed.automation_id)?;
                to_value(
                    &self
                        .backend
                        .toggle_schedule(&parsed.automation_id, parsed.enabled)?,
                )
            }
            "srx.schedule.delete" => {
                let parsed: ScheduleIdArgs = parse_args(args)?;
                validate_identifier("automation_id", &parsed.automation_id)?;
                to_value(&self.backend.delete_schedule(&parsed.automation_id)?)
            }
            "srx.schedule.run_now" => {
                let parsed: ScheduleIdArgs = parse_args(args)?;
                validate_identifier("automation_id", &parsed.automation_id)?;
                to_value(&self.backend.run_schedule_now(&parsed.automation_id)?)
            }
            "srx.subagent.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_subagents()?)
            }
            "srx.subagent.spawn" => {
                let parsed: SubagentSpawnArgs = parse_args(args)?;
                validate_identifier("type_name", &parsed.type_name)?;
                validate_text("role", &parsed.role, MAX_APP_CONTROL_LABEL_BYTES)?;
                validate_text("prompt", &parsed.prompt, MAX_APP_CONTROL_VALUE_BYTES)?;
                let mode = match parsed.workspace_mode.as_deref() {
                    Some(raw) => Some(validate_workspace_mode(raw)?),
                    None => None,
                };
                to_value(&self.backend.spawn_subagent(
                    &parsed.type_name,
                    &parsed.role,
                    &parsed.prompt,
                    mode,
                )?)
            }
            "srx.subagent.message" => {
                let parsed: SubagentMessageArgs = parse_args(args)?;
                validate_identifier("conversation_id", &parsed.conversation_id)?;
                validate_text("message", &parsed.message, MAX_APP_CONTROL_VALUE_BYTES)?;
                to_value(
                    &self
                        .backend
                        .message_subagent(&parsed.conversation_id, &parsed.message)?,
                )
            }
            "srx.subagent.kill" => {
                let parsed: SubagentKillArgs = parse_args(args)?;
                if parsed.kill_all == parsed.conversation_id.is_some() {
                    return Err(McpError::FrameInvalid {
                        reason: "set either conversation_id or kill_all=true, not both or neither"
                            .to_owned(),
                    });
                }
                if let Some(ref cid) = parsed.conversation_id {
                    validate_identifier("conversation_id", cid)?;
                }
                to_value(
                    &self
                        .backend
                        .kill_subagent(parsed.conversation_id.as_deref(), parsed.kill_all)?,
                )
            }
            "srx.worktree.diff_summary" => {
                let parsed: WorktreeDiffSummaryArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                if let Some(ref b) = parsed.base_ref {
                    validate_identifier("base_ref", b)?;
                }
                to_value(
                    &self
                        .backend
                        .worktree_diff_summary(&parsed.worktree_id, parsed.base_ref.as_deref())?,
                )
            }
            "srx.worktree.pr_draft" => {
                let parsed: WorktreePrDraftArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                if let Some(ref b) = parsed.base_branch {
                    validate_identifier("base_branch", b)?;
                }
                if let Some(ref t) = parsed.title {
                    validate_text("title", t, MAX_APP_CONTROL_LABEL_BYTES)?;
                }
                to_value(&self.backend.worktree_pr_draft(
                    &parsed.worktree_id,
                    parsed.base_branch.as_deref(),
                    parsed.title.as_deref(),
                )?)
            }
            "srx.worktree.remove" => {
                let parsed: WorktreeRemoveArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                to_value(
                    &self
                        .backend
                        .remove_worktree(&parsed.worktree_id, parsed.force)?,
                )
            }
            "srx.session.kill" => {
                let parsed: SessionKillArgs = parse_args(args)?;
                validate_identifier("session_id", &parsed.session_id)?;
                to_value(&self.backend.kill_session(&parsed.session_id)?)
            }
            "srx.approval.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_approvals()?)
            }
            "srx.pair.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_paired_devices()?)
            }
            "srx.pair.create" => {
                let parsed: PairCreateArgs = parse_args(args)?;
                let surface = validate_pair_surface(&parsed.surface)?;
                if let Some(ttl) = parsed.ttl_secs
                    && !(30..=120).contains(&ttl)
                {
                    return Err(McpError::FrameInvalid {
                        reason: "ttl_secs must be within 30..=120".to_owned(),
                    });
                }
                to_value(&self.backend.create_pair(surface, parsed.ttl_secs)?)
            }
            "srx.pair.revoke" => {
                let parsed: PairRevokeArgs = parse_args(args)?;
                validate_identifier("device_id", &parsed.device_id)?;
                to_value(&self.backend.revoke_pair(&parsed.device_id)?)
            }
            "srx.worktree.diff_file" => {
                let parsed: WorktreeDiffFileArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                validate_rel_path("rel_path", &parsed.rel_path)?;
                if let Some(ref base) = parsed.base_ref {
                    validate_identifier("base_ref", base)?;
                }
                to_value(&self.backend.worktree_diff_file(
                    &parsed.worktree_id,
                    &parsed.rel_path,
                    parsed.base_ref.as_deref(),
                )?)
            }
            "srx.diff_comment.list" => {
                let parsed: DiffCommentListArgs = parse_args(args)?;
                if let Some(ref p) = parsed.file_path {
                    validate_rel_path("file_path", p)?;
                }
                if let Some(ref s) = parsed.session_id {
                    validate_identifier("session_id", s)?;
                }
                if let Some(ref w) = parsed.worktree_id {
                    validate_identifier("worktree_id", w)?;
                }
                to_value(&self.backend.list_diff_comments(
                    parsed.file_path.as_deref(),
                    parsed.session_id.as_deref(),
                    parsed.worktree_id.as_deref(),
                )?)
            }
            "srx.diff_comment.add" => {
                let parsed: DiffCommentAddArgs = parse_args(args)?;
                if let Some(ref w) = parsed.worktree_id {
                    validate_identifier("worktree_id", w)?;
                }
                validate_rel_path("file_path", &parsed.file_path)?;
                validate_text(
                    "content_hash",
                    &parsed.content_hash,
                    MAX_APP_CONTROL_LABEL_BYTES,
                )?;
                if parsed.line_start == 0 || parsed.line_end < parsed.line_start {
                    return Err(McpError::FrameInvalid {
                        reason: "line_start must be >= 1 and line_end >= line_start".to_owned(),
                    });
                }
                validate_text("author", &parsed.author, 64)?;
                validate_text("body", &parsed.body, MAX_APP_CONTROL_VALUE_BYTES)?;
                if let Some(ref s) = parsed.session_id {
                    validate_identifier("session_id", s)?;
                }
                to_value(&self.backend.add_diff_comment(
                    parsed.worktree_id.as_deref(),
                    &parsed.file_path,
                    &parsed.content_hash,
                    parsed.line_start,
                    parsed.line_end,
                    &parsed.author,
                    &parsed.body,
                    parsed.session_id.as_deref(),
                )?)
            }
            "srx.diff_comment.resolve" => {
                let parsed: DiffCommentResolveArgs = parse_args(args)?;
                validate_identifier("annotation_id", &parsed.annotation_id)?;
                to_value(
                    &self
                        .backend
                        .resolve_diff_comment(&parsed.annotation_id, parsed.resolved)?,
                )
            }
            "srx.customization.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_customizations()?)
            }
            "srx.diag.bundle" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.diag_bundle()?)
            }
            "srx.workspace.file_list" => {
                let parsed: WorkspaceFileListArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                if !parsed.rel_dir.is_empty() {
                    validate_rel_path("rel_dir", &parsed.rel_dir)?;
                }
                if !(1..=512).contains(&parsed.limit) {
                    return Err(McpError::FrameInvalid {
                        reason: "limit must be within 1..=512".to_owned(),
                    });
                }
                if let Some(ref c) = parsed.cursor {
                    validate_cursor(c)?;
                }
                to_value(&self.backend.workspace_file_list(
                    &parsed.worktree_id,
                    &parsed.rel_dir,
                    parsed.limit,
                    parsed.cursor.as_deref(),
                )?)
            }
            "srx.workspace.file_read" => {
                let parsed: WorkspaceFileReadArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                validate_rel_path("rel_path", &parsed.rel_path)?;
                if !(1..=65536).contains(&parsed.max_bytes) {
                    return Err(McpError::FrameInvalid {
                        reason: "max_bytes must be within 1..=65536".to_owned(),
                    });
                }
                to_value(&self.backend.workspace_file_read(
                    &parsed.worktree_id,
                    &parsed.rel_path,
                    parsed.offset,
                    parsed.max_bytes,
                )?)
            }
            "srx.worktree.status" => {
                let parsed: WorktreeStatusArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                to_value(&self.backend.worktree_status(&parsed.worktree_id)?)
            }
            "srx.session.fork" => {
                let parsed: SessionForkArgs = parse_args(args)?;
                validate_identifier("session_id", &parsed.session_id)?;
                if let Some(ref s) = parsed.worktree_slug {
                    validate_identifier("worktree_slug", s)?;
                }
                to_value(&self.backend.fork_session(
                    &parsed.session_id,
                    parsed.turn_index,
                    parsed.isolated_worktree,
                    parsed.worktree_slug.as_deref(),
                )?)
            }
            "srx.bg_tasks.summary" => {
                let parsed: BgTasksSummaryArgs = parse_args(args)?;
                if !(1..=200).contains(&parsed.limit) {
                    return Err(McpError::FrameInvalid {
                        reason: "limit must be within 1..=200".to_owned(),
                    });
                }
                to_value(
                    &self
                        .backend
                        .bg_tasks_summary(parsed.include_completed, parsed.limit)?,
                )
            }
            "srx.machine.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_machines()?)
            }
            "srx.chat.list" => {
                let parsed: ChatListArgs = parse_args(args)?;
                to_value(&self.backend.list_chat_sessions(parsed.include_archived)?)
            }
            "srx.chat.create" => {
                let parsed: ChatCreateArgs = parse_args(args)?;
                if let Some(ref t) = parsed.title {
                    validate_text("title", t, 120)?;
                }
                let mode = parsed
                    .agent_mode
                    .as_deref()
                    .map(validate_chat_agent_mode)
                    .transpose()?;
                if let Some(ref p) = parsed.parent_session_id {
                    validate_identifier("parent_session_id", p)?;
                }
                if let Some(ref w) = parsed.worktree_id {
                    validate_identifier("worktree_id", w)?;
                }
                to_value(&self.backend.create_chat_session(
                    parsed.title.as_deref(),
                    mode,
                    parsed.parent_session_id.as_deref(),
                    parsed.worktree_id.as_deref(),
                )?)
            }
            "srx.chat.get" => {
                let parsed: ChatIdArgs = parse_args(args)?;
                validate_identifier("session_id", &parsed.session_id)?;
                to_value(&self.backend.get_chat_session(&parsed.session_id)?)
            }
            "srx.chat.update" => {
                let parsed: ChatUpdateArgs = parse_args(args)?;
                validate_identifier("session_id", &parsed.session_id)?;
                if parsed.title.is_none()
                    && parsed.archived.is_none()
                    && parsed.agent_mode.is_none()
                {
                    return Err(McpError::FrameInvalid {
                        reason: "at least one of title, archived, or agent_mode must be set"
                            .to_owned(),
                    });
                }
                if let Some(ref t) = parsed.title {
                    validate_text("title", t, 120)?;
                }
                let mode = parsed
                    .agent_mode
                    .as_deref()
                    .map(validate_chat_agent_mode)
                    .transpose()?;
                to_value(&self.backend.update_chat_session(
                    &parsed.session_id,
                    parsed.title.as_deref(),
                    parsed.archived,
                    mode,
                )?)
            }
            "srx.chat.delete" => {
                let parsed: ChatIdArgs = parse_args(args)?;
                validate_identifier("session_id", &parsed.session_id)?;
                to_value(&self.backend.delete_chat_session(&parsed.session_id)?)
            }
            "srx.chat.backends" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_chat_backends()?)
            }
            "srx.run.list" => {
                let _: EmptyArgs = parse_args(args)?;
                to_value(&self.backend.list_runs()?)
            }
            "srx.run.create" => {
                let parsed: RunCreateArgs = parse_args(args)?;
                validate_text("name", &parsed.name, MAX_APP_CONTROL_LABEL_BYTES)?;
                if let Some(ref w) = parsed.worktree_id {
                    validate_identifier("worktree_id", w)?;
                }
                if let Some(depth) = parsed.max_depth
                    && !(1..=8).contains(&depth)
                {
                    return Err(McpError::FrameInvalid {
                        reason: "max_depth must be within 1..=8".to_owned(),
                    });
                }
                to_value(&self.backend.create_run(
                    &parsed.name,
                    parsed.worktree_id.as_deref(),
                    parsed.max_depth,
                )?)
            }
            "srx.run.update" => {
                let parsed: RunUpdateArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                let status = validate_run_status(&parsed.status)?;
                to_value(&self.backend.update_run(&parsed.run_id, status)?)
            }
            "srx.task.list" => {
                let parsed: RunIdArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                to_value(&self.backend.list_tasks(&parsed.run_id)?)
            }
            "srx.task.create" => {
                let parsed: TaskCreateArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                validate_text("title", &parsed.title, MAX_APP_CONTROL_LABEL_BYTES)?;
                validate_text("spec", &parsed.spec, MAX_APP_CONTROL_VALUE_BYTES)?;
                if parsed.depends_on.len() > 32 {
                    return Err(McpError::FrameInvalid {
                        reason: "depends_on must contain at most 32 entries".to_owned(),
                    });
                }
                for dep in &parsed.depends_on {
                    validate_identifier("depends_on", dep)?;
                }
                to_value(&self.backend.create_task(
                    &parsed.run_id,
                    &parsed.title,
                    &parsed.spec,
                    &parsed.depends_on,
                )?)
            }
            "srx.worker.list" => {
                let parsed: RunIdArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                to_value(&self.backend.list_workers(&parsed.run_id)?)
            }
            "srx.gate.list" => {
                let parsed: RunIdArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                to_value(&self.backend.list_gates(&parsed.run_id)?)
            }
            "srx.gate.create" => {
                let parsed: GateCreateArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                if let Some(ref tid) = parsed.task_id {
                    validate_identifier("task_id", tid)?;
                }
                validate_text("question", &parsed.question, MAX_APP_CONTROL_VALUE_BYTES)?;
                if !(2..=8).contains(&parsed.options.len()) {
                    return Err(McpError::FrameInvalid {
                        reason: "options must contain 2..=8 entries".to_owned(),
                    });
                }
                for opt in &parsed.options {
                    validate_text("option", opt, MAX_APP_CONTROL_LABEL_BYTES)?;
                }
                to_value(&self.backend.create_gate(
                    &parsed.run_id,
                    parsed.task_id.as_deref(),
                    &parsed.question,
                    &parsed.options,
                )?)
            }
            "srx.mailbox.send" => {
                let parsed: MailboxSendArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                validate_text("sender", &parsed.sender, MAX_APP_CONTROL_LABEL_BYTES)?;
                validate_text("recipient", &parsed.recipient, MAX_APP_CONTROL_LABEL_BYTES)?;
                validate_text("body", &parsed.body, MAX_APP_CONTROL_VALUE_BYTES)?;
                to_value(&self.backend.send_mailbox(
                    &parsed.run_id,
                    &parsed.sender,
                    &parsed.recipient,
                    &parsed.body,
                )?)
            }
            "srx.mailbox.check" => {
                let parsed: MailboxCheckArgs = parse_args(args)?;
                validate_identifier("run_id", &parsed.run_id)?;
                validate_text("recipient", &parsed.recipient, MAX_APP_CONTROL_LABEL_BYTES)?;
                to_value(
                    &self
                        .backend
                        .check_mailbox(&parsed.run_id, &parsed.recipient)?,
                )
            }
            "srx.worktree.update_card" => {
                let parsed: WorktreeUpdateCardArgs = parse_args(args)?;
                validate_identifier("worktree_id", &parsed.worktree_id)?;
                let card_state = parse_worktree_card_state(&parsed.card_state)?;
                to_value(
                    &self
                        .backend
                        .update_worktree_card(&parsed.worktree_id, card_state)?,
                )
            }
            "srx.wakeup.list" => {
                let parsed: WakeupListArgs = parse_args(args)?;
                validate_identifier("workspace_id", &parsed.workspace_id)?;
                to_value(&self.backend.list_wakeups(&parsed.workspace_id)?)
            }
            "srx.wakeup.explain" => {
                let parsed: WakeupExplainArgs = parse_args(args)?;
                validate_identifier("wakeup_id", &parsed.wakeup_id)?;
                to_value(&self.backend.explain_wakeup(&parsed.wakeup_id)?)
            }
            "srx.autopilot.explain" => {
                let parsed: AutopilotExplainArgs = parse_args(args)?;
                validate_identifier("automation_id", &parsed.automation_id)?;
                to_value(&self.backend.explain_autopilot(&parsed.automation_id)?)
            }
            other => Err(McpError::ToolNotFound {
                server_id: APP_CONTROL_SERVER_ID.to_owned(),
                tool_name: other.to_owned(),
            }),
        }
    }

    /// Evaluates policy guards, validates inputs, dispatches `tool_name`, scrubs output,
    /// and appends an immutable [`AppControlReceipt`].
    pub fn call_tool(
        &self,
        tool_name: &str,
        args: &Value,
        ctx: &AppControlCallContext,
    ) -> Result<Value, McpError> {
        let raw_bytes = serde_json::to_vec(args).map_err(|e| McpError::FrameInvalid {
            reason: format!("failed to encode tool args: {e}"),
        })?;
        let args_digest = hex_digest_bytes(&raw_bytes);
        if ctx.now_ns < 0 {
            return self.fail_with_receipt(
                tool_name,
                ActionRisk::DestructiveOrPrivilege,
                args_digest,
                0,
                McpError::FrameInvalid {
                    reason: "now_ns must be non-negative".to_owned(),
                },
            );
        }
        if raw_bytes.len() > MAX_APP_CONTROL_ARGS_BYTES {
            return self.fail_with_receipt(
                tool_name,
                ActionRisk::DestructiveOrPrivilege,
                args_digest,
                ctx.now_ns,
                McpError::FrameInvalid {
                    reason: format!("tool arguments exceed {MAX_APP_CONTROL_ARGS_BYTES} bytes"),
                },
            );
        }
        if let Err(err) = check_json_depth(args, MAX_JSON_NESTING_DEPTH) {
            return self.fail_with_receipt(
                tool_name,
                ActionRisk::DestructiveOrPrivilege,
                args_digest,
                ctx.now_ns,
                err,
            );
        }
        let Some(spec) = find_tool(tool_name) else {
            return self.fail_with_receipt(
                tool_name,
                ActionRisk::DestructiveOrPrivilege,
                args_digest,
                ctx.now_ns,
                McpError::ToolNotFound {
                    server_id: APP_CONTROL_SERVER_ID.to_owned(),
                    tool_name: tool_name.to_owned(),
                },
            );
        };
        if let Err(err) = Self::check_trust_and_mode(spec, ctx) {
            return self.fail_with_receipt(
                spec.name,
                spec.action_risk,
                args_digest,
                ctx.now_ns,
                err,
            );
        }
        if let Err(err) = self.evaluate_cedar(spec, ctx, args_digest) {
            return self.fail_with_receipt(
                spec.name,
                spec.action_risk,
                args_digest,
                ctx.now_ns,
                err,
            );
        }
        let out = match self.dispatch(spec.name, args) {
            Ok(v) => v,
            Err(err) => {
                return self.fail_with_receipt(
                    spec.name,
                    spec.action_risk,
                    args_digest,
                    ctx.now_ns,
                    err,
                );
            }
        };
        let (scrubbed, _redactions) = scrub_mcp_json_value(&out);
        self.record_receipt(
            spec.name,
            spec.action_risk,
            true,
            "permit",
            args_digest,
            ctx.now_ns,
        );
        Ok(scrubbed)
    }

    /// Handles `tools/list` and `tools/call` JSON-RPC 2.0 requests for `srx-app-control`.
    #[must_use]
    pub fn handle_jsonrpc(
        &self,
        req: &JsonRpcRequest,
        ctx: &AppControlCallContext,
    ) -> JsonRpcResponse {
        if !req.validate() {
            return JsonRpcResponse::err(
                req.id,
                JSONRPC_ERR_INVALID_REQUEST,
                "request jsonrpc version must be 2.0",
            );
        }
        match req.method {
            McpMethod::ToolsList => {
                let tools: Vec<Value> = self
                    .list_tools()
                    .into_iter()
                    .map(|t| {
                        let input_schema: Value =
                            serde_json::from_str(&t.schema_json).unwrap_or_else(|_| json!({}));
                        json!({
                            "name": t.stub.name,
                            "description": t.stub.summary_stub,
                            "inputSchema": input_schema,
                        })
                    })
                    .collect();
                JsonRpcResponse::ok(req.id, json!({ "tools": tools }))
            }
            McpMethod::ToolsCall => {
                if let Err(err) = check_json_depth(&req.params, MAX_JSON_NESTING_DEPTH) {
                    return JsonRpcResponse::err(
                        req.id,
                        JSONRPC_ERR_INVALID_PARAMS,
                        sanitize_bounded_text(
                            &err.to_string(),
                            MAX_APP_CONTROL_RECEIPT_REASON_BYTES,
                        ),
                    );
                }
                let params: ToolsCallParams = match serde_json::from_value(req.params.clone()) {
                    Ok(p) => p,
                    Err(e) => {
                        return JsonRpcResponse::err(
                            req.id,
                            JSONRPC_ERR_INVALID_PARAMS,
                            sanitize_bounded_text(
                                &format!("invalid tools/call params: {e}"),
                                MAX_APP_CONTROL_RECEIPT_REASON_BYTES,
                            ),
                        );
                    }
                };
                match self.call_tool(&params.name, &params.arguments, ctx) {
                    Ok(output) => JsonRpcResponse::ok(req.id, tool_call_result(output)),
                    Err(err @ McpError::PolicyDenied { .. }) => JsonRpcResponse::err(
                        req.id,
                        JSONRPC_ERR_POLICY_DENIED,
                        sanitize_bounded_text(
                            &err.to_string(),
                            MAX_APP_CONTROL_RECEIPT_REASON_BYTES,
                        ),
                    ),
                    Err(err @ McpError::ToolNotFound { .. }) => JsonRpcResponse::err(
                        req.id,
                        JSONRPC_ERR_METHOD_NOT_FOUND,
                        sanitize_bounded_text(
                            &err.to_string(),
                            MAX_APP_CONTROL_RECEIPT_REASON_BYTES,
                        ),
                    ),
                    Err(err) => JsonRpcResponse::err(
                        req.id,
                        JSONRPC_ERR_INVALID_PARAMS,
                        sanitize_bounded_text(
                            &err.to_string(),
                            MAX_APP_CONTROL_RECEIPT_REASON_BYTES,
                        ),
                    ),
                }
            }
            other => JsonRpcResponse::err(
                req.id,
                JSONRPC_ERR_METHOD_NOT_FOUND,
                format!(
                    "method '{}' not supported by {APP_CONTROL_SERVER_ID}",
                    other.as_str()
                ),
            ),
        }
    }
}
