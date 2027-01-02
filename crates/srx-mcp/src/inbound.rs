//! Inbound MCP message handler: one JSON-RPC message in, at most one message out.
//!
//! A `tools/call` passes [`ServedToolGate`] (grant, `Cedar`, single-use permit) and then
//! the [`AppControlServer`] guards (mode, trust, `Cedar`, scrub, receipt).

use crate::app_control::{
    APP_CONTROL_SERVER_ID, AppControlBackend, AppControlCallContext, AppControlServer,
    tool_call_result,
};
use crate::policy::McpError;
use crate::serve::{ServedToolDef, ServedToolGate, ServedToolGateConfig};
use crate::wire::{
    MAX_JSON_NESTING_DEPTH, MAX_JSONRPC_FRAME_BYTES, MCP_PROTOCOL_VERSION_LATEST, check_json_depth,
    negotiate_mcp_protocol_version, precheck_json_depth,
};
use serde_json::{Value, json};
use srx_kernel::mcp_wire::scrub_mcp_text;
use srx_policy::{CedarPolicyEngine, PolicyDecision, PolicyEngine, PolicyError, PolicyRequest};
use srx_proto::{AgentMode, AutonomyMode, SandboxTier, SurfaceKind, TrustRank};
use std::io::Write;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
/// Same code as the `app-control` server uses for a policy denial.
const POLICY_DENIED: i32 = -32001;

/// Stored schedules, diagnostics, machines, and destructive host/pairing controls are excluded from external MCP clients.
const NOT_SERVED: &[&str] = &[
    "srx.schedule.create",
    "srx.schedule.toggle",
    "srx.schedule.delete",
    "srx.schedule.run_now",
    "srx.worktree.remove",
    "srx.session.kill",
    "srx.pair.create",
    "srx.pair.revoke",
    "srx.diag.bundle",
    "srx.machine.list",
    "srx.chat.delete",
];
const MAX_LOG_NAME_CHARS: usize = 96;
const MAX_LOG_REASON_CHARS: usize = 256;

type RpcError = (i32, String);

#[derive(Clone)]
struct SharedCedarPolicy(Arc<CedarPolicyEngine>);

impl PolicyEngine for SharedCedarPolicy {
    fn evaluate(
        &self,
        request: &PolicyRequest,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.0.evaluate(request, now_ns)
    }

    fn reload_bundle(&self, bundle_digest: [u8; 32]) -> Result<(), PolicyError> {
        self.0.reload_bundle(bundle_digest)
    }
}

/// MCP server that offers the first-party app-control tools to one external client session.
pub struct InboundMcpServer<B> {
    gate: ServedToolGate,
    tools: AppControlServer<SharedCedarPolicy, B>,
    context: AppControlCallContext,
}

impl<B: AppControlBackend> InboundMcpServer<B> {
    /// Registers the app-control tools in a router-backed gate using the baseline policy snapshot.
    pub fn new(backend: B, config: ServedToolGateConfig) -> Result<Self, McpError> {
        let policy = CedarPolicyEngine::new([0u8; 32]).map_err(|e| McpError::PolicyDenied {
            reason: format!("failed to load baseline policy: {e}"),
        })?;
        Self::with_policy(backend, config, policy)
    }

    /// Registers the app-control tools using a non-zero Ed25519 receipt verifying key.
    pub fn with_receipt_key(
        backend: B,
        config: ServedToolGateConfig,
        receipt_verifying_key: [u8; 32],
    ) -> Result<Self, McpError> {
        if receipt_verifying_key == [0u8; 32] {
            return Err(McpError::PolicyDenied {
                reason: "receipt verifying key must not be all-zero".to_owned(),
            });
        }
        let policy =
            CedarPolicyEngine::new(receipt_verifying_key).map_err(|e| McpError::PolicyDenied {
                reason: format!("failed to load baseline policy: {e}"),
            })?;
        Self::with_policy(backend, config, policy)
    }

    /// Registers the app-control tools with a live caller-supplied [`CedarPolicyEngine`] snapshot
    /// shared across both [`ServedToolGate`] and [`AppControlServer`].
    pub fn with_policy(
        backend: B,
        config: ServedToolGateConfig,
        policy: CedarPolicyEngine,
    ) -> Result<Self, McpError> {
        let shared = SharedCedarPolicy(Arc::new(policy));
        let context = AppControlCallContext {
            session_id: config.session_id,
            autonomy_mode: AutonomyMode::SupervisedWave,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: config.egress_tier,
            agent_mode: if config.allow_mutations {
                AgentMode::Build
            } else {
                AgentMode::Plan
            },
            source_trust_rank: TrustRank::VerifiedArtifact,
            tainted_by_untrusted_read: false,
            // A listener cannot ask a human, so privileged tools stay denied.
            human_approved: false,
            surface_kind: SurfaceKind::Cli,
            now_ns: 0,
        };
        let tools = AppControlServer::new(shared.clone(), backend);
        let served = tools
            .list_tools()
            .into_iter()
            .filter(|tool| !NOT_SERVED.contains(&tool.stub.name.as_str()))
            .map(|tool| {
                Ok(ServedToolDef {
                    name: tool.stub.name,
                    description: tool.stub.summary_stub,
                    input_schema: serde_json::from_str(&tool.schema_json).map_err(|_| {
                        McpError::FrameInvalid {
                            reason: "app-control tool schema is not JSON".to_owned(),
                        }
                    })?,
                    action_risk: tool.action_risk,
                })
            })
            .collect::<Result<Vec<_>, McpError>>()?;
        Ok(Self {
            gate: ServedToolGate::with_policy(&served, config, Box::new(shared))?,
            tools,
            context,
        })
    }

    /// Handles one message. Returns `None` for a notification, which never runs a tool.
    pub fn handle_message(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() > MAX_JSONRPC_FRAME_BYTES
            || precheck_json_depth(frame, MAX_JSON_NESTING_DEPTH).is_err()
        {
            return Some(encode(
                Value::Null,
                Err((PARSE_ERROR, "frame exceeds size or depth bounds".to_owned())),
            ));
        }
        let Ok(message) = serde_json::from_slice::<Value>(frame) else {
            return Some(encode(
                Value::Null,
                Err((PARSE_ERROR, "invalid JSON".to_owned())),
            ));
        };
        let method = message.get("method").and_then(Value::as_str);
        let version_ok = message.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        let Some(id) = message.get("id").cloned() else {
            return (method.is_none() || !version_ok).then(|| {
                encode(
                    Value::Null,
                    Err((INVALID_REQUEST, "invalid JSON-RPC request".to_owned())),
                )
            });
        };
        let id_ok = id.is_string() || id.is_number();
        let Some(method) = method.filter(|_| version_ok && id_ok) else {
            return Some(encode(
                Value::Null,
                Err((INVALID_REQUEST, "invalid JSON-RPC request".to_owned())),
            ));
        };
        let params = message.get("params");
        let result = match method {
            "initialize" => Ok(initialize_result(params)),
            "ping" => Ok(json!({})),
            "tools/list" => self.list_tools(),
            "tools/call" => self.call_tool(params),
            _ => Err((METHOD_NOT_FOUND, "method not supported".to_owned())),
        };
        Some(encode(id, result))
    }

    fn list_tools(&self) -> Result<Value, RpcError> {
        let tools: Vec<Value> = self
            .gate
            .tools()
            .map_err(rpc_error)?
            .into_iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                })
            })
            .collect();
        Ok(json!({ "tools": tools }))
    }

    fn call_tool(&self, params: Option<&Value>) -> Result<Value, RpcError> {
        let invalid = |reason: &str| (INVALID_PARAMS, reason.to_owned());
        let name = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("tools/call needs a tool name"))?;
        let arguments = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !arguments.is_object() || check_json_depth(&arguments, MAX_JSON_NESTING_DEPTH).is_err() {
            return Err(invalid("tool arguments must be a bounded JSON object"));
        }
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_nanos()).ok())
            .ok_or_else(|| (POLICY_DENIED, "system clock is out of range".to_owned()))?;
        self.gate
            .authorize(name, &arguments.to_string(), now_ns)
            .map_err(|err| {
                log_denial(name, &err);
                rpc_error(err)
            })?;
        let context = AppControlCallContext {
            now_ns,
            ..self.context.clone()
        };
        match self.tools.call_tool(name, &arguments, &context) {
            Ok(output) => Ok(tool_call_result(output)),
            Err(err @ (McpError::PolicyDenied { .. } | McpError::ToolNotFound { .. })) => {
                Err(rpc_error(err))
            }
            // A tool that ran and failed is a result, so that the model can read it.
            Err(err) => Ok(json!({
                "content": [{ "type": "text", "text": scrub_mcp_text(&err.to_string()).0 }],
                "isError": true
            })),
        }
    }
}

fn initialize_result(params: Option<&Value>) -> Value {
    let version = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .and_then(|v| negotiate_mcp_protocol_version(v).ok())
        .unwrap_or(MCP_PROTOCOL_VERSION_LATEST);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": APP_CONTROL_SERVER_ID, "version": env!("CARGO_PKG_VERSION") },
    })
}

/// Records a refused call on stderr. The client chooses `name`, so bound it and drop
/// each character that can change the log line.
fn log_denial(name: &str, err: &McpError) {
    let name: String = name
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(MAX_LOG_NAME_CHARS)
        .collect();
    let (name, _) = scrub_mcp_text(&name);
    let (reason, _) = scrub_mcp_text(&err.to_string());
    let reason: String = reason
        .chars()
        .filter(|c| !srx_proto::is_invisible_or_control(*c))
        .take(MAX_LOG_REASON_CHARS)
        .collect();
    // `eprintln!` panics when the client closed stderr. The log must not stop the reply.
    let _ = writeln!(std::io::stderr(), "srx-mcp listen: denied {name}: {reason}");
}

fn rpc_error(err: McpError) -> RpcError {
    let code = match err {
        McpError::ToolNotFound { .. } => INVALID_PARAMS,
        _ => POLICY_DENIED,
    };
    (code, scrub_mcp_text(&err.to_string()).0)
}

fn encode(id: Value, result: Result<Value, RpcError>) -> Vec<u8> {
    let response = match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    };
    let bytes = response.to_string().into_bytes();
    if bytes.len() < MAX_JSONRPC_FRAME_BYTES {
        return bytes;
    }
    json!({ "jsonrpc": "2.0", "id": null,
            "error": { "code": INVALID_REQUEST, "message": "response exceeds the frame limit" } })
    .to_string()
    .into_bytes()
}
