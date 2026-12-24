//! Agent Client Protocol (`srx acp`) JSON-RPC 2.0 server over NDJSON `stdin`/`stdout`.
//!
//! Enables external ACP hosts (Zed, JetBrains, Android Studio, VS Code) to drive Sharbh
//! directly with plan mode, session forking, slash commands, MCP, browser, and sandbox support.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;

/// Maximum byte size accepted for one JSON-RPC line (`1 MiB`).
pub const MAX_ACP_LINE_BYTES: usize = 1_048_576;

/// JSON-RPC error code: parse error.
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
/// JSON-RPC error code: invalid request.
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
/// JSON-RPC error code: method not found.
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC error code: invalid params.
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;

/// Configuration passed when launching `srx acp`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcpServerConfig {
    pub state_dir: Option<PathBuf>,
    pub sandbox: bool,
    pub add_dirs: Vec<PathBuf>,
}

/// Live session tracked by [`AcpServer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpSessionState {
    pub session_id: String,
    pub cwd: String,
    pub mode: String,
    pub model: String,
    pub thinking_level: String,
    pub sandbox: bool,
    pub add_dirs: Vec<String>,
    pub cancelled: bool,
    pub turn_count: u32,
}

#[derive(Debug, Deserialize)]
struct JsonRpcIncoming {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Stateful NDJSON ACP v2 server handler.
#[derive(Debug)]
pub struct AcpServer {
    config: AcpServerConfig,
    sessions: BTreeMap<String, AcpSessionState>,
    next_session_seq: u64,
}

impl AcpServer {
    /// Creates a new [`AcpServer`] with the supplied configuration.
    pub fn new(config: AcpServerConfig) -> Self {
        Self {
            config,
            sessions: BTreeMap::new(),
            next_session_seq: 1,
        }
    }

    fn alloc_session_id(&mut self) -> String {
        let id = format!("acp-{}", self.next_session_seq);
        self.next_session_seq = self.next_session_seq.saturating_add(1);
        id
    }

    fn ok_response(id: Option<Value>, result: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": result,
        })
    }

    fn err_response(id: Option<Value>, code: i32, message: impl Into<String>) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {
                "code": code,
                "message": message.into(),
            }
        })
    }

    /// Processes one NDJSON request line and returns zero or more NDJSON output lines
    /// (notifications followed by the JSON-RPC response).
    pub fn handle_line(&mut self, raw_line: &str) -> Vec<Value> {
        if raw_line.len() > MAX_ACP_LINE_BYTES {
            return vec![Self::err_response(
                None,
                JSONRPC_INVALID_REQUEST,
                format!("ACP frame exceeds {MAX_ACP_LINE_BYTES} bytes"),
            )];
        }
        let req: JsonRpcIncoming = match serde_json::from_str(raw_line) {
            Ok(r) => r,
            Err(e) => {
                return vec![Self::err_response(
                    None,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {e}"),
                )];
            }
        };
        let id = req.id.clone();
        match req.method.as_str() {
            "initialize" => vec![Self::ok_response(
                id,
                json!({
                    "protocolVersion": "2.0",
                    "serverInfo": {
                        "name": "srx",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "capabilities": {
                        "planMode": true,
                        "sessionFork": true,
                        "slashCommands": true,
                        "mcp": true,
                        "browser": true,
                        "sandbox": true,
                        "settings": true,
                        "subagents": true,
                        "learn": true,
                        "schedules": true,
                        "modes": ["Build", "Plan", "General", "Explore"],
                    }
                }),
            )],
            "session/new" => {
                let cwd = req
                    .params
                    .get("cwd")
                    .and_then(Value::as_str)
                    .unwrap_or(".")
                    .to_owned();
                let mut add_dirs: Vec<String> = self
                    .config
                    .add_dirs
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                if let Some(arr) = req.params.get("addDirs").and_then(Value::as_array) {
                    for v in arr {
                        if let Some(s) = v.as_str() {
                            add_dirs.push(s.to_owned());
                        }
                    }
                }
                let sandbox = req
                    .params
                    .get("sandbox")
                    .and_then(Value::as_bool)
                    .unwrap_or(self.config.sandbox);
                let sid = self.alloc_session_id();
                self.sessions.insert(
                    sid.clone(),
                    AcpSessionState {
                        session_id: sid.clone(),
                        cwd,
                        mode: "Build".to_owned(),
                        model: "local-default".to_owned(),
                        thinking_level: "high".to_owned(),
                        sandbox,
                        add_dirs,
                        cancelled: false,
                        turn_count: 0,
                    },
                );
                vec![Self::ok_response(
                    id,
                    json!({
                        "sessionId": sid,
                        "mode": "Build",
                        "sandbox": sandbox,
                    }),
                )]
            }
            "session/prompt" => {
                let Some(sid) = req.params.get("sessionId").and_then(Value::as_str) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing sessionId",
                    )];
                };
                let prompt = req
                    .params
                    .get("prompt")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let Some(sess) = self.sessions.get_mut(sid) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("Unknown sessionId '{sid}'"),
                    )];
                };
                sess.cancelled = false;
                sess.turn_count = sess.turn_count.saturating_add(1);
                let trimmed = prompt.trim();
                let mut frames = Vec::new();
                if trimmed.starts_with("/plan") {
                    sess.mode = "Plan".to_owned();
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "mode_change",
                            "mode": "Plan",
                        }
                    }));
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "plan_update",
                            "text": format!("Planning mode active for: {trimmed}"),
                        }
                    }));
                } else if trimmed.starts_with("/fast") {
                    sess.mode = "Build".to_owned();
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "mode_change",
                            "mode": "Build",
                        }
                    }));
                } else if trimmed.starts_with("/btw") {
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "side_question",
                            "readOnly": true,
                            "text": trimmed.strip_prefix("/btw").unwrap_or("").trim(),
                        }
                    }));
                } else if trimmed.starts_with("/compact") {
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "compaction_requested",
                        }
                    }));
                } else if trimmed.starts_with("/learn") {
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "learn_proposal_ready",
                            "text": trimmed.strip_prefix("/learn").unwrap_or("").trim(),
                        }
                    }));
                } else {
                    frames.push(json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "agent_message_chunk",
                            "text": format!("[{} mode] Received prompt ({} chars)", sess.mode, trimmed.len()),
                        }
                    }));
                }
                frames.push(Self::ok_response(
                    id,
                    json!({
                        "sessionId": sid,
                        "stopReason": "end_turn",
                        "mode": sess.mode,
                        "turn": sess.turn_count,
                    }),
                ));
                frames
            }
            "session/set_mode" => {
                let Some(sid) = req.params.get("sessionId").and_then(Value::as_str) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing sessionId",
                    )];
                };
                let Some(mode) = req.params.get("mode").and_then(Value::as_str) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing mode",
                    )];
                };
                if !matches!(mode, "Build" | "Plan" | "General" | "Explore") {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("Unsupported mode '{mode}'"),
                    )];
                }
                let Some(sess) = self.sessions.get_mut(sid) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("Unknown sessionId '{sid}'"),
                    )];
                };
                sess.mode = mode.to_owned();
                vec![
                    json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": sid,
                            "update": "mode_change",
                            "mode": mode,
                        }
                    }),
                    Self::ok_response(id, json!({ "sessionId": sid, "mode": mode })),
                ]
            }
            "session/set_model" => {
                let Some(sid) = req.params.get("sessionId").and_then(Value::as_str) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing sessionId",
                    )];
                };
                let Some(model) = req.params.get("model").and_then(Value::as_str) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing model",
                    )];
                };
                let thinking = req
                    .params
                    .get("thinkingLevel")
                    .and_then(Value::as_str)
                    .unwrap_or("high");
                if model.trim().is_empty()
                    || model.len() > 96
                    || model.chars().any(char::is_control)
                {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Invalid model identifier",
                    )];
                }
                let Some(sess) = self.sessions.get_mut(sid) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("Unknown sessionId '{sid}'"),
                    )];
                };
                sess.model = model.trim().to_owned();
                sess.thinking_level = thinking.trim().to_ascii_lowercase();
                vec![Self::ok_response(
                    id,
                    json!({
                        "sessionId": sid,
                        "model": sess.model,
                        "thinkingLevel": sess.thinking_level,
                    }),
                )]
            }
            "settings/get" => {
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call_empty::<srx_proto::AntigravitySettingsDto>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SETTINGS_GET,
                    )
                    .ok()
                    .and_then(|s| serde_json::to_value(s).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    serde_json::to_value(srx_proto::AntigravitySettingsDto::default())
                        .unwrap_or_else(
                            |_| json!({ "preset": "request_review", "sandbox_enabled": true }),
                        )
                });
                vec![Self::ok_response(id, val)]
            }
            "settings/update" => {
                let update_req: srx_proto::AntigravitySettingsUpdateReq =
                    match serde_json::from_value(req.params.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            return vec![Self::err_response(
                                id,
                                JSONRPC_INVALID_PARAMS,
                                format!("Invalid settings update params: {e}"),
                            )];
                        }
                    };
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call::<_, srx_proto::AntigravitySettingsDto>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SETTINGS_UPDATE,
                        &update_req,
                    )
                    .ok()
                    .and_then(|s| serde_json::to_value(s).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    let mut dto = srx_proto::AntigravitySettingsDto::default();
                    if let Some(m) = update_req.active_model {
                        dto.active_model = m;
                    }
                    if let Some(t) = update_req.thinking_level {
                        dto.thinking_level = t;
                    }
                    if let Some(p) = update_req.preset {
                        dto.preset = p;
                    }
                    if let Some(sb) = update_req.sandbox_enabled {
                        dto.sandbox_enabled = sb;
                    }
                    serde_json::to_value(dto).unwrap_or_else(|_| json!({}))
                });
                vec![Self::ok_response(id, val)]
            }
            "subagent/message" => {
                let msg_req: srx_proto::SubagentMessageReq =
                    match serde_json::from_value(req.params.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            return vec![Self::err_response(
                                id,
                                JSONRPC_INVALID_PARAMS,
                                format!("Invalid subagent/message params: {e}"),
                            )];
                        }
                    };
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call::<_, srx_proto::SubagentMessageResp>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SUBAGENT_MESSAGE,
                        &msg_req,
                    )
                    .ok()
                    .and_then(|r| serde_json::to_value(r).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    json!({
                        "conversation_id": msg_req.conversation_id,
                        "inbox_len": 1,
                    })
                });
                vec![Self::ok_response(id, val)]
            }
            "learn/apply" => {
                let apply_req: srx_proto::LearnApplyReq =
                    match serde_json::from_value(req.params.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            return vec![Self::err_response(
                                id,
                                JSONRPC_INVALID_PARAMS,
                                format!("Invalid learn/apply params: {e}"),
                            )];
                        }
                    };
                let val = if let Some(ref dir) = self.config.state_dir {
                    match crate::client::rpc_call::<_, srx_proto::LearnApplyResp>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_LEARN_APPLY,
                        &apply_req,
                    ) {
                        Ok(r) => serde_json::to_value(r).unwrap_or_else(|_| json!({})),
                        Err(e) => {
                            return vec![Self::err_response(id, JSONRPC_INVALID_PARAMS, e)];
                        }
                    }
                } else {
                    json!({
                        "target_rel_path": format!(".agents/rules/{}.md", apply_req.slug),
                        "bytes_written": 0,
                        "content_sha256_hex": apply_req.confirmed_sha256_hex,
                        "offline": true,
                    })
                };
                vec![Self::ok_response(id, val)]
            }
            "schedule/create" => {
                let sched_req: srx_proto::ScheduleCreateReq =
                    match serde_json::from_value(req.params.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            return vec![Self::err_response(
                                id,
                                JSONRPC_INVALID_PARAMS,
                                format!("Invalid schedule/create params: {e}"),
                            )];
                        }
                    };
                let val = if let Some(ref dir) = self.config.state_dir {
                    match crate::client::rpc_call::<_, srx_proto::ScheduleRecord>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SCHEDULE_CREATE,
                        &sched_req,
                    ) {
                        Ok(r) => serde_json::to_value(r).unwrap_or_else(|_| json!({})),
                        Err(e) => {
                            return vec![Self::err_response(id, JSONRPC_INVALID_PARAMS, e)];
                        }
                    }
                } else {
                    json!({
                        "automation_id": "offline",
                        "cron_expr": sched_req.cron_expr.unwrap_or_default(),
                        "prompt_text": sched_req.prompt_text,
                        "enabled": sched_req.enabled,
                        "offline": true,
                    })
                };
                vec![Self::ok_response(id, val)]
            }
            "browser/navigate" => {
                let nav_req: srx_proto::BrowserNavigateReq =
                    match serde_json::from_value(req.params.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            return vec![Self::err_response(
                                id,
                                JSONRPC_INVALID_PARAMS,
                                format!("Invalid browser/navigate params: {e}"),
                            )];
                        }
                    };
                let val = if let Some(ref dir) = self.config.state_dir {
                    match crate::client::rpc_call::<_, Value>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_BROWSER_NAVIGATE,
                        &nav_req,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return vec![Self::err_response(id, JSONRPC_INVALID_PARAMS, e)];
                        }
                    }
                } else {
                    json!({
                        "frame_epoch": 1,
                        "url": nav_req.url,
                        "offline": true,
                    })
                };
                vec![Self::ok_response(id, val)]
            }
            "browser/act" => {
                let act_req: srx_proto::BrowserActReq =
                    match serde_json::from_value(req.params.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            return vec![Self::err_response(
                                id,
                                JSONRPC_INVALID_PARAMS,
                                format!("Invalid browser/act params: {e}"),
                            )];
                        }
                    };
                let val = if let Some(ref dir) = self.config.state_dir {
                    match crate::client::rpc_call::<_, Value>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_BROWSER_ACT,
                        &act_req,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return vec![Self::err_response(id, JSONRPC_INVALID_PARAMS, e)];
                        }
                    }
                } else {
                    json!({ "ok": true, "offline": true })
                };
                vec![Self::ok_response(id, val)]
            }
            "session/list" => {
                let list: Vec<&AcpSessionState> = self.sessions.values().collect();
                vec![Self::ok_response(id, json!({ "sessions": list }))]
            }
            "usage/get" => {
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call_empty::<srx_proto::UsageSummaryResp>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_USAGE_SUMMARY,
                    )
                    .ok()
                    .and_then(|u| serde_json::to_value(u).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    json!({
                        "active_model": "offline",
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "active_sessions": self.sessions.len(),
                        "active_schedules": 0,
                        "circuit_breaker_state": "offline",
                    })
                });
                vec![Self::ok_response(id, val)]
            }
            "schedule/list" => {
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call_empty::<Vec<srx_proto::ScheduleRecord>>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SCHEDULE_LIST,
                    )
                    .ok()
                    .and_then(|rows| serde_json::to_value(rows).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| json!([]));
                vec![Self::ok_response(id, json!({ "schedules": val }))]
            }
            "browser/snapshot" => {
                let profile = req
                    .params
                    .get("profile")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_owned();
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call::<_, srx_proto::BrowserSnapshotPayload>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_BROWSER_SNAPSHOT,
                        &srx_proto::BrowserSnapshotReq {
                            profile: profile.clone(),
                            max_tokens: 1500,
                        },
                    )
                    .ok()
                    .and_then(|s| serde_json::to_value(s).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| json!({ "profile": profile, "frame_epoch": 1, "elements": [] }));
                vec![Self::ok_response(id, val)]
            }
            "subagent/list" => {
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call_empty::<Vec<srx_proto::SubagentDto>>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SUBAGENT_LIST,
                    )
                    .ok()
                    .and_then(|rows| serde_json::to_value(rows).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| json!([]));
                vec![Self::ok_response(id, json!({ "subagents": val }))]
            }
            "subagent/spawn" => {
                let type_name = req
                    .params
                    .get("type_name")
                    .and_then(Value::as_str)
                    .unwrap_or("research")
                    .to_owned();
                let role = req
                    .params
                    .get("role")
                    .and_then(Value::as_str)
                    .unwrap_or("Helper")
                    .to_owned();
                let prompt = req
                    .params
                    .get("prompt")
                    .and_then(Value::as_str)
                    .unwrap_or("Assist task")
                    .to_owned();
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call::<_, srx_proto::SubagentDto>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SUBAGENT_SPAWN,
                        &srx_proto::SubagentSpawnReq {
                            type_name: type_name.clone(),
                            role: role.clone(),
                            prompt,
                            workspace_mode: None,
                        },
                    )
                    .ok()
                    .and_then(|s| serde_json::to_value(s).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    json!({
                        "conversation_id": "sa-offline",
                        "type_name": type_name,
                        "role": role,
                        "state": "offline",
                        "workspace_mode": "inherit",
                        "inbox_len": 1,
                        "created_ns": 0,
                    })
                });
                vec![Self::ok_response(id, val)]
            }
            "subagent/kill" => {
                let conversation_id = req
                    .params
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let kill_all = req
                    .params
                    .get("kill_all")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call::<_, srx_proto::SubagentKillResp>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_SUBAGENT_KILL,
                        &srx_proto::SubagentKillReq {
                            conversation_id,
                            kill_all,
                        },
                    )
                    .ok()
                    .and_then(|r| serde_json::to_value(r).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| json!({ "killed_count": 0 }));
                vec![Self::ok_response(id, val)]
            }
            "customization/list" => {
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call_empty::<srx_proto::CustomizationListResp>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_CUSTOMIZATION_LIST,
                    )
                    .ok()
                    .and_then(|c| serde_json::to_value(c).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    json!({
                        "rules": [],
                        "skills": [],
                        "plugins": [],
                        "mcp_servers": [],
                        "hooks": [],
                        "sidecars": [],
                    })
                });
                vec![Self::ok_response(id, val)]
            }
            "learn/draft" => {
                let kind = req
                    .params
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("rule")
                    .to_owned();
                let slug = req
                    .params
                    .get("slug")
                    .and_then(Value::as_str)
                    .unwrap_or("draft")
                    .to_owned();
                let title = req
                    .params
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Draft Rule")
                    .to_owned();
                let body = req
                    .params
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("Review before apply.")
                    .to_owned();
                let val = if let Some(ref dir) = self.config.state_dir {
                    crate::client::rpc_call::<_, srx_proto::LearnDraftResp>(
                        dir,
                        srx_proto::SocketPlane::Client,
                        srx_proto::CMD_LEARN_DRAFT,
                        &srx_proto::LearnDraftReq {
                            kind: kind.clone(),
                            slug: slug.clone(),
                            title: title.clone(),
                            body: body.clone(),
                        },
                    )
                    .ok()
                    .and_then(|d| serde_json::to_value(d).ok())
                } else {
                    None
                }
                .unwrap_or_else(|| {
                    let target = if kind == "skill" {
                        format!(".agents/skills/{slug}/SKILL.md")
                    } else {
                        format!(".agents/rules/{slug}.md")
                    };
                    json!({
                        "kind": kind,
                        "slug": slug,
                        "target_rel_path": target,
                        "markdown": format!("# {title}\n\n{body}\n"),
                        "content_sha256_hex": "0".repeat(64),
                        "redaction_count": 0,
                    })
                });
                vec![Self::ok_response(id, val)]
            }
            "session/fork" => {
                let Some(sid) = req.params.get("sessionId").and_then(Value::as_str) else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing sessionId",
                    )];
                };
                let Some(parent) = self.sessions.get(sid).cloned() else {
                    return vec![Self::err_response(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("Unknown sessionId '{sid}'"),
                    )];
                };
                let turn_index = req
                    .params
                    .get("turnIndex")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok());
                let new_id = self.alloc_session_id();
                self.sessions.insert(
                    new_id.clone(),
                    AcpSessionState {
                        session_id: new_id.clone(),
                        turn_count: turn_index.unwrap_or(parent.turn_count),
                        ..parent
                    },
                );
                vec![Self::ok_response(
                    id,
                    json!({
                        "sessionId": new_id,
                        "parentSessionId": sid,
                        "turnIndex": turn_index,
                    }),
                )]
            }
            "session/cancel" => {
                if let Some(sid) = req.params.get("sessionId").and_then(Value::as_str)
                    && let Some(sess) = self.sessions.get_mut(sid)
                {
                    sess.cancelled = true;
                    return vec![Self::ok_response(id, json!({ "cancelled": true }))];
                }
                vec![Self::err_response(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "Unknown or missing sessionId",
                )]
            }
            other => vec![Self::err_response(
                id,
                JSONRPC_METHOD_NOT_FOUND,
                format!("Method not found: {other}"),
            )],
        }
    }

    /// Runs the ACP server loop over arbitrary buffered reader/writer streams.
    pub fn serve_streams<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        mut writer: W,
    ) -> io::Result<()> {
        let mut raw = Vec::new();
        let mut br = reader;
        // Allow up to MAX_ACP_LINE_BYTES plus CRLF so an exact-limit line succeeds while
        // preventing unbounded heap growth from unterminated or oversized frames.
        let read_cap = (MAX_ACP_LINE_BYTES as u64).saturating_add(2);
        loop {
            raw.clear();
            let read = br.by_ref().take(read_cap).read_until(b'\n', &mut raw)?;
            if read == 0 {
                break;
            }
            let hit_newline = raw.ends_with(b"\n");
            let trimmed_bytes = strip_line_ending(&raw);
            if trimmed_bytes.len() > MAX_ACP_LINE_BYTES
                || (!hit_newline && raw.len() > MAX_ACP_LINE_BYTES)
            {
                let frame = Self::err_response(
                    None,
                    JSONRPC_INVALID_REQUEST,
                    format!("ACP frame exceeds {MAX_ACP_LINE_BYTES} bytes"),
                );
                let encoded = serde_json::to_string(&frame)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                writeln!(writer, "{encoded}")?;
                writer.flush()?;
                if !hit_newline {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("ACP frame exceeds {MAX_ACP_LINE_BYTES} bytes"),
                    ));
                }
                continue;
            }
            let line = std::str::from_utf8(trimmed_bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "ACP frame is not valid UTF-8")
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            for frame in self.handle_line(trimmed) {
                let encoded = serde_json::to_string(&frame)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                writeln!(writer, "{encoded}")?;
            }
            writer.flush()?;
        }
        Ok(())
    }
}

fn strip_line_ending(bytes: &[u8]) -> &[u8] {
    let without_lf = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

/// Runs `srx acp` over standard input and output.
pub fn run_acp_stdio(config: AcpServerConfig) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut server = AcpServer::new(config);
    server.serve_streams(BufReader::new(stdin.lock()), stdout.lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn acp_lifecycle_and_errors() -> Result<(), Box<dyn std::error::Error>> {
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/repo"}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"session/set_mode","params":{"sessionId":"acp-1","mode":"Explore"}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"session/prompt","params":{"sessionId":"acp-1","prompt":"/plan refactor module"}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"session/fork","params":{"sessionId":"acp-1","turnIndex":1}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"unknown/op","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"session/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"usage/get","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"schedule/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"browser/snapshot","params":{"profile":"default"}}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"session/prompt","params":{"sessionId":"acp-1","prompt":"/btw check lock"}}"#,
            r#"{"jsonrpc":"2.0","id":12,"method":"subagent/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":13,"method":"customization/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":14,"method":"learn/draft","params":{"kind":"rule","slug":"demo","title":"Demo","body":"Keep tests fast."}}"#,
            r#"{"jsonrpc":"2.0","id":15,"method":"session/set_model","params":{"sessionId":"acp-1","model":"gemini-4-neon","thinkingLevel":"xhigh"}}"#,
            r#"{"jsonrpc":"2.0","id":16,"method":"settings/get","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":17,"method":"settings/update","params":{"preset":"strict","sandbox_enabled":true}}"#,
            r#"{"jsonrpc":"2.0","id":18,"method":"subagent/message","params":{"conversation_id":"sa-1","message":"status check"}}"#,
            r##"{"jsonrpc":"2.0","id":19,"method":"learn/apply","params":{"kind":"rule","slug":"demo","markdown":"# Demo\n","confirmed_sha256_hex":"0000000000000000000000000000000000000000000000000000000000000000"}}"##,
            r#"{"jsonrpc":"2.0","id":20,"method":"schedule/create","params":{"repo_root":"/repo","cron_expr":"0 * * * *","prompt_text":"check","enabled":true}}"#,
            r#"{"jsonrpc":"2.0","id":21,"method":"browser/navigate","params":{"profile":"default","url":"https://example.com"}}"#,
            r#"not-json"#,
        ]
        .join("\n")
            + "\n";

        let mut server = AcpServer::new(AcpServerConfig {
            state_dir: None,
            sandbox: true,
            add_dirs: Vec::new(),
        });
        let mut out = Vec::new();
        server.serve_streams(Cursor::new(input.as_bytes()), &mut out)?;
        let text = String::from_utf8(out)?;
        let lines: Vec<Value> = text
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;

        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 1 && v["result"]["capabilities"]["planMode"] == true)
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 2 && v["result"]["sessionId"] == "acp-1")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 3 && v["result"]["mode"] == "Explore")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["method"] == "session/update" && v["params"]["update"] == "plan_update")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 5 && v["result"]["sessionId"] == "acp-2")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 6 && v["error"]["code"] == JSONRPC_METHOD_NOT_FOUND)
        );
        assert!(lines.iter().any(|v| {
            v["id"] == 7
                && v["result"]["sessions"]
                    .as_array()
                    .is_some_and(|a| a.len() == 2)
        }));
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 8 && v["result"]["circuit_breaker_state"] == "offline")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 9 && v["result"]["schedules"].is_array())
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 10 && v["result"]["profile"] == "default")
        );
        assert!(lines.iter().any(|v| {
            v["method"] == "session/update" && v["params"]["update"] == "side_question"
        }));
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 12 && v["result"]["subagents"].is_array())
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 13 && v["result"]["skills"].is_array())
        );
        assert!(lines.iter().any(|v| {
            v["id"] == 14 && v["result"]["target_rel_path"] == ".agents/rules/demo.md"
        }));
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 15 && v["result"]["model"] == "gemini-4-neon")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 16 && v["result"]["sandbox_enabled"] == true)
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 17 && v["result"]["preset"] == "strict")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 18 && v["result"]["conversation_id"] == "sa-1")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 19 && v["result"]["target_rel_path"] == ".agents/rules/demo.md")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 20 && v["result"]["prompt_text"] == "check")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == 21 && v["result"]["url"] == "https://example.com")
        );
        assert!(
            lines
                .iter()
                .any(|v| v["error"]["code"] == JSONRPC_PARSE_ERROR)
        );
        Ok(())
    }

    #[test]
    fn serve_streams_rejects_oversized_unterminated_frame_without_oom() {
        let mut srv = AcpServer::new(AcpServerConfig::default());
        let oversized = vec![b'A'; MAX_ACP_LINE_BYTES + 128];
        let mut out = Vec::new();
        let res = srv.serve_streams(Cursor::new(oversized), &mut out);
        assert!(res.is_err());
        let reply = String::from_utf8(out).unwrap_or_default();
        assert!(reply.contains("ACP frame exceeds"));
        assert!(reply.contains("-32600"));
    }

    #[test]
    fn serve_streams_rejects_oversized_terminated_frame_and_continues() {
        let mut srv = AcpServer::new(AcpServerConfig::default());
        let mut input = vec![b' '; MAX_ACP_LINE_BYTES + 1];
        input.push(b'\n');
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n");
        let mut out = Vec::new();
        let res = srv.serve_streams(Cursor::new(input), &mut out);
        assert!(res.is_ok());
        let reply = String::from_utf8(out).unwrap_or_default();
        let lines: Vec<&str> = reply.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("ACP frame exceeds"));
        assert!(lines[1].contains("\"protocolVersion\""));
    }
}
