//! Framed `WorkerPipe` stdio loop driving [`SandboxedDapClient`] (`ADR-0035` Wave 2A).

use crate::dap::{BreakpointSpec, DapMessage, SandboxedDapClient};
use crate::disasm::{scrub_debug_secrets, strip_all_escapes_and_controls};
use crate::sandbox::{
    AdapterAllowlist, build_confined_adapter_plan, evaluate_dap_expression_policy,
};
use crate::types::{DebugError, EngineClock, SystemDebugClock};
use serde::Serialize;
use serde_json::json;
use srx_policy::{CedarPolicyEngine, LinearSecretMatcher, PolicyContext};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, CMD_DAP_EVALUATE, CMD_DAP_SET_BREAKPOINTS,
    CMD_DAP_STACK_TRACE, CMD_DAP_START, CMD_DAP_STEP, CMD_DAP_STOP, CMD_DAP_VARIABLES,
    CMD_DAP_WORKER_ERROR, DapBreakpointResultDto, DapEvaluateReq, DapEvaluateResp,
    DapSetBreakpointsReq, DapSetBreakpointsResp, DapStackFrameDto, DapStackTraceReq,
    DapStackTraceResp, DapStartReq, DapStartResp, DapStepKind, DapStepReq, DapStepResp, DapStopReq,
    DapStopResp, DapVariableDto, DapVariablesReq, DapVariablesResp, DapWorkerError, EgressTier,
    FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope, SandboxTier, SessionId,
    StreamSeqTracker, SurfaceKind, TrustRank, decode_worker_frame, decode_worker_frame_header,
    encode_worker_frame, is_invisible_format,
};
use srx_sandbox::LocalSandboxProvider;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

/// Maximum permitted `WorkerPipe` frame length for `srx-debug-worker` (`1 MiB`).
pub const MAX_DAP_WORKER_FRAME_BYTES: usize = 1_048_576;

struct ActiveDapSession {
    session_id: String,
    client: SandboxedDapClient,
    last_console_seq: u64,
    policy_engine: CedarPolicyEngine,
    session_uuid_bytes: [u8; 16],
}

impl ActiveDapSession {
    fn drain_new_console_lines(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut newest = self.last_console_seq;
        for entry in self.client.console().entries() {
            if entry.seq > self.last_console_seq {
                let text = entry.plain_text.trim_end_matches(['\r', '\n']);
                if !text.is_empty() {
                    lines.push(text.to_owned());
                }
                if entry.seq > newest {
                    newest = entry.seq;
                }
            }
        }
        self.last_console_seq = newest;
        lines
    }

    fn base_policy_ctx(&self) -> PolicyContext {
        PolicyContext {
            session_id: SessionId(self.session_uuid_bytes),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::ReadOnly,
            human_approved: false,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: true,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::DesktopGui,
            peer_role: "Operator".to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        }
    }
}

struct DapWorkerState {
    default_workspace: PathBuf,
    active: Option<ActiveDapSession>,
    matcher: LinearSecretMatcher,
    clock: Arc<dyn EngineClock>,
}

impl DapWorkerState {
    fn new(default_workspace: PathBuf) -> Self {
        Self {
            default_workspace,
            active: None,
            matcher: LinearSecretMatcher::new(),
            clock: Arc::new(SystemDebugClock),
        }
    }

    fn scrub_text(&self, raw: &str) -> String {
        let stripped = strip_all_escapes_and_controls(raw);
        let (redacted, _) = scrub_debug_secrets(&self.matcher, &stripped);
        redacted
    }

    fn require_session_mut(
        &mut self,
        session_id: &str,
    ) -> Result<&mut ActiveDapSession, DapWorkerError> {
        let Some(ref mut session) = self.active else {
            return Err(worker_err("no_session", "no active DAP session"));
        };
        if session.session_id != session_id {
            return Err(worker_err(
                "session_mismatch",
                "session_id does not match active DAP session",
            ));
        }
        Ok(session)
    }

    fn handle_start(&mut self, req: DapStartReq) -> Result<DapStartResp, DapWorkerError> {
        validate_clean_field("adapter", &req.adapter)?;
        if let Some(ref p) = req.program {
            validate_clean_field("program", p)?;
        }
        for arg in &req.adapter_args {
            validate_clean_field("adapter_arg", arg)?;
        }
        for arg in &req.program_args {
            validate_clean_field("program_arg", arg)?;
        }

        let workspace_root = match req.cwd.as_deref() {
            Some(cwd) if !cwd.trim().is_empty() => {
                validate_clean_field("cwd", cwd)?;
                let p = PathBuf::from(cwd);
                if p.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(worker_err(
                        "invalid_cwd",
                        "cwd must not contain parent traversal",
                    ));
                }
                if p.is_absolute() {
                    p
                } else {
                    self.default_workspace.join(p)
                }
            }
            _ => self.default_workspace.clone(),
        };

        let adapter_path = resolve_adapter_path(&req.adapter)?;
        let allowlist = AdapterAllowlist::default_allowlist();
        let plan = build_confined_adapter_plan(
            &workspace_root,
            &adapter_path,
            &req.adapter_args,
            SandboxTier::Tier2OsSandbox,
            EgressTier::AirgapLocal,
            &allowlist,
        )
        .map_err(debug_err_to_worker)?;

        // Drop any previous session before spawning the new adapter.
        self.active = None;

        let provider = Arc::new(LocalSandboxProvider::new(false));
        let mut client = SandboxedDapClient::spawn_confined(
            &plan,
            provider,
            &workspace_root,
            plan.jail_plan.clean_env.clone(),
        )
        .map_err(debug_err_to_worker)?;

        let adapter_basename = adapter_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| req.adapter.clone());

        let init_resp = client
            .initialize(&adapter_basename)
            .map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("initialize", &init_resp)?;

        let start_req = if let Some(pid) = req.attach_pid {
            client
                .state_mut()
                .build_attach_request(json!({ "pid": pid }))
        } else {
            let mut args = serde_json::Map::new();
            if let Some(ref prog) = req.program {
                args.insert("program".to_owned(), json!(prog));
            }
            if !req.program_args.is_empty() {
                args.insert("args".to_owned(), json!(req.program_args));
            }
            args.insert(
                "cwd".to_owned(),
                json!(workspace_root.to_string_lossy().into_owned()),
            );
            args.insert("stopOnEntry".to_owned(), json!(req.stop_on_entry));
            client
                .state_mut()
                .build_launch_request(serde_json::Value::Object(args))
        };
        let start_resp = client
            .send_request_and_wait(start_req)
            .map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("launch/attach", &start_resp)?;

        let cfg_resp = client.configuration_done().map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("configurationDone", &cfg_resp)?;

        let uuid = Uuid::now_v7();
        let session_id = format!("dap-{uuid}");
        let policy_engine = CedarPolicyEngine::new([0u8; 32])
            .map_err(|e| worker_err("policy_init", format!("policy engine init failed: {e}")))?;

        let mut active = ActiveDapSession {
            session_id: session_id.clone(),
            client,
            last_console_seq: 0,
            policy_engine,
            session_uuid_bytes: *uuid.as_bytes(),
        };
        let paused = active.client.state().stopped_thread_id.is_some();
        let stopped_thread_id = active.client.state().stopped_thread_id;
        let console_lines = active.drain_new_console_lines();
        self.active = Some(active);

        Ok(DapStartResp {
            session_id,
            adapter: adapter_basename,
            paused,
            stopped_thread_id,
            console_lines,
        })
    }

    fn handle_set_breakpoints(
        &mut self,
        req: DapSetBreakpointsReq,
    ) -> Result<DapSetBreakpointsResp, DapWorkerError> {
        validate_clean_field("file_path", &req.file_path)?;
        let session = self.require_session_mut(&req.session_id)?;
        let specs: Vec<BreakpointSpec> = req
            .breakpoints
            .iter()
            .map(|bp| BreakpointSpec {
                file_path: req.file_path.clone(),
                line: bp.line,
                condition: bp.condition.clone(),
                log_message: bp.log_message.clone(),
            })
            .collect();
        let resp = session
            .client
            .set_breakpoints(&req.file_path, &specs)
            .map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("setBreakpoints", &resp)?;

        let mut results = Vec::new();
        if let DapMessage::Response {
            body: Some(body), ..
        } = &resp
            && let Some(arr) = body
                .get("breakpoints")
                .and_then(serde_json::Value::as_array)
        {
            for (idx, item) in arr.iter().enumerate() {
                let id = item.get("id").and_then(serde_json::Value::as_u64);
                let line = item
                    .get("line")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .or_else(|| specs.get(idx).map(|s| s.line))
                    .unwrap_or(0);
                let verified = item
                    .get("verified")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                results.push(DapBreakpointResultDto { id, line, verified });
            }
        } else if let Some(tracked) = session.client.state().breakpoints.get(&req.file_path) {
            for bp in tracked {
                results.push(DapBreakpointResultDto {
                    id: Some(u64::from(bp.id)),
                    line: bp.spec.line,
                    verified: bp.verified,
                });
            }
        }

        Ok(DapSetBreakpointsResp {
            session_id: req.session_id,
            file_path: req.file_path,
            breakpoints: results,
        })
    }

    fn handle_step(&mut self, req: DapStepReq) -> Result<DapStepResp, DapWorkerError> {
        if matches!(req.action, DapStepKind::Stop) {
            let session_id = req.session_id.clone();
            let mut lines = Vec::new();
            let session = self.require_session_mut(&req.session_id)?;
            let _ = session.client.safe_detach();
            lines.extend(session.drain_new_console_lines());
            self.active = None;
            return Ok(DapStepResp {
                session_id,
                paused: false,
                terminated: true,
                stopped_thread_id: None,
                console_lines: lines,
            });
        }

        let session = self.require_session_mut(&req.session_id)?;
        let tid = req
            .thread_id
            .or(session.client.state().stopped_thread_id)
            .unwrap_or(1);
        let dap_req = match req.action {
            DapStepKind::Continue => session.client.state_mut().build_continue_request(tid),
            DapStepKind::Pause => session.client.state_mut().build_pause_request(tid),
            DapStepKind::StepOver => session.client.state_mut().build_next_request(tid),
            DapStepKind::StepInto => session.client.state_mut().build_step_in_request(tid),
            DapStepKind::StepOut => session.client.state_mut().build_step_out_request(tid),
            DapStepKind::Restart => {
                let placeholder = session.client.state_mut().build_threads_request();
                let seq = match placeholder {
                    DapMessage::Request { seq, .. } => seq,
                    _ => 1,
                };
                DapMessage::Request {
                    seq,
                    command: "restart".to_owned(),
                    arguments: None,
                }
            }
            DapStepKind::Stop => unreachable!(),
        };
        let resp = session
            .client
            .send_request_and_wait(dap_req)
            .map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("step", &resp)?;

        let paused = session.client.state().stopped_thread_id.is_some();
        let terminated = session.client.state().terminated;
        let stopped_thread_id = session.client.state().stopped_thread_id;
        let console_lines = session.drain_new_console_lines();
        Ok(DapStepResp {
            session_id: req.session_id,
            paused,
            terminated,
            stopped_thread_id,
            console_lines,
        })
    }

    fn handle_stack_trace(
        &mut self,
        req: DapStackTraceReq,
    ) -> Result<DapStackTraceResp, DapWorkerError> {
        let matcher = &self.matcher;
        let Some(ref mut session) = self.active else {
            return Err(worker_err("no_session", "no active DAP session"));
        };
        if session.session_id != req.session_id {
            return Err(worker_err(
                "session_mismatch",
                "session_id does not match active DAP session",
            ));
        }
        let tid = req
            .thread_id
            .or(session.client.state().stopped_thread_id)
            .unwrap_or(1);
        let dap_req =
            session
                .client
                .state_mut()
                .build_stack_trace_request(tid, req.start_frame, req.levels);
        let resp = session
            .client
            .send_request_and_wait(dap_req)
            .map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("stackTrace", &resp)?;

        let mut frames = Vec::new();
        if let DapMessage::Response {
            body: Some(body), ..
        } = &resp
            && let Some(arr) = body
                .get("stackFrames")
                .and_then(serde_json::Value::as_array)
        {
            for item in arr.iter().take(256) {
                let id = item
                    .get("id")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let raw_name = item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let raw_path = item
                    .get("source")
                    .and_then(|s| s.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let line = item
                    .get("line")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                let (name, _) =
                    scrub_debug_secrets(matcher, &strip_all_escapes_and_controls(raw_name));
                let (source_path, _) =
                    scrub_debug_secrets(matcher, &strip_all_escapes_and_controls(raw_path));
                frames.push(DapStackFrameDto {
                    id,
                    name,
                    source_path,
                    line,
                });
            }
        }
        Ok(DapStackTraceResp {
            session_id: req.session_id,
            frames,
        })
    }

    fn handle_variables(
        &mut self,
        req: DapVariablesReq,
    ) -> Result<DapVariablesResp, DapWorkerError> {
        let matcher = &self.matcher;
        let Some(ref mut session) = self.active else {
            return Err(worker_err("no_session", "no active DAP session"));
        };
        if session.session_id != req.session_id {
            return Err(worker_err(
                "session_mismatch",
                "session_id does not match active DAP session",
            ));
        }
        let vref = match req.variables_reference.filter(|&v| v > 0) {
            Some(v) => v,
            None => {
                let scopes_req = session
                    .client
                    .state_mut()
                    .build_scopes_request(req.frame_id);
                let scopes_resp = session
                    .client
                    .send_request_and_wait(scopes_req)
                    .map_err(debug_err_to_worker)?;
                ensure_dap_response_ok("scopes", &scopes_resp)?;
                let mut found = 0u64;
                if let DapMessage::Response {
                    body: Some(body), ..
                } = &scopes_resp
                    && let Some(arr) = body.get("scopes").and_then(serde_json::Value::as_array)
                    && let Some(first) = arr.first()
                {
                    found = first
                        .get("variablesReference")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                }
                found
            }
        };
        if vref == 0 {
            return Ok(DapVariablesResp {
                session_id: req.session_id,
                variables: Vec::new(),
            });
        }
        let vars_req = session.client.state_mut().build_variables_request(vref);
        let vars_resp = session
            .client
            .send_request_and_wait(vars_req)
            .map_err(debug_err_to_worker)?;
        ensure_dap_response_ok("variables", &vars_resp)?;

        let mut variables = Vec::new();
        if let DapMessage::Response {
            body: Some(body), ..
        } = &vars_resp
            && let Some(arr) = body.get("variables").and_then(serde_json::Value::as_array)
        {
            for item in arr.iter().take(512) {
                let raw_name = item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let raw_value = item
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let raw_ty = item
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let variables_reference = item
                    .get("variablesReference")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let (name, _) =
                    scrub_debug_secrets(matcher, &strip_all_escapes_and_controls(raw_name));
                let (value, _) =
                    scrub_debug_secrets(matcher, &strip_all_escapes_and_controls(raw_value));
                let (ty, _) = scrub_debug_secrets(matcher, &strip_all_escapes_and_controls(raw_ty));
                variables.push(DapVariableDto {
                    name,
                    value,
                    ty,
                    variables_reference,
                });
            }
        }
        Ok(DapVariablesResp {
            session_id: req.session_id,
            variables,
        })
    }

    fn handle_evaluate(&mut self, req: DapEvaluateReq) -> Result<DapEvaluateResp, DapWorkerError> {
        let now_ns = i64::try_from(self.clock.now_ns()).unwrap_or(i64::MAX);
        let context = req.context.as_deref().unwrap_or("watch");
        let (raw_result, raw_ty, variables_reference) = {
            let session = self.require_session_mut(&req.session_id)?;
            let base_ctx = session.base_policy_ctx();
            evaluate_dap_expression_policy(
                &req.expression,
                req.approval_granted,
                &session.policy_engine,
                &base_ctx,
                now_ns,
            )
            .map_err(debug_err_to_worker)?;
            let eval_req = session.client.state_mut().build_evaluate_request(
                &req.expression,
                req.frame_id,
                context,
            );
            let resp = session
                .client
                .send_request_and_wait(eval_req)
                .map_err(debug_err_to_worker)?;
            ensure_dap_response_ok("evaluate", &resp)?;
            if let DapMessage::Response {
                body: Some(body), ..
            } = resp
            {
                let res = body
                    .get("result")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let ty = body
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let vref = body
                    .get("variablesReference")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                (res, ty, vref)
            } else {
                (String::new(), String::new(), 0)
            }
        };
        Ok(DapEvaluateResp {
            session_id: req.session_id,
            result: self.scrub_text(&raw_result),
            ty: self.scrub_text(&raw_ty),
            variables_reference,
        })
    }

    fn handle_stop(&mut self, req: DapStopReq) -> Result<DapStopResp, DapWorkerError> {
        if let Some(ref mut session) = self.active {
            if session.session_id != req.session_id {
                return Err(worker_err(
                    "session_mismatch",
                    "session_id does not match active DAP session",
                ));
            }
            let _ = session.client.safe_detach();
        }
        self.active = None;
        Ok(DapStopResp {
            session_id: req.session_id,
            stopped: true,
        })
    }
}

fn validate_clean_field(name: &str, value: &str) -> Result<(), DapWorkerError> {
    if value.trim().is_empty()
        || value
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return Err(worker_err(
            "invalid_input",
            format!("{name} must be non-empty without control or BiDi characters"),
        ));
    }
    Ok(())
}

fn resolve_adapter_path(adapter: &str) -> Result<PathBuf, DapWorkerError> {
    let candidate = PathBuf::from(adapter);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        return Ok(candidate);
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let full = dir.join(adapter);
            if full.is_file() {
                return Ok(full);
            }
        }
    }
    Err(worker_err(
        "adapter_not_found",
        format!("debug adapter '{adapter}' not found on PATH"),
    ))
}

fn ensure_dap_response_ok(cmd: &str, resp: &DapMessage) -> Result<(), DapWorkerError> {
    match resp {
        DapMessage::Response { success: true, .. } => Ok(()),
        DapMessage::Response {
            success: false,
            message,
            body,
            ..
        } => Err(worker_err(
            "dap_error",
            message
                .clone()
                .or_else(|| {
                    body.as_ref()
                        .and_then(|b| b.get("error"))
                        .and_then(|e| e.get("format"))
                        .and_then(|f| f.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| format!("DAP '{cmd}' failed")),
        )),
        _ => Err(worker_err(
            "protocol_error",
            format!("unexpected non-response frame for DAP '{cmd}'"),
        )),
    }
}

fn worker_err(code: &str, message: impl Into<String>) -> DapWorkerError {
    DapWorkerError {
        code: code.to_owned(),
        message: message.into(),
    }
}

fn debug_err_to_worker(err: DebugError) -> DapWorkerError {
    let code = match err {
        DebugError::AdapterNotAllowlisted(_) => "adapter_not_allowlisted",
        DebugError::EvalMutationDenied(_) => "eval_mutation_denied",
        DebugError::PolicyDenied(_) => "policy_denied",
        DebugError::WorkspaceEscape(_) => "workspace_escape",
        DebugError::InvalidFrame(_) => "invalid_frame",
        _ => "debug_error",
    };
    worker_err(code, err.to_string())
}

fn send_frame<W: Write, T: Serialize>(
    writer: &mut W,
    next_tx_seq: &mut u64,
    kind: u16,
    payload: &T,
) -> Result<(), String> {
    let body_bytes = serde_json::to_vec(payload).map_err(|e| format!("encode response: {e}"))?;
    let seq = *next_tx_seq;
    *next_tx_seq = next_tx_seq.saturating_add(1);
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        ext_bytes: Vec::new(),
        body_bytes,
    };
    let wire = encode_worker_frame(FrameFlags::empty(), seq, &env)
        .map_err(|e| format!("encode_worker_frame: {e}"))?;
    writer
        .write_all(&wire)
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write WorkerPipe frame: {e}"))
}

fn recv_frame<R: Read>(
    reader: &mut R,
    tracker: &mut StreamSeqTracker,
) -> Result<Option<RpcEnvelope>, String> {
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < FRAME_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err("truncated WorkerPipe frame header".to_owned()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read WorkerPipe frame header: {e}")),
        }
    }
    let hdr = decode_worker_frame_header(&hdr_buf)
        .map_err(|e| format!("decode_worker_frame_header: {e}"))?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or("WorkerPipe frame length overflow")?;
    if total_len > MAX_DAP_WORKER_FRAME_BYTES {
        return Err(format!(
            "WorkerPipe frame length {total_len} exceeds {MAX_DAP_WORKER_FRAME_BYTES}"
        ));
    }
    let mut buf = vec![0u8; total_len];
    buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
    if hdr.payload_len > 0 {
        reader
            .read_exact(&mut buf[FRAME_HEADER_LEN..])
            .map_err(|e| format!("read WorkerPipe frame body: {e}"))?;
    }
    let (_hdr, env) =
        decode_worker_frame(&buf, tracker).map_err(|e| format!("decode_worker_frame: {e}"))?;
    Ok(Some(env))
}

/// Runs the framed `WorkerPipe` stdio loop for `srx-debug-worker` until EOF.
pub fn run_stdio_worker_loop<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    workspace_root: &Path,
) -> Result<(), String> {
    let mut rx_tracker = StreamSeqTracker::new();
    let mut next_tx_seq = 0u64;
    let mut state = DapWorkerState::new(workspace_root.to_path_buf());

    while let Some(env) = recv_frame(reader, &mut rx_tracker)? {
        let res: Result<(), String> = match env.kind {
            CMD_DAP_START => match serde_json::from_slice::<DapStartReq>(&env.body_bytes) {
                Ok(req) => match state.handle_start(req) {
                    Ok(resp) => send_frame(writer, &mut next_tx_seq, CMD_DAP_START, &resp),
                    Err(err) => send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err),
                },
                Err(e) => send_frame(
                    writer,
                    &mut next_tx_seq,
                    CMD_DAP_WORKER_ERROR,
                    &worker_err("bad_request", format!("bad DapStartReq: {e}")),
                ),
            },
            CMD_DAP_SET_BREAKPOINTS => {
                match serde_json::from_slice::<DapSetBreakpointsReq>(&env.body_bytes) {
                    Ok(req) => match state.handle_set_breakpoints(req) {
                        Ok(resp) => {
                            send_frame(writer, &mut next_tx_seq, CMD_DAP_SET_BREAKPOINTS, &resp)
                        }
                        Err(err) => {
                            send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err)
                        }
                    },
                    Err(e) => send_frame(
                        writer,
                        &mut next_tx_seq,
                        CMD_DAP_WORKER_ERROR,
                        &worker_err("bad_request", format!("bad DapSetBreakpointsReq: {e}")),
                    ),
                }
            }
            CMD_DAP_STEP => match serde_json::from_slice::<DapStepReq>(&env.body_bytes) {
                Ok(req) => match state.handle_step(req) {
                    Ok(resp) => send_frame(writer, &mut next_tx_seq, CMD_DAP_STEP, &resp),
                    Err(err) => send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err),
                },
                Err(e) => send_frame(
                    writer,
                    &mut next_tx_seq,
                    CMD_DAP_WORKER_ERROR,
                    &worker_err("bad_request", format!("bad DapStepReq: {e}")),
                ),
            },
            CMD_DAP_STACK_TRACE => {
                match serde_json::from_slice::<DapStackTraceReq>(&env.body_bytes) {
                    Ok(req) => match state.handle_stack_trace(req) {
                        Ok(resp) => {
                            send_frame(writer, &mut next_tx_seq, CMD_DAP_STACK_TRACE, &resp)
                        }
                        Err(err) => {
                            send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err)
                        }
                    },
                    Err(e) => send_frame(
                        writer,
                        &mut next_tx_seq,
                        CMD_DAP_WORKER_ERROR,
                        &worker_err("bad_request", format!("bad DapStackTraceReq: {e}")),
                    ),
                }
            }
            CMD_DAP_VARIABLES => match serde_json::from_slice::<DapVariablesReq>(&env.body_bytes) {
                Ok(req) => match state.handle_variables(req) {
                    Ok(resp) => send_frame(writer, &mut next_tx_seq, CMD_DAP_VARIABLES, &resp),
                    Err(err) => send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err),
                },
                Err(e) => send_frame(
                    writer,
                    &mut next_tx_seq,
                    CMD_DAP_WORKER_ERROR,
                    &worker_err("bad_request", format!("bad DapVariablesReq: {e}")),
                ),
            },
            CMD_DAP_EVALUATE => match serde_json::from_slice::<DapEvaluateReq>(&env.body_bytes) {
                Ok(req) => match state.handle_evaluate(req) {
                    Ok(resp) => send_frame(writer, &mut next_tx_seq, CMD_DAP_EVALUATE, &resp),
                    Err(err) => send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err),
                },
                Err(e) => send_frame(
                    writer,
                    &mut next_tx_seq,
                    CMD_DAP_WORKER_ERROR,
                    &worker_err("bad_request", format!("bad DapEvaluateReq: {e}")),
                ),
            },
            CMD_DAP_STOP => match serde_json::from_slice::<DapStopReq>(&env.body_bytes) {
                Ok(req) => match state.handle_stop(req) {
                    Ok(resp) => {
                        let out = send_frame(writer, &mut next_tx_seq, CMD_DAP_STOP, &resp);
                        return out;
                    }
                    Err(err) => send_frame(writer, &mut next_tx_seq, CMD_DAP_WORKER_ERROR, &err),
                },
                Err(e) => send_frame(
                    writer,
                    &mut next_tx_seq,
                    CMD_DAP_WORKER_ERROR,
                    &worker_err("bad_request", format!("bad DapStopReq: {e}")),
                ),
            },
            other => send_frame(
                writer,
                &mut next_tx_seq,
                CMD_DAP_WORKER_ERROR,
                &worker_err(
                    "unsupported_opcode",
                    format!("unsupported opcode: {other:#x}"),
                ),
            ),
        };
        res?;
    }
    Ok(())
}
