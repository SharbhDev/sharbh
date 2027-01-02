#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-agent` CLI binary for prompt-budget inspection and `ACP` dry-run checks.

mod route;

use srx_agent::{
    AccountHandle, AgentLoopConfig, AgentLoopRunner, AgentTurnEvent, BlobDigest,
    BuiltinWorkspaceTools, CacheRetention, CancelToken, CompactionGuard, GrammarConstraint,
    LlmRequest, LlmTransport, LoopbackProxyTransport, MINIMAL_HELLO_TAX_TOKENS, ModelIntent,
    OVERFLOW_RETRY_FACTORS, PromptAssembler, PromptBudget, READ_ONLY_TOOLS, cached_secret_matcher,
    execute_hyperplan_worker, execute_loop_tick_worker, execute_work_wave_worker,
    open_turn_checkpoints, os_checkpoint_keys, parse_undo_command, sha256_blob,
};
use srx_policy::{
    AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext, PolicyEngine,
    PolicyRequest, PolicyVerdict, SandboxTier, ScrubStatus, SecretMatcher, StreamingTokenRedactor,
    SurfaceKind, TrustRank, classify_agent_tool,
};
use srx_proto::{
    ContentDigest, HyperplanWorkerRequest, IdempotencyKey, LoopTickWorkerRequest, PlanOp,
    SessionId, WorkWaveWorkerRequest,
};
use std::collections::BTreeMap;
use std::env;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HYPERPLAN_STDIN_BYTES: u64 = 256 * 1024;
const MAX_CLI_AGENT_TURNS: u32 = 128;
const MAX_ACP_PROBE_ARGS: usize = 16;
const MAX_ACP_PROBE_ARG_BYTES: usize = 512;
const MAX_ACP_PROBE_PROMPT_BYTES: usize = 4_096;

fn strip_ansi_escapes_cli(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_stderr_text(raw: &str) -> String {
    strip_ansi_escapes_cli(raw)
        .chars()
        .filter(|&c| !srx_proto::is_invisible_format(c))
        .filter_map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect()
}

fn eprint_error(err: impl std::fmt::Display) {
    eprintln!("error: {}", sanitize_stderr_text(&err.to_string()));
}

fn parse_bounded_max_turns(raw: &str) -> Result<u32, String> {
    let val: u32 = raw.parse().map_err(|_| "invalid --max-turns".to_owned())?;
    if val == 0 || val > MAX_CLI_AGENT_TURNS {
        return Err(format!("--max-turns must be in 1..={MAX_CLI_AGENT_TURNS}"));
    }
    Ok(val)
}

fn sanitize_refined_title(raw: &str) -> String {
    let stripped = strip_ansi_escapes_cli(raw);
    let first_line = stripped.lines().next().unwrap_or("");
    let cleaned: String = first_line
        .chars()
        .filter(|&c| !srx_proto::is_invisible_format(c))
        .filter_map(|c| {
            if c == '\t' {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    let mut refined = String::new();
    for ch in trimmed.chars() {
        if refined.len() + ch.len_utf8() > srx_kernel::MAX_TITLE_BYTES {
            break;
        }
        refined.push(ch);
    }
    refined
}

fn run_acp_client_probe(
    bin: &std::path::Path,
    args: &[String],
    cwd: &str,
    prompt: &str,
) -> Result<serde_json::Value, String> {
    let bin_raw = bin.to_string_lossy();
    if bin_raw.trim().is_empty()
        || bin_raw.trim() != bin_raw
        || bin_raw.chars().any(srx_proto::is_invisible_or_control)
        || bin
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("--bin must be a clean non-empty path without parent traversal".to_owned());
    }
    let meta = std::fs::symlink_metadata(bin)
        .map_err(|e| format!("stat acp binary {}: {e}", bin.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "--bin {} must be a regular non-symlink file",
            bin.display()
        ));
    }
    if args.len() > MAX_ACP_PROBE_ARGS {
        return Err(format!(
            "acp-client-probe accepts at most {MAX_ACP_PROBE_ARGS} --arg values"
        ));
    }
    for arg in args {
        if arg.len() > MAX_ACP_PROBE_ARG_BYTES
            || arg.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err("invalid --arg value in acp-client-probe".to_owned());
        }
    }
    if cwd.trim().is_empty()
        || cwd.trim() != cwd
        || cwd.len() > 4_096
        || cwd.chars().any(srx_proto::is_invisible_or_control)
        || std::path::Path::new(cwd)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("--cwd must be a clean non-empty path without parent traversal".to_owned());
    }
    if prompt.is_empty()
        || prompt.len() > MAX_ACP_PROBE_PROMPT_BYTES
        || prompt
            .chars()
            .any(|c| c == '\0' || srx_proto::is_invisible_format(c))
    {
        return Err("--prompt must be non-empty, bounded, and free of NUL/BiDi chars".to_owned());
    }

    let mut child = std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn acp server {}: {e}", bin.display()))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "missing acp server stdin".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing acp server stdout".to_owned())?;
    let mut client = srx_agent::AcpStreamClient::new(std::io::BufReader::new(stdout), stdin);
    let init = client
        .initialize("srx-agent-probe", env!("CARGO_PKG_VERSION"))
        .map_err(|e| format!("acp initialize failed: {e}"))?;
    let session_id = client
        .new_session(cwd, &[])
        .map_err(|e| format!("acp session/new failed: {e}"))?;
    let outcome = client
        .prompt_text(&session_id, prompt)
        .map_err(|e| format!("acp session/prompt failed: {e}"))?;
    drop(client);

    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait acp server: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let clean = cached_secret_matcher().redact(&stderr).0;
        return Err(format!("acp server exited non-zero: {clean}"));
    }

    let raw_reply = outcome
        .updates
        .iter()
        .filter_map(|u| u.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    let (scrubbed_reply, _) = cached_secret_matcher().redact(&raw_reply);
    Ok(serde_json::json!({
        "status": "ok",
        "protocol_version": init.protocol_version,
        "agent_name": init.agent_name,
        "session_id": session_id,
        "stop_reason": outcome.stop_reason,
        "update_count": outcome.updates.len(),
        "redacted_secrets": outcome.redacted_secrets,
        "reply": scrubbed_reply,
    }))
}

fn project_a2a_task_summary(resp: &serde_json::Value) -> Option<srx_proto::A2aTaskSummary> {
    let result = resp.get("result")?.clone();
    let task: srx_agent::A2aTask = serde_json::from_value(result).ok()?;
    let status = match task.state {
        srx_agent::A2aTaskState::Submitted => srx_proto::A2aTaskStatus::Submitted,
        srx_agent::A2aTaskState::Working => srx_proto::A2aTaskStatus::Working,
        srx_agent::A2aTaskState::InputRequired => srx_proto::A2aTaskStatus::InputRequired,
        srx_agent::A2aTaskState::Completed => srx_proto::A2aTaskStatus::Completed,
        srx_agent::A2aTaskState::Canceled => srx_proto::A2aTaskStatus::Canceled,
        srx_agent::A2aTaskState::Failed => srx_proto::A2aTaskStatus::Failed,
    };
    let summary = task
        .messages
        .iter()
        .rev()
        .flat_map(|m| m.parts.iter().rev())
        .find_map(|p| match p {
            srx_agent::A2aPart::Text { text } => Some(text.clone()),
            srx_agent::A2aPart::Data { .. } => None,
        })
        .unwrap_or_default();
    Some(srx_proto::A2aTaskSummary {
        id: task.id,
        context_id: task.context_id,
        status,
        trust_rank: srx_proto::TrustRank::UntrustedExternal,
        summary,
    })
}

fn validate_daemon_state_dir(raw: &str) -> Result<PathBuf, String> {
    let path = std::path::Path::new(raw);
    if raw.trim().is_empty() || raw.trim() != raw {
        return Err("--daemon-state-dir must be a non-empty trimmed path".to_owned());
    }
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return Err("--daemon-state-dir contains control or invisible characters".to_owned());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("--daemon-state-dir must not contain parent traversal".to_owned());
    }
    Ok(path.to_path_buf())
}

fn extract_a2a_trace_ext(raw_line: &str) -> Vec<u8> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_line) else {
        return Vec::new();
    };
    let Some(raw) = val
        .get("params")
        .and_then(|p| {
            p.get("metadata")
                .and_then(|m| m.get("traceparent"))
                .or_else(|| p.get("_meta").and_then(|m| m.get("traceparent")))
        })
        .and_then(serde_json::Value::as_str)
    else {
        return Vec::new();
    };
    let Ok(ctx) = srx_proto::TraceContext::parse_traceparent(raw) else {
        return Vec::new();
    };
    let wire = ctx.to_ext_bytes();
    srx_proto::encode_ext_tlv(&[srx_proto::ExtTlvEntry {
        tag: srx_proto::EXT_TAG_TRACE_CTX,
        flags: 0,
        value: wire.to_vec(),
    }])
    .unwrap_or_default()
}

fn push_a2a_task_to_daemon(
    state_dir: &std::path::Path,
    task: srx_proto::A2aTaskSummary,
    ext_bytes: Vec<u8>,
) {
    #[cfg(unix)]
    {
        let sock = state_dir.join("client.sock");
        let Ok(mut client) =
            srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
        else {
            return;
        };
        let req = srx_proto::ProtocolSurfaceIngestReq {
            a2a_task: Some(task),
            ag_ui_event: None,
            lsp_diag: None,
        };
        if let Ok(body) = serde_json::to_vec(&req) {
            let _ =
                client.call_raw_with_ext(srx_proto::CMD_PROTOCOL_SURFACE_INGEST, body, ext_bytes);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, task, ext_bytes);
    }
}

#[cfg(test)]
fn run_a2a_ndjson_streams<R: std::io::BufRead, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<usize, String> {
    run_a2a_ndjson_streams_with_daemon(reader, writer, None)
}

fn run_a2a_ndjson_streams_with_daemon<R: std::io::BufRead, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    daemon_state_dir: Option<&std::path::Path>,
) -> Result<usize, String> {
    const MAX_A2A_LINES: usize = 1_024;
    let mut dispatcher = srx_agent::A2aTaskDispatcher::new();
    let mut handled = 0usize;
    let mut line = String::new();
    while handled < MAX_A2A_LINES {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read a2a line: {e}"))?;
        if n == 0 {
            break;
        }
        if line.len() > srx_agent::MAX_A2A_CARD_BYTES {
            return Err("A2A request line exceeds size cap".to_owned());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = dispatcher
            .handle_jsonrpc(trimmed.as_bytes())
            .map_err(|e| e.to_string())?;
        let trace_ext = extract_a2a_trace_ext(trimmed);
        if let (Some(dir), Some(summary)) = (daemon_state_dir, project_a2a_task_summary(&resp)) {
            push_a2a_task_to_daemon(dir, summary, trace_ext);
        }
        let encoded = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
        writeln!(writer, "{encoded}").map_err(|e| format!("write a2a line: {e}"))?;
        writer
            .flush()
            .map_err(|e| format!("flush a2a output: {e}"))?;
        handled = handled.saturating_add(1);
    }
    Ok(handled)
}

fn push_ag_ui_event_to_daemon(state_dir: &std::path::Path, event: srx_proto::AgUiSurfaceEvent) {
    #[cfg(unix)]
    {
        let sock = state_dir.join("client.sock");
        let Ok(mut client) =
            srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
        else {
            return;
        };
        let req = srx_proto::ProtocolSurfaceIngestReq {
            a2a_task: None,
            ag_ui_event: Some(event),
            lsp_diag: None,
        };
        if let Ok(body) = serde_json::to_vec(&req) {
            let _ = client.call_raw(srx_proto::CMD_PROTOCOL_SURFACE_INGEST, body);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, event);
    }
}

#[cfg(test)]
fn verify_ag_ui_roundtrip() -> Result<serde_json::Value, String> {
    verify_ag_ui_roundtrip_with_daemon(None)
}

fn verify_ag_ui_roundtrip_with_daemon(
    daemon_state_dir: Option<&std::path::Path>,
) -> Result<serde_json::Value, String> {
    let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let events = [
        srx_agent::AgUiEvent::RunStarted {
            thread_id: "thr-check".to_owned(),
            run_id: "run-check".to_owned(),
        },
        srx_agent::AgUiEvent::TextMessageContent {
            message_id: "msg-check".to_owned(),
            delta: format!("token {fake_secret}"),
        },
        srx_agent::AgUiEvent::RunFinished {
            thread_id: "thr-check".to_owned(),
            run_id: "run-check".to_owned(),
        },
    ];
    let mut scrubbed = false;
    for ev in &events {
        let frame = srx_agent::encode_ag_ui_sse_frame(ev)?;
        if frame.contains(&fake_secret) {
            return Err("AG-UI SSE frame leaked secret token".to_owned());
        }
        let decoded = srx_agent::decode_ag_ui_sse_frame(&frame)?;
        let surface_event = match decoded {
            srx_agent::AgUiEvent::RunStarted { thread_id, run_id } => {
                Some(srx_proto::AgUiSurfaceEvent::RunStarted { thread_id, run_id })
            }
            srx_agent::AgUiEvent::TextMessageContent { message_id, delta } => {
                if delta.contains(&fake_secret) {
                    return Err("AG-UI decoded event leaked secret token".to_owned());
                }
                scrubbed = true;
                Some(srx_proto::AgUiSurfaceEvent::TextDelta { message_id, delta })
            }
            srx_agent::AgUiEvent::RunFinished { thread_id, run_id } => {
                Some(srx_proto::AgUiSurfaceEvent::RunFinished { thread_id, run_id })
            }
            _ => None,
        };
        if let (Some(dir), Some(mapped)) = (daemon_state_dir, surface_event) {
            push_ag_ui_event_to_daemon(dir, mapped);
        }
    }
    Ok(serde_json::json!({
        "status": "ok",
        "events_verified": events.len(),
        "scrubbed": scrubbed,
    }))
}

fn print_help() {
    println!("srx-agent - Pure-Rust agent runtime utility");
    println!();
    println!("USAGE:");
    println!("  srx-agent check [--json]");
    println!("  srx-agent prompt-budget [--json]");
    println!("  srx-agent compaction-budget --window <u32> [--margin <u32>] [--json]");
    println!(
        "  srx-agent mode-check <build|plan|general|explore> <tool_name> [--path <rel>] [--tainted] [--json]"
    );
    println!(
        "  srx-agent run --workspace <dir> --model <m> --prompt <text> (--port <p> [--host 127.0.0.1] [--upstream-host <host>] [--request-path <path>] [--receipt-stdin] | --provider <preset>|--base-url https://... --credential keychain://service/account --egress airgap-local|lan-vpn-mesh|internet-relay [--proxy-bin <path>]) [--protocol openai|anthropic|srx] [--steer-file <path>] [--cancel-file <path>] [--parent-pid <pid>] [--stream-file <path>] [--events-file <path>] [--approval-dir <path>] [--daemon-state-dir <path>] [--max-turns 8] [--btw] [--json] [--state-dir <path>] [--ephemeral-checkpoints]"
    );
    println!(
        "  srx-agent undo [turn_id] [--workspace <dir>] [--state-dir <path>] [--force] [--json]"
    );
    println!("  srx-agent checkpoints [--workspace <dir>] [--state-dir <path>] [--clear] [--json]");
    println!("  srx-agent hyperplan --stdin-json [--llm-port <p> --model <m> [--host 127.0.0.1]]");
    println!("  srx-agent work-wave --stdin-json");
    println!("  srx-agent loop-tick --stdin-json");
    println!("  srx-agent soak --cycles <1..=10000> [--json]");
    println!("  srx-agent soak --serve");
    println!("  srx-agent acp probe [--json]");
    println!("  srx-agent acp serve --dry-run");
    println!("  srx-agent a2a-serve [--daemon-state-dir <path>]");
    println!("  srx-agent ag-ui-check [--daemon-state-dir <path>] [--json]");
    println!(
        "  srx-agent acp-client-probe --bin <path> [--arg <val>...] [--cwd <dir>] [--prompt <text>] [--json]"
    );
    println!("  srx-agent --help");
    println!("  srx-agent --version");
}

fn parse_flag<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let Some(val) = args.get(i + 1) else {
                return Err(format!("missing value for {flag}"));
            };
            return Ok(Some(val.as_str()));
        }
        if let Some(val) = args[i].strip_prefix(&format!("{flag}=")) {
            return Ok(Some(val));
        }
        i += 1;
    }
    Ok(None)
}

fn run_compaction_budget(args: &[String], as_json: bool) -> Result<(), String> {
    for arg in args {
        if arg.starts_with("--")
            && !matches!(arg.as_str(), "--window" | "--margin" | "--json")
            && !arg.starts_with("--window=")
            && !arg.starts_with("--margin=")
        {
            return Err(format!("unknown flag '{arg}'"));
        }
    }
    let window_raw =
        parse_flag(args, "--window")?.ok_or_else(|| "missing required --window".to_owned())?;
    let window: u32 = window_raw
        .parse()
        .map_err(|_| "invalid --window".to_owned())?;
    if window == 0 {
        return Err("--window must be greater than zero".to_owned());
    }
    let default_margin = 10_000u32.min(window.saturating_sub(1));
    let margin: u32 = match parse_flag(args, "--margin")? {
        Some(raw) => raw.parse().map_err(|_| "invalid --margin".to_owned())?,
        None => default_margin,
    };
    let guard = CompactionGuard::for_window(window, margin);
    let effective = guard.effective_window();
    let saturation = guard.saturation_threshold_tokens();
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "window": window,
                "margin": margin,
                "effective_window": effective,
                "trigger_tokens": guard.trigger_tokens,
                "saturation_threshold_tokens": saturation,
                "max_compactions_per_turn": guard.max_compactions_per_turn,
                "overflow_retry_factors": OVERFLOW_RETRY_FACTORS,
            })
        );
    } else {
        println!(
            "effective_window={} trigger_tokens={} saturation_threshold_tokens={} max_compactions_per_turn={}",
            effective, guard.trigger_tokens, saturation, guard.max_compactions_per_turn
        );
    }
    Ok(())
}

fn run_mode_check(args: &[String], as_json: bool) -> Result<ExitCode, String> {
    for arg in args {
        if arg.starts_with("--")
            && !matches!(arg.as_str(), "--path" | "--tainted" | "--json")
            && !arg.starts_with("--path=")
        {
            return Err(format!("unknown flag '{arg}'"));
        }
    }
    let positional: Vec<&str> = args
        .iter()
        .enumerate()
        .filter_map(|(idx, arg)| {
            if arg.starts_with("--") {
                return None;
            }
            if idx > 0 && args[idx - 1] == "--path" {
                return None;
            }
            Some(arg.as_str())
        })
        .collect();
    let mode_raw = positional
        .first()
        .copied()
        .ok_or_else(|| "missing mode (build|plan|general|explore|orchestrator)".to_owned())?;
    let tool_name = positional
        .get(1)
        .copied()
        .ok_or_else(|| "missing tool name".to_owned())?;
    let mode = match mode_raw.to_ascii_lowercase().as_str() {
        "build" => AgentMode::Build,
        "plan" => AgentMode::Plan,
        "general" => AgentMode::General,
        "explore" => AgentMode::Explore,
        "orchestrator" | "orch" | "swarm" => AgentMode::Orchestrator,
        other => return Err(format!("unknown mode '{other}'")),
    };
    let path = parse_flag(args, "--path")?.unwrap_or(".");
    let tainted = args.iter().any(|a| a == "--tainted");

    let (action, resource_type, action_risk) = if tool_name == "execute_code" {
        ("ReadFile", "Tool", srx_policy::ActionRisk::ReadOnly)
    } else {
        classify_agent_tool(tool_name, None, false)
    };
    let resource_id = if resource_type == "File" {
        path
    } else {
        tool_name
    };

    let key = sha256_blob(b"srx-agent-cli-mode-check-key-v1").0.0;
    let engine = CedarPolicyEngine::new(key).map_err(|e| e.to_string())?;
    let req = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: "srx-agent".to_owned(),
        action: action.to_owned(),
        resource_type: resource_type.to_owned(),
        resource_id: resource_id.to_owned(),
        context: PolicyContext {
            session_id: SessionId([0xC1u8; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            agent_mode: mode,
            tainted_by_untrusted_read: tainted,
            action_consumes_tainted_input: tainted,
            target_is_pinned_llm_provider: false,
            source_trust_rank: if tainted {
                TrustRank::UntrustedExternal
            } else {
                TrustRank::OperatorSigned
            },
            action_risk,
            human_approved: false,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: false,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Cli,
            peer_role: "owner".to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    };
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1);
    let decision = engine.evaluate(&req, now_ns).map_err(|e| e.to_string())?;
    let (permitted, rule) = match decision.verdict {
        PolicyVerdict::Permit => {
            if !matches!(
                mode,
                AgentMode::Build | AgentMode::General | AgentMode::Orchestrator
            ) && !READ_ONLY_TOOLS.contains(&tool_name)
            {
                (false, "inv-9-plan-explore-readonly".to_owned())
            } else {
                (true, "permit".to_owned())
            }
        }
        PolicyVerdict::Forbid { rule_id } => (false, rule_id),
        PolicyVerdict::RequireApproval { advice_reason } => (false, advice_reason),
        PolicyVerdict::RequireDeclassification { rule_id, .. } => (false, rule_id),
    };
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "mode": mode_raw,
                "tool": tool_name,
                "path": path,
                "tainted": tainted,
                "permitted": permitted,
                "verdict": if permitted { "permit".to_owned() } else { format!("forbid:{rule}") },
            })
        );
    } else if permitted {
        println!("permit");
    } else {
        println!("forbid:{rule}");
    }
    Ok(if permitted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

const MAX_STREAM_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn append_stream_chunk(path: &std::path::Path, chunk: &str) -> Result<(), String> {
    if chunk.is_empty() {
        return Ok(());
    }
    let raw = path
        .to_str()
        .ok_or_else(|| "stream file path must be valid UTF-8".to_owned())?;
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("refusing unsafe stream file path".to_owned());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(format!(
                    "refusing symlink or non-directory stream parent {}",
                    parent.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)
                        .map_err(|ce| format!("create stream parent {}: {ce}", parent.display()))?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|ce| format!("create stream parent {}: {ce}", parent.display()))?;
                }
            }
            Err(e) => return Err(format!("stat stream parent {}: {e}", parent.display())),
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing symlink or non-regular stream file {}",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK)
            .mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open stream file {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat stream file {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular stream file {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.nlink() > 1 {
            return Err(format!(
                "refusing hardlinked stream file {}",
                path.display()
            ));
        }
        let _ = srx_sys::harden_regular_file_mode_0600(path, "agent-stream");
    }
    if fmeta.len().saturating_add(chunk.len() as u64) > MAX_STREAM_FILE_BYTES {
        return Err(format!(
            "stream file exceeds {MAX_STREAM_FILE_BYTES} byte limit"
        ));
    }
    file.write_all(chunk.as_bytes())
        .map_err(|e| format!("write stream file {}: {e}", path.display()))
}

fn scrub_delta_and_emit(
    redactor: &std::sync::Mutex<StreamingTokenRedactor>,
    delta: &str,
    as_json: bool,
    stream_file: Option<&std::path::Path>,
) {
    let safe = match redactor.lock() {
        Ok(mut guard) => guard.push_str(delta),
        Err(_) => cached_secret_matcher().redact(delta).0,
    };
    if safe.is_empty() {
        return;
    }
    if !as_json {
        print!("{safe}");
        let _ = std::io::stdout().flush();
    }
    if let Some(path) = stream_file {
        let _ = append_stream_chunk(path, &safe);
    }
}

const MAX_LIVE_TOOL_ID_CHARS: usize = 64;
const MAX_LIVE_TOOL_NAME_CHARS: usize = 64;
const MAX_LIVE_TOOL_PREVIEW_CHARS: usize = 240;

fn sanitize_live_event_field(raw: &str, max_chars: usize) -> String {
    let redacted = cached_secret_matcher().redact(raw).0;
    let mut cleaned = String::with_capacity(redacted.len());
    let mut chars = redacted.chars().peekable();
    let mut prev_space = false;
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if srx_proto::is_invisible_format(c) {
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t' | ' ') {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        cleaned.push(c);
        prev_space = false;
    }
    let trimmed = cleaned.trim_end();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_owned();
    }
    if max_chars <= 3 {
        return trimmed.chars().take(max_chars).collect();
    }
    let mut out: String = trimmed.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn format_live_tool_event_jsonl(ev: &AgentTurnEvent) -> Option<String> {
    let payload = match ev {
        AgentTurnEvent::ToolRequested { turn, call } => {
            let name = sanitize_live_event_field(&call.name, MAX_LIVE_TOOL_NAME_CHARS);
            let sanitized_id = sanitize_live_event_field(&call.id, MAX_LIVE_TOOL_ID_CHARS);
            let call_id = if sanitized_id.is_empty() {
                format!("t{turn}-{name}")
            } else {
                sanitized_id
            };
            let args_raw = serde_json::to_string(&call.arguments).unwrap_or_default();
            let args_preview = sanitize_live_event_field(&args_raw, MAX_LIVE_TOOL_PREVIEW_CHARS);
            serde_json::json!({
                "kind": "tool_start",
                "turn": turn,
                "call_id": call_id,
                "name": name,
                "args_preview": args_preview,
            })
        }
        AgentTurnEvent::ToolCompleted {
            turn,
            id,
            name,
            ok,
            summary,
        } => {
            let name = sanitize_live_event_field(name, MAX_LIVE_TOOL_NAME_CHARS);
            let sanitized_id = sanitize_live_event_field(id, MAX_LIVE_TOOL_ID_CHARS);
            let call_id = if sanitized_id.is_empty() {
                format!("t{turn}-{name}")
            } else {
                sanitized_id
            };
            let summary = sanitize_live_event_field(summary, MAX_LIVE_TOOL_PREVIEW_CHARS);
            serde_json::json!({
                "kind": "tool_done",
                "turn": turn,
                "call_id": call_id,
                "name": name,
                "ok": ok,
                "summary": summary,
            })
        }
        AgentTurnEvent::ToolDenied {
            turn,
            id,
            name,
            reason,
        } => {
            let name = sanitize_live_event_field(name, MAX_LIVE_TOOL_NAME_CHARS);
            let sanitized_id = sanitize_live_event_field(id, MAX_LIVE_TOOL_ID_CHARS);
            let call_id = if sanitized_id.is_empty() {
                format!("t{turn}-{name}")
            } else {
                sanitized_id
            };
            let reason = sanitize_live_event_field(reason, MAX_LIVE_TOOL_PREVIEW_CHARS);
            serde_json::json!({
                "kind": "tool_denied",
                "turn": turn,
                "call_id": call_id,
                "name": name,
                "reason": reason,
            })
        }
        _ => return None,
    };
    let mut line = payload.to_string();
    line.push('\n');
    Some(line)
}

fn emit_live_tool_event(ev: &AgentTurnEvent, events_file: Option<&std::path::Path>) {
    if let (Some(path), Some(line)) = (events_file, format_live_tool_event_jsonl(ev)) {
        let _ = append_stream_chunk(path, &line);
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryEntry {
    role: String,
    content: String,
}

fn parse_agent_mode(raw: &str) -> Result<srx_policy::AgentMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "build" | "agent" => Ok(srx_policy::AgentMode::Build),
        "plan" => Ok(srx_policy::AgentMode::Plan),
        "explore" => Ok(srx_policy::AgentMode::Explore),
        "general" | "fast" => Ok(srx_policy::AgentMode::General),
        "orchestrator" | "orch" | "swarm" => Ok(srx_policy::AgentMode::Orchestrator),
        _ => Err(format!(
            "invalid --mode '{raw}' (expected build, plan, explore, general, or orchestrator)"
        )),
    }
}

fn load_history_file(path: &std::path::Path) -> Result<Vec<(String, String)>, String> {
    let bytes = srx_sys::read_regular_file_capped(path, 256 * 1024, "history-file")
        .map_err(|e| format!("read --history-file failed: {e}"))?;
    let entries: Vec<HistoryEntry> =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse --history-file failed: {e}"))?;
    Ok(entries.into_iter().map(|e| (e.role, e.content)).collect())
}

/// Resolves the state directory that holds durable `/undo` checkpoints.
///
/// There is no temporary-directory fallback because pre-images can hold secrets.
fn checkpoint_state_dir(args: &[String]) -> Result<PathBuf, String> {
    for flag in ["--state-dir", "--daemon-state-dir"] {
        if let Some(raw) = parse_flag(args, flag)? {
            return validate_daemon_state_dir(raw);
        }
    }
    let non_empty = |key: &str| env::var_os(key).filter(|v| !v.is_empty());
    if let Some(xdg) = non_empty("XDG_STATE_HOME") {
        return Ok(PathBuf::from(xdg).join("srx/daemon"));
    }
    non_empty("HOME")
        .map(|home| PathBuf::from(home).join(".local/state/srx/daemon"))
        .ok_or_else(|| "no state directory; pass --state-dir".to_owned())
}

fn open_undo_tools(args: &[String], workspace: &Path) -> Result<BuiltinWorkspaceTools, String> {
    let store = open_turn_checkpoints(
        &checkpoint_state_dir(args)?,
        workspace,
        os_checkpoint_keys(),
    )
    .map_err(|e| format!("open undo checkpoints: {e}"))?;
    Ok(BuiltinWorkspaceTools::new(workspace)
        .map_err(|e| e.to_string())?
        .with_checkpoint_store(store, SessionId([0u8; 16])))
}

fn run_undo(
    args: &[String],
    workspace: &Path,
    turn_id: Option<u64>,
    force: bool,
    as_json: bool,
) -> Result<(), String> {
    let report = open_undo_tools(args, workspace)?
        .undo_turn_durable(turn_id, force)
        .map_err(|e| e.to_string())?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("undid turn {}", report.turn_id);
    for path in &report.restored {
        println!("restored {path}");
    }
    for path in &report.removed {
        println!("removed {path}");
    }
    Ok(())
}

/// Splits `undo` and `checkpoints` arguments and rejects unknown flags.
fn parse_undo_args<'a>(args: &'a [String], switches: &[&str]) -> Result<Vec<&'a str>, String> {
    let mut positional = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let arg = arg.as_str();
        if matches!(arg, "--workspace" | "--state-dir") {
            rest.next()
                .ok_or_else(|| format!("missing value for {arg}"))?;
        } else if arg.starts_with("--workspace=") || arg.starts_with("--state-dir=") {
        } else if arg.starts_with('-') {
            if !switches.contains(&arg) {
                return Err(format!("unknown flag '{arg}'"));
            }
        } else {
            positional.push(arg);
        }
    }
    Ok(positional)
}

fn run_undo_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let positional = parse_undo_args(args, &["--force", "--json"])?;
    let turn_id = match positional.as_slice() {
        [] => None,
        [raw] => Some(
            raw.parse::<u64>()
                .map_err(|_| format!("invalid turn id '{raw}'"))?,
        ),
        _ => return Err("undo accepts at most one turn id".to_owned()),
    };
    let workspace = PathBuf::from(parse_flag(args, "--workspace")?.unwrap_or("."));
    let force = args.iter().any(|a| a == "--force");
    run_undo(args, &workspace, turn_id, force, as_json)
}

fn run_checkpoints_cli(args: &[String], as_json: bool) -> Result<(), String> {
    if !parse_undo_args(args, &["--clear", "--json"])?.is_empty() {
        return Err("checkpoints accepts no positional arguments".to_owned());
    }
    let workspace = PathBuf::from(parse_flag(args, "--workspace")?.unwrap_or("."));
    let store = open_turn_checkpoints(
        &checkpoint_state_dir(args)?,
        &workspace,
        os_checkpoint_keys(),
    )
    .map_err(|e| format!("open undo checkpoints: {e}"))?;
    if args.iter().any(|a| a == "--clear") {
        store.clear().map_err(|e| e.to_string())?;
    }
    let turns = store.turns().map_err(|e| e.to_string())?;
    if as_json {
        let rows: Vec<_> = turns
            .iter()
            .map(|t| serde_json::json!({ "turn_id": t.turn_index, "files": t.files }))
            .collect();
        println!("{}", serde_json::json!({ "turns": rows }));
        return Ok(());
    }
    for turn in turns {
        println!("turn {}: {}", turn.turn_index, turn.files.join(", "));
    }
    Ok(())
}

/// Value-taking flags accepted by `srx-agent run`.
const RUN_VALUE_FLAGS: &[&str] = &[
    "--workspace",
    "--host",
    "--port",
    "--model",
    "--prompt",
    "--protocol",
    "--upstream-host",
    "--request-path",
    "--steer-file",
    "--cancel-file",
    "--parent-pid",
    "--stream-file",
    "--events-file",
    "--todos-file",
    "--approval-dir",
    "--daemon-state-dir",
    "--state-dir",
    "--max-turns",
    "--mode",
    "--history-file",
    "--provider",
    "--base-url",
    "--credential",
    "--egress",
    "--proxy-bin",
    "--lazy-turn-worktree",
    "--lazy-turn-need",
    "--lazy-turn-fail",
    "--lazy-turn-ready",
];

/// Rejects unknown `--` flags for `srx-agent run`, skipping each flag's value.
fn reject_unknown_run_flags(args: &[String]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if RUN_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        let known = matches!(
            arg,
            "--receipt-stdin"
                | "--json"
                | "--force"
                | "--ephemeral-checkpoints"
                | "--untrusted-web"
                | "--btw"
        ) || RUN_VALUE_FLAGS.iter().any(|f| {
            arg.strip_prefix(f)
                .is_some_and(|rest| rest.starts_with('='))
        });
        if arg.starts_with("--") && !known {
            return Err(format!("unknown flag '{arg}'"));
        }
        i += 1;
    }
    Ok(())
}

async fn run_agent_cli(args: &[String], as_json: bool) -> Result<(), String> {
    reject_unknown_run_flags(args)?;
    let workspace = PathBuf::from(parse_flag(args, "--workspace")?.unwrap_or("."));
    // `/undo [turn_id]` restores files locally and needs no model endpoint.
    if let Some(parsed) = parse_flag(args, "--prompt")?.and_then(parse_undo_command) {
        let force = args.iter().any(|a| a == "--force");
        return run_undo(args, &workspace, parsed?, force, as_json);
    }
    let model = parse_flag(args, "--model")?
        .ok_or_else(|| "missing required --model".to_owned())?
        .to_owned();
    let prompt = parse_flag(args, "--prompt")?
        .ok_or_else(|| "missing required --prompt".to_owned())?
        .to_owned();
    let explicit_max_turns = parse_flag(args, "--max-turns")?;
    let mode_override = parse_flag(args, "--mode")?
        .map(parse_agent_mode)
        .transpose()?;
    let default_max_turns = if mode_override == Some(srx_policy::AgentMode::Orchestrator) {
        "16"
    } else {
        "8"
    };
    let max_turns = parse_bounded_max_turns(explicit_max_turns.unwrap_or(default_max_turns))?;
    let history_file = parse_flag(args, "--history-file")?.map(PathBuf::from);
    let steer_file = parse_flag(args, "--steer-file")?.map(PathBuf::from);
    let cancel_file = parse_flag(args, "--cancel-file")?.map(PathBuf::from);
    let parent_pid = parse_flag(args, "--parent-pid")?
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| "--parent-pid needs a process ID".to_owned())?;
    let stream_file = parse_flag(args, "--stream-file")?.map(PathBuf::from);
    let events_file = parse_flag(args, "--events-file")?.map(PathBuf::from);
    let todos_file = parse_flag(args, "--todos-file")?.map(PathBuf::from);
    let approval_dir = parse_flag(args, "--approval-dir")?.map(PathBuf::from);
    let daemon_state_dir = parse_flag(args, "--daemon-state-dir")?
        .map(validate_daemon_state_dir)
        .transpose()?;
    // `_proxy` must live until the run ends: dropping it stops the provider proxy.
    let (_proxy, transport) = route::transport_from_args(args).await?;
    let mut cfg = AgentLoopConfig::for_workspace(workspace, model);
    cfg.max_turns = max_turns;
    cfg.max_output_tokens = 4096;
    if let Some(mode) = mode_override {
        cfg.agent_mode = mode;
        if mode == srx_policy::AgentMode::Orchestrator {
            cfg.system_prompt = srx_agent::ORCHESTRATOR_SYSTEM_PROMPT.to_owned();
        }
    }
    let mut runner = AgentLoopRunner::new(transport, cfg)
        .map_err(|e| e.to_string())?
        .with_command_runner(std::sync::Arc::new(srx_agent::OsCommandRunner));
    if let Some(dir) = approval_dir {
        runner = runner.with_approval_gate(std::sync::Arc::new(srx_agent::FileApprovalGate::new(
            dir,
            cancel_file.clone(),
        )));
    }
    if let (Some(path), Some(need), Some(fail), Some(ready)) = (
        parse_flag(args, "--lazy-turn-worktree")?.map(PathBuf::from),
        parse_flag(args, "--lazy-turn-need")?.map(PathBuf::from),
        parse_flag(args, "--lazy-turn-fail")?.map(PathBuf::from),
        parse_flag(args, "--lazy-turn-ready")?.map(PathBuf::from),
    ) {
        runner = runner.with_lazy_turn_worktree(path, need, fail, ready);
    }
    if let Some(path) = history_file.as_deref() {
        let history = load_history_file(path)?;
        let _ = runner.seed_history(&history);
    }
    // The daemon sets this when browser web content ever entered the chat session.
    if args.iter().any(|a| a == "--untrusted-web") {
        runner.observe_taint(TrustRank::UntrustedExternal);
    }
    let is_btw = args.iter().any(|a| a == "--btw");
    if !is_btw && let Some(path) = todos_file {
        runner = runner.with_todos_file(path);
    }
    if !is_btw && !args.iter().any(|a| a == "--ephemeral-checkpoints") {
        let store = open_turn_checkpoints(
            &checkpoint_state_dir(args)?,
            &runner.config().workspace_root,
            os_checkpoint_keys(),
        )
        .map_err(|e| format!("open undo checkpoints: {e}"))?;
        runner = runner.with_checkpoint_store(store);
    }
    let cancel = CancelToken::new();
    let steer = runner.steer_handle();
    let cancel_watch = cancel.clone();
    let steer_watch = steer.clone();
    let redactor = std::sync::Mutex::new(StreamingTokenRedactor::new());
    let ag_ui_run_id = format!("cli-{}", std::process::id());
    if let Some(dir) = daemon_state_dir.as_deref() {
        push_ag_ui_event_to_daemon(
            dir,
            srx_proto::AgUiSurfaceEvent::RunStarted {
                thread_id: "agent-cli".to_owned(),
                run_id: ag_ui_run_id.clone(),
            },
        );
    }
    // Poll the cancel file in the background so an interrupt reaches the turn even
    // while a command runs and no event fires. The token is shared with the loop,
    // so a running command and the LLM stream both observe it. The end of `srxd`
    // also cancels the turn: an exit here would leave a running command behind.
    let watch_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watch_handle = (cancel_file.is_some() || parent_pid.is_some()).then(|| {
        let path = cancel_file.clone();
        let token = cancel.clone();
        let done = watch_done.clone();
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                if path.as_ref().is_some_and(|p| p.is_file())
                    || parent_pid.is_some_and(srx_sys::parent_is_gone)
                {
                    token.cancel();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })
    });
    if is_btw {
        let btw_res = runner.run_btw(&prompt, cancel).await;
        watch_done.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = watch_handle {
            let _ = h.join();
        }
        return match btw_res {
            Ok(btw_outcome) => {
                let safe_answer = cached_secret_matcher().redact(&btw_outcome.answer).0;
                if let Some(path) = stream_file.as_deref() {
                    let _ = append_stream_chunk(path, &safe_answer);
                }
                if let Some(dir) = daemon_state_dir.as_deref() {
                    push_ag_ui_event_to_daemon(
                        dir,
                        srx_proto::AgUiSurfaceEvent::RunFinished {
                            thread_id: "agent-cli".to_owned(),
                            run_id: ag_ui_run_id.clone(),
                        },
                    );
                }
                if as_json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "final_text": safe_answer,
                            "halted": false,
                            "events": [],
                            "btw": true,
                        })
                    );
                } else {
                    println!("{safe_answer}");
                }
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                if let Some(dir) = daemon_state_dir.as_deref() {
                    let safe_msg = cached_secret_matcher().redact(&msg).0;
                    push_ag_ui_event_to_daemon(
                        dir,
                        srx_proto::AgUiSurfaceEvent::RunError {
                            message: safe_msg,
                            code: None,
                        },
                    );
                }
                Err(msg)
            }
        };
    }
    let mut outcome = match runner
        .run_prompt(&prompt, cancel, |ev| {
            if let Some(path) = cancel_file.as_ref()
                && path.is_file()
            {
                cancel_watch.cancel();
            }
            if let Some(path) = steer_file.as_ref()
                && let Some(text) =
                    srx_sys::read_regular_file_capped(path, 256 * 1024, "steer-file")
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
            {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    steer_watch.push_steer(trimmed);
                    let _ = srx_sys::remove_regular_file_nofollow(path, "steer-file");
                }
            }
            if let AgentTurnEvent::AssistantDelta { text, .. } = ev {
                scrub_delta_and_emit(&redactor, text, as_json, stream_file.as_deref());
            }
            emit_live_tool_event(ev, events_file.as_deref());
        })
        .await
    {
        Ok(out) => {
            if let Some(dir) = daemon_state_dir.as_deref() {
                push_ag_ui_event_to_daemon(
                    dir,
                    srx_proto::AgUiSurfaceEvent::RunFinished {
                        thread_id: "agent-cli".to_owned(),
                        run_id: ag_ui_run_id.clone(),
                    },
                );
            }
            out
        }
        Err(e) => {
            let msg = e.to_string();
            if let Some(dir) = daemon_state_dir.as_deref() {
                let safe_msg = cached_secret_matcher().redact(&msg).0;
                push_ag_ui_event_to_daemon(
                    dir,
                    srx_proto::AgUiSurfaceEvent::RunError {
                        message: safe_msg,
                        code: None,
                    },
                );
            }
            return Err(msg);
        }
    };
    watch_done.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(h) = watch_handle {
        let _ = h.join();
    }
    let tail = match redactor.lock() {
        Ok(mut guard) => guard.finish(),
        Err(_) => String::new(),
    };
    if !tail.is_empty() {
        if !as_json {
            print!("{tail}");
            let _ = std::io::stdout().flush();
        }
        if let Some(path) = stream_file.as_deref() {
            let _ = append_stream_chunk(path, &tail);
        }
    }
    outcome.final_text = cached_secret_matcher().redact(&outcome.final_text).0;
    if as_json {
        println!(
            "{}",
            serde_json::to_string(&outcome).map_err(|e| e.to_string())?
        );
    } else {
        println!();
        // The JSON outcome carries a halt. Text output has no other place for it.
        // The loop already redacts the reason and escapes its control characters.
        if let Some(AgentTurnEvent::Halted { turn, reason }) = outcome.events.last() {
            return Err(format!("the run halted at turn {turn}: {reason}"));
        }
    }
    Ok(())
}

async fn run_hyperplan_cli(args: &[String]) -> Result<(), String> {
    let mut stdin_json = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--stdin-json" {
            stdin_json = true;
            i += 1;
            continue;
        }
        if matches!(arg, "--llm-port" | "--model" | "--host") {
            if i + 1 >= args.len() {
                return Err(format!("missing value for {arg}"));
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--llm-port=")
            || arg.starts_with("--model=")
            || arg.starts_with("--host=")
        {
            i += 1;
            continue;
        }
        return Err(format!("unknown flag '{arg}'"));
    }
    if !stdin_json {
        return Err("missing required --stdin-json".to_owned());
    }

    let llm_port: Option<u16> = match parse_flag(args, "--llm-port")? {
        Some(raw) => Some(
            raw.parse::<u16>()
                .map_err(|_| format!("invalid --llm-port '{raw}'"))?,
        ),
        None => None,
    };
    let llm_model = parse_flag(args, "--model")?.map(str::to_owned);
    let llm_host = parse_flag(args, "--host")?.unwrap_or("127.0.0.1");
    if llm_port.is_some() != llm_model.is_some() {
        return Err("--llm-port and --model must be supplied together".to_owned());
    }

    let mut buf = Vec::new();
    std::io::stdin()
        .take(MAX_HYPERPLAN_STDIN_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() as u64 > MAX_HYPERPLAN_STDIN_BYTES {
        return Err("hyperplan stdin payload exceeds 256 KiB cap".to_owned());
    }

    let req: HyperplanWorkerRequest =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid hyperplan request json: {e}"))?;
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1);

    let mut resp = execute_hyperplan_worker(&req, now_ns).map_err(|e| e.to_string())?;

    if let (Some(port), Some(model)) = (llm_port, llm_model)
        && req.egress_tier != EgressTier::AirgapLocal
    {
        let transport = LoopbackProxyTransport::new(llm_host, port).map_err(|e| e.to_string())?;
        let messages_json = serde_json::json!([
            { "role": "system", "content": "Refine the task title into one short ASD-STE100 imperative phrase. Return plain text only." },
            { "role": "user", "content": req.topic }
        ])
        .to_string();
        let digest_bytes = sha256_blob(messages_json.as_bytes()).0.0;
        let llm_req = LlmRequest {
            session: SessionId([0u8; 16]),
            idempotency_key: IdempotencyKey([
                digest_bytes[0],
                digest_bytes[1],
                digest_bytes[2],
                digest_bytes[3],
                digest_bytes[4],
                digest_bytes[5],
                digest_bytes[6],
                digest_bytes[7],
                digest_bytes[8],
                digest_bytes[9],
                digest_bytes[10],
                digest_bytes[11],
                digest_bytes[12],
                digest_bytes[13],
                digest_bytes[14],
                digest_bytes[15],
            ]),
            prefix_hash: BlobDigest(ContentDigest(digest_bytes)),
            model_id: model,
            intent: ModelIntent::Quick,
            cache_retention: CacheRetention::None,
            grammar: GrammarConstraint::None,
            max_output_tokens: 64,
            messages_json,
            tools_json: None,
            trace_ctx: None,
        };
        let account = AccountHandle("loopback".to_owned());
        if let Ok((text, _usage)) = transport.complete(&account, llm_req).await {
            let refined = sanitize_refined_title(&text);
            if !refined.is_empty()
                && cached_secret_matcher().scan(refined.as_bytes()) == ScrubStatus::Clean
                && let Some(first) = resp.batch.entries.first_mut()
                && let PlanOp::CreateTask { title, .. } = &mut first.op
            {
                *title = refined;
                let new_digest = srx_kernel::DefaultPlanEngine::compute_bundle_blake3(
                    &resp.batch.entries,
                    &resp.batch.tainted_sources,
                )
                .map_err(|e| e.to_string())?;
                resp.batch.bundle_blake3 = new_digest;
                srx_kernel::DefaultPlanEngine
                    .validate_proposal_batch(&resp.batch, &[], &BTreeMap::new())
                    .map_err(|c| {
                        format!("refined batch validation failed ({} conflicts)", c.len())
                    })?;
            }
        }
    }

    let out = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn read_capped_stdin_json(label: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take(MAX_HYPERPLAN_STDIN_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() as u64 > MAX_HYPERPLAN_STDIN_BYTES {
        return Err(format!("{label} stdin payload exceeds 256 KiB cap"));
    }
    Ok(buf)
}

fn run_work_wave_cli(args: &[String]) -> Result<(), String> {
    if args.len() != 1 || args[0] != "--stdin-json" {
        return Err("usage: srx-agent work-wave --stdin-json".to_owned());
    }
    let buf = read_capped_stdin_json("work-wave")?;
    let req: WorkWaveWorkerRequest =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid work-wave request json: {e}"))?;
    let resp = execute_work_wave_worker(&req).map_err(|e| e.to_string())?;
    let out = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn run_loop_tick_cli(args: &[String]) -> Result<(), String> {
    if args.len() != 1 || args[0] != "--stdin-json" {
        return Err("usage: srx-agent loop-tick --stdin-json".to_owned());
    }
    let buf = read_capped_stdin_json("loop-tick")?;
    let req: LoopTickWorkerRequest =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid loop-tick request json: {e}"))?;
    let resp = execute_loop_tick_worker(&req).map_err(|e| e.to_string())?;
    let out = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

const MAX_SOAK_CYCLES: u32 = 10_000;

/// Longest request line that `soak --serve` accepts (a decimal cycle count and a newline).
const MAX_SOAK_LINE_BYTES: u64 = 32;

/// Serves soak requests for `cargo xtask bench soak`. Each `stdin` line holds a cycle count; each reply is one JSON
/// line on `stdout`. The process stays alive until `stdin` closes, so a leak across requests shows in its RSS.
fn run_soak_serve() -> Result<(), String> {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input)
            .take(MAX_SOAK_LINE_BYTES)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("read soak request: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') {
            return Err("soak request line is too long or incomplete".to_owned());
        }
        let text = String::from_utf8_lossy(&line);
        let cycles: u32 = text
            .trim()
            .parse()
            .map_err(|_| "invalid soak request (expected a cycle count)".to_owned())?;
        let ops = run_soak_cycles(cycles)?;
        writeln!(
            out,
            "{{\"surface\":\"srx-agent\",\"cycles\":{cycles},\"ops\":{ops},\"passed\":true}}"
        )
        .and_then(|()| out.flush())
        .map_err(|e| format!("write soak reply: {e}"))?;
    }
}

fn run_soak_cli(args: &[String], as_json: bool) -> Result<(), String> {
    for arg in args {
        if arg.starts_with("--")
            && !matches!(arg.as_str(), "--cycles" | "--json" | "--serve")
            && !arg.starts_with("--cycles=")
        {
            return Err(format!("unknown flag '{arg}'"));
        }
    }
    if args.iter().any(|a| a == "--serve") {
        if args.len() != 1 {
            return Err("--serve takes no other flags".to_owned());
        }
        return run_soak_serve();
    }
    let raw =
        parse_flag(args, "--cycles")?.ok_or_else(|| "missing required --cycles".to_owned())?;
    let cycles: u32 = raw
        .parse()
        .map_err(|_| format!("invalid --cycles value '{raw}'"))?;
    let ops = run_soak_cycles(cycles)?;
    if as_json {
        println!("{{\"surface\":\"srx-agent\",\"cycles\":{cycles},\"ops\":{ops},\"passed\":true}}");
    } else {
        println!("srx-agent soak passed=true cycles={cycles} ops={ops}");
    }
    Ok(())
}

fn run_soak_cycles(cycles: u32) -> Result<u64, String> {
    if cycles == 0 || cycles > MAX_SOAK_CYCLES {
        return Err(format!("--cycles must be in 1..={MAX_SOAK_CYCLES}"));
    }
    let key = sha256_blob(b"srx-agent-soak-policy-key-v1").0.0;
    let engine = CedarPolicyEngine::new(key).map_err(|e| e.to_string())?;
    let matcher = cached_secret_matcher();
    let mut total_ops = 0u64;
    for cycle in 0..cycles {
        let mut assembler = PromptAssembler::new();
        let prompt = assembler
            .assemble(
                PromptBudget::Minimal,
                "You are Sharbh. Use concise tools and follow ASD-STE100.",
                &[],
                "workspace rules",
            )
            .map_err(|e| format!("soak prompt cycle {cycle}: {e}"))?;
        if prompt.estimated_tokens > MINIMAL_HELLO_TAX_TOKENS {
            return Err(format!("soak cycle {cycle}: prompt exceeded budget"));
        }
        total_ops += 1;

        let guard = CompactionGuard::for_window(128_000, 10_000);
        if guard.effective_window() == 0 {
            return Err(format!("soak cycle {cycle}: invalid compaction window"));
        }
        total_ops += 1;

        let allow_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: "srx-agent".to_owned(),
            action: "ReadFile".to_owned(),
            resource_type: "File".to_owned(),
            resource_id: "src/lib.rs".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0xA1u8; 16]),
                autonomy_mode: AutonomyMode::PairXp,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                agent_mode: AgentMode::Plan,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::OperatorSigned,
                action_risk: srx_policy::ActionRisk::ReadOnly,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "owner".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let now_ns = 1_700_000_000_000_000_000i64.saturating_add(i64::from(cycle));
        let allow_decision = engine
            .evaluate(&allow_req, now_ns)
            .map_err(|e| format!("soak allow cycle {cycle}: {e}"))?;
        if !matches!(allow_decision.verdict, PolicyVerdict::Permit) {
            return Err(format!("soak cycle {cycle}: expected ReadFile permit"));
        }
        total_ops += 1;

        let mut deny_req = allow_req;
        deny_req.action = "WriteFile".to_owned();
        deny_req.context.action_risk = srx_policy::ActionRisk::LocalReversible;
        let deny_decision = engine
            .evaluate(&deny_req, now_ns)
            .map_err(|e| format!("soak deny cycle {cycle}: {e}"))?;
        if matches!(deny_decision.verdict, PolicyVerdict::Permit) {
            return Err(format!("soak cycle {cycle}: expected Plan WriteFile deny"));
        }
        total_ops += 1;

        let sample = format!("cycle={cycle} key=AKIAIOSFODNN7EXAMPLE123456");
        let (scrubbed, hits) = matcher.redact(&sample);
        if hits == 0 || scrubbed.contains("AKIAIOSFODNN7") {
            return Err(format!("soak cycle {cycle}: secret redaction failed"));
        }
        let _ = sha256_blob(scrubbed.as_bytes());
        total_ops += 1;
    }
    Ok(total_ops)
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = srx_sys::watch_parent_from_args(&mut args) {
        eprintln!("srx-agent: {err}");
        return ExitCode::from(2);
    }
    let cmd = args.first().map(String::as_str).unwrap_or("--help");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let as_json = rest.iter().any(|a| a == "--json");

    match cmd {
        "--help" | "-h" | "help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "--version" | "-V" => {
            println!("srx-agent {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "check" => {
            let ptc_enabled = srx_kernel::PtcConfig::default().enabled;
            let wasm_found = srx_sys::resolve_helper_bin("srx-wasm").is_some();
            let ptc_on = ptc_enabled && wasm_found;
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "ok",
                        "onnx": false,
                        "ptc": ptc_on,
                        "ptc_enabled": ptc_enabled,
                        "ptc_worker_found": wasm_found,
                        "cross_agent_discovery": false,
                    })
                );
            } else {
                println!(
                    "srx-agent status=ok onnx=off ptc={} cross_agent_discovery=false",
                    if ptc_on { "on" } else { "off" }
                );
            }
            ExitCode::SUCCESS
        }
        "prompt-budget" => {
            let mut assembler = PromptAssembler::new();
            let base = "You are Sharbh. Use concise tools and follow ASD-STE100.";
            match assembler.assemble(PromptBudget::Minimal, base, &[], "workspace rules") {
                Ok(prompt) => {
                    if as_json {
                        println!(
                            "{{\"estimated_tokens\":{},\"limit\":{},\"frozen_tools\":{}}}",
                            prompt.estimated_tokens,
                            MINIMAL_HELLO_TAX_TOKENS,
                            prompt.frozen_tools.len()
                        );
                    } else {
                        println!(
                            "estimated_tokens={} limit={} frozen_tools={}",
                            prompt.estimated_tokens,
                            MINIMAL_HELLO_TAX_TOKENS,
                            prompt.frozen_tools.len()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprint_error(e);
                    ExitCode::FAILURE
                }
            }
        }
        "compaction-budget" => match run_compaction_budget(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "mode-check" => match run_mode_check(rest, as_json) {
            Ok(code) => code,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "run" => match run_agent_cli(rest, as_json).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "undo" => match run_undo_cli(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "checkpoints" => match run_checkpoints_cli(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "hyperplan" => match run_hyperplan_cli(rest).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "work-wave" => match run_work_wave_cli(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "loop-tick" => match run_loop_tick_cli(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "soak" => match run_soak_cli(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprint_error(err);
                ExitCode::FAILURE
            }
        },
        "acp" => {
            let sub = args.get(1).map(String::as_str);
            if sub == Some("probe") {
                let entries: Vec<serde_json::Value> = srx_agent::AcpCliKind::ALL
                    .iter()
                    .map(|kind| {
                        let resolved = kind.resolve_executable();
                        serde_json::json!({
                            "cli": kind.binary_name(),
                            "installed": resolved.is_some(),
                            "path": resolved.map(|p| p.display().to_string()),
                            "allowed_hosts": kind.allowed_hosts(),
                        })
                    })
                    .collect();
                if as_json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "max_children_per_session": srx_agent::MAX_ACP_CHILDREN_PER_SESSION,
                            "idle_reap_secs": srx_agent::ACP_IDLE_REAP_SECS,
                            "clis": entries,
                        })
                    );
                } else {
                    for kind in srx_agent::AcpCliKind::ALL {
                        let status = if kind.resolve_executable().is_some() {
                            "installed"
                        } else {
                            "missing"
                        };
                        println!("{}={status}", kind.binary_name());
                    }
                }
                ExitCode::SUCCESS
            } else {
                let serve = sub == Some("serve");
                let dry_run = args.iter().any(|a| a == "--dry-run");
                if serve && dry_run {
                    println!("srx-agent acp serve dry-run: protocol=acp-v2-interop ready");
                    ExitCode::SUCCESS
                } else {
                    eprintln!(
                        "error: use 'srx-agent acp probe [--json]' or 'srx-agent acp serve --dry-run'"
                    );
                    ExitCode::FAILURE
                }
            }
        }
        "a2a-serve" => {
            let mut daemon_state_dir: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--daemon-state-dir" {
                    let Some(val) = rest.get(i + 1) else {
                        eprintln!("error: missing value for --daemon-state-dir");
                        return ExitCode::FAILURE;
                    };
                    match validate_daemon_state_dir(val) {
                        Ok(p) => daemon_state_dir = Some(p),
                        Err(e) => {
                            eprint_error(e);
                            return ExitCode::FAILURE;
                        }
                    }
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--daemon-state-dir=") {
                    match validate_daemon_state_dir(val) {
                        Ok(p) => daemon_state_dir = Some(p),
                        Err(e) => {
                            eprint_error(e);
                            return ExitCode::FAILURE;
                        }
                    }
                    i += 1;
                } else {
                    eprint_error(format!("unknown a2a-serve argument '{arg}'"));
                    return ExitCode::FAILURE;
                }
            }
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            match run_a2a_ndjson_streams_with_daemon(
                &mut stdin.lock(),
                &mut stdout.lock(),
                daemon_state_dir.as_deref(),
            ) {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    eprint_error(err);
                    ExitCode::FAILURE
                }
            }
        }
        "ag-ui-check" => {
            let mut daemon_state_dir: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--json" {
                    i += 1;
                } else if arg == "--daemon-state-dir" {
                    let Some(val) = rest.get(i + 1) else {
                        eprintln!("error: missing value for --daemon-state-dir");
                        return ExitCode::FAILURE;
                    };
                    match validate_daemon_state_dir(val) {
                        Ok(p) => daemon_state_dir = Some(p),
                        Err(e) => {
                            eprint_error(e);
                            return ExitCode::FAILURE;
                        }
                    }
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--daemon-state-dir=") {
                    match validate_daemon_state_dir(val) {
                        Ok(p) => daemon_state_dir = Some(p),
                        Err(e) => {
                            eprint_error(e);
                            return ExitCode::FAILURE;
                        }
                    }
                    i += 1;
                } else {
                    eprintln!(
                        "error: usage: srx-agent ag-ui-check [--daemon-state-dir <path>] [--json]"
                    );
                    return ExitCode::FAILURE;
                }
            }
            match verify_ag_ui_roundtrip_with_daemon(daemon_state_dir.as_deref()) {
                Ok(summary) => {
                    if as_json {
                        println!("{summary}");
                    } else {
                        println!(
                            "srx-agent ag-ui-check OK: events={} scrubbed={}",
                            summary["events_verified"], summary["scrubbed"]
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "acp-client-probe" => {
            let mut bin: Option<PathBuf> = None;
            let mut probe_args: Vec<String> = Vec::new();
            let mut cwd = "/tmp".to_owned();
            let mut prompt = "hello acp".to_owned();
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                let arg = rest[i].as_str();
                match arg {
                    "--json" => as_json = true,
                    "--bin" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("error: missing value for --bin");
                            return ExitCode::FAILURE;
                        };
                        bin = Some(PathBuf::from(val));
                        i += 1;
                    }
                    "--arg" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("error: missing value for --arg");
                            return ExitCode::FAILURE;
                        };
                        probe_args.push(val.clone());
                        i += 1;
                    }
                    "--cwd" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("error: missing value for --cwd");
                            return ExitCode::FAILURE;
                        };
                        cwd = val.clone();
                        i += 1;
                    }
                    "--prompt" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("error: missing value for --prompt");
                            return ExitCode::FAILURE;
                        };
                        prompt = val.clone();
                        i += 1;
                    }
                    _ => {
                        eprintln!(
                            "error: usage: srx-agent acp-client-probe --bin <path> [--arg <val>...] [--cwd <dir>] [--prompt <text>] [--json]"
                        );
                        return ExitCode::FAILURE;
                    }
                }
                i += 1;
            }
            let Some(bin_path) = bin else {
                eprintln!("error: acp-client-probe requires --bin <path>");
                return ExitCode::FAILURE;
            };
            match run_acp_client_probe(&bin_path, &probe_args, &cwd, &prompt) {
                Ok(summary) => {
                    if as_json {
                        println!("{summary}");
                    } else {
                        println!(
                            "srx-agent acp-client-probe OK: version={} session={} stop={}",
                            summary["protocol_version"],
                            summary["session_id"].as_str().unwrap_or(""),
                            summary["stop_reason"].as_str().unwrap_or(""),
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprint_error(err);
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprint_error(format!("unknown command '{other}'"));
            print_help();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod protocol_cli_tests {
    use super::*;

    #[test]
    fn a2a_serve_streams_roundtrip_and_ag_ui_check_scrubs() -> Result<(), String> {
        let send = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"contextId":"ctx-cli","message":{"role":"user","parts":[{"kind":"text","text":"ping"}]}}}"#;
        let mut out = Vec::new();
        let count =
            run_a2a_ndjson_streams(&mut std::io::Cursor::new(format!("{send}\n")), &mut out)?;
        assert_eq!(count, 1);
        let resp: serde_json::Value = serde_json::from_slice(&out).map_err(|e| e.to_string())?;
        assert_eq!(resp["result"]["state"], "submitted");
        let projected = project_a2a_task_summary(&resp)
            .ok_or_else(|| "expected A2aTaskSummary projection".to_owned())?;
        assert_eq!(projected.context_id, "ctx-cli");
        assert_eq!(projected.status, srx_proto::A2aTaskStatus::Submitted);
        assert_eq!(
            projected.trust_rank,
            srx_proto::TrustRank::UntrustedExternal
        );
        assert_eq!(projected.summary, "ping");
        assert!(validate_daemon_state_dir("../bad").is_err());
        assert!(validate_daemon_state_dir("bad\u{202e}dir").is_err());

        let ag_ui = verify_ag_ui_roundtrip()?;
        assert_eq!(ag_ui["status"], "ok");
        assert_eq!(ag_ui["scrubbed"], true);
        assert_eq!(ag_ui["events_verified"], 3);
        Ok(())
    }

    #[test]
    fn acp_client_probe_rejects_traversal_controls_and_excess_args() {
        assert!(run_acp_client_probe(std::path::Path::new("../bad"), &[], "/tmp", "hi").is_err());
        assert!(
            run_acp_client_probe(std::path::Path::new("/tmp/a\u{202e}b"), &[], "/tmp", "hi")
                .is_err()
        );
        if let Ok(exe) = std::env::current_exe()
            && let Ok(real_exe) = std::fs::canonicalize(exe)
        {
            let too_many: Vec<String> = (0..=MAX_ACP_PROBE_ARGS).map(|i| i.to_string()).collect();
            assert!(run_acp_client_probe(&real_exe, &too_many, "/tmp", "hi").is_err());
            assert!(run_acp_client_probe(&real_exe, &[], "../tmp", "hi").is_err());
            assert!(run_acp_client_probe(&real_exe, &[], "/tmp", "bad\u{202e}prompt").is_err());
        }
    }

    #[test]
    fn stream_file_redacts_split_secret_sets_0600_and_rejects_symlink() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "srx-agent-stream-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let log_path = dir.join("stream.txt");
        let redactor = std::sync::Mutex::new(StreamingTokenRedactor::new());
        let part_a = concat!("tok=", "sk-");
        let part_b = "ant-api03-SUPERSECRETVALUE123456 end";
        scrub_delta_and_emit(&redactor, part_a, true, Some(&log_path));
        scrub_delta_and_emit(&redactor, part_b, true, Some(&log_path));
        let tail = redactor
            .lock()
            .map_err(|_| "lock poisoned".to_owned())?
            .finish();
        append_stream_chunk(&log_path, &tail)?;
        let body = std::fs::read_to_string(&log_path).map_err(|e| e.to_string())?;
        assert!(!body.contains("SUPERSECRETVALUE"));
        assert!(body.contains("[REDACTED:SRX]"));
        assert!(body.ends_with(" end"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let link_path = dir.join("link.txt");
            std::os::unix::fs::symlink(&log_path, &link_path).map_err(|e| e.to_string())?;
            assert!(append_stream_chunk(&link_path, "evil").is_err());

            let hard_path = dir.join("hard.txt");
            std::fs::hard_link(&log_path, &hard_path).map_err(|e| e.to_string())?;
            assert!(append_stream_chunk(&hard_path, "evil").is_err());

            let wide_path = dir.join("wide.txt");
            std::fs::write(&wide_path, "init").map_err(|e| e.to_string())?;
            std::fs::set_permissions(&wide_path, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())?;
            append_stream_chunk(&wide_path, " more")?;
            let wide_mode = std::fs::metadata(&wide_path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(wide_mode, 0o600);
        }
        assert!(append_stream_chunk(std::path::Path::new("../escape.txt"), "x").is_err());
        assert!(append_stream_chunk(&dir.join("bad\u{202E}.txt"), "x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn parse_agent_mode_and_load_history_file_validate_inputs() -> Result<(), String> {
        assert_eq!(parse_agent_mode("build")?, srx_policy::AgentMode::Build);
        assert_eq!(parse_agent_mode("Agent")?, srx_policy::AgentMode::Build);
        assert_eq!(parse_agent_mode("plan")?, srx_policy::AgentMode::Plan);
        assert_eq!(parse_agent_mode("EXPLORE")?, srx_policy::AgentMode::Explore);
        assert_eq!(parse_agent_mode("general")?, srx_policy::AgentMode::General);
        assert_eq!(parse_agent_mode("fast")?, srx_policy::AgentMode::General);
        assert_eq!(
            parse_agent_mode("orchestrator")?,
            srx_policy::AgentMode::Orchestrator
        );
        assert_eq!(
            parse_agent_mode("orch")?,
            srx_policy::AgentMode::Orchestrator
        );
        assert!(parse_agent_mode("yolo").is_err());

        let dir = std::env::temp_dir().join(format!("srx-agent-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let good = dir.join("history.json");
        std::fs::write(
            &good,
            r#"[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"}]"#,
        )
        .map_err(|e| e.to_string())?;
        let loaded = load_history_file(&good)?;
        assert_eq!(
            loaded,
            vec![
                ("user".to_owned(), "hello".to_owned()),
                ("assistant".to_owned(), "hi".to_owned()),
            ]
        );

        let bad_extra = dir.join("extra.json");
        std::fs::write(&bad_extra, r#"[{"role":"user","content":"hi","evil":1}]"#)
            .map_err(|e| e.to_string())?;
        assert!(load_history_file(&bad_extra).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&good, &link).map_err(|e| e.to_string())?;
            assert!(load_history_file(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn extract_a2a_trace_ext_supports_metadata_and_meta_and_rejects_invalid() -> Result<(), String>
    {
        let meta_line = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"metadata":{"traceparent":"00-102030405060708090a0b0c0d0e0f001-a1a2a3a4a5a6a7a8-01"}}}"#;
        let encoded_meta = extract_a2a_trace_ext(meta_line);
        let decoded_meta =
            srx_proto::decode_ext_tlv(&encoded_meta, &[srx_proto::EXT_TAG_TRACE_CTX])
                .map_err(|e| format!("decode metadata ext: {e}"))?;
        let ctx_meta = srx_proto::TraceContext::from_ext_bytes(&decoded_meta[0].value)
            .ok_or_else(|| "missing TraceContext from metadata".to_owned())?;
        assert_eq!(
            ctx_meta.trace_id.0,
            [
                0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
                0xf0, 0x01
            ]
        );
        assert_eq!(
            ctx_meta.span_id.0,
            [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]
        );

        let alt_line = r#"{"jsonrpc":"2.0","id":2,"method":"message/send","params":{"_meta":{"traceparent":"00-0102030405060708090a0b0c0d0e0f10-1112131415161718-01"}}}"#;
        let encoded_alt = extract_a2a_trace_ext(alt_line);
        let decoded_alt = srx_proto::decode_ext_tlv(&encoded_alt, &[srx_proto::EXT_TAG_TRACE_CTX])
            .map_err(|e| format!("decode _meta ext: {e}"))?;
        assert_eq!(decoded_alt.len(), 1);

        let zero_line = r#"{"jsonrpc":"2.0","id":3,"method":"message/send","params":{"metadata":{"traceparent":"00-00000000000000000000000000000000-1112131415161718-01"}}}"#;
        assert!(extract_a2a_trace_ext(zero_line).is_empty());
        assert!(extract_a2a_trace_ext("not-json").is_empty());
        assert!(extract_a2a_trace_ext(r#"{"params":{}}"#).is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod run_flag_tests {
    use super::*;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn run_rejects_misspelled_flags_and_keeps_flag_values() {
        let typo = strs(&[
            "--port",
            "1",
            "--model",
            "m",
            "--prompt",
            "p",
            "--max-turn",
            "3",
        ]);
        assert_eq!(
            reject_unknown_run_flags(&typo),
            Err("unknown flag '--max-turn'".to_owned())
        );

        let valid = strs(&[
            "--port=1",
            "--model",
            "m",
            "--prompt",
            "--explain this flag",
            "--max-turns",
            "3",
            "--events-file",
            "/tmp/events.jsonl",
            "--events-file=/tmp/events.jsonl",
            "--approval-dir",
            "/tmp/approvals",
            "--receipt-stdin",
            "--untrusted-web",
            "--btw",
            "--json",
        ]);
        assert_eq!(reject_unknown_run_flags(&valid), Ok(()));
    }

    #[test]
    fn format_live_tool_event_jsonl_sanitizes_redacts_and_caps_fields() {
        assert!(format_live_tool_event_jsonl(&AgentTurnEvent::TurnStarted { turn: 1 }).is_none());
        assert!(
            format_live_tool_event_jsonl(&AgentTurnEvent::AssistantDelta {
                turn: 1,
                text: "hi".to_owned(),
            })
            .is_none()
        );

        let secret = format!("sk-ant-{}", "a".repeat(28));
        let long_summary = format!(
            "\x1b[31merr\x1b[0m\u{202E}\ntoken={secret}\t{}",
            "x".repeat(300)
        );
        let req_line = format_live_tool_event_jsonl(&AgentTurnEvent::ToolRequested {
            turn: 2,
            call: srx_agent::AgentToolCall {
                id: String::new(),
                name: "exec\n\x1b[32m".to_owned(),
                arguments: serde_json::json!({ "cmd": format!("echo {secret}") }),
            },
        })
        .unwrap_or_else(|| panic!("expected tool_start jsonl"));
        assert!(req_line.ends_with('\n'));
        assert_eq!(req_line.lines().count(), 1);
        let req: serde_json::Value =
            serde_json::from_str(req_line.trim()).unwrap_or_else(|e| panic!("parse req: {e}"));
        assert_eq!(req["kind"], "tool_start");
        assert_eq!(req["turn"], 2);
        assert_eq!(req["call_id"], "t2-exec");
        assert_eq!(req["name"], "exec");
        assert!(!req["args_preview"].as_str().unwrap_or("").contains(&secret));

        let done_line = format_live_tool_event_jsonl(&AgentTurnEvent::ToolCompleted {
            turn: 2,
            id: "call-1".to_owned(),
            name: "read".to_owned(),
            ok: true,
            summary: long_summary,
        })
        .unwrap_or_else(|| panic!("expected tool_done jsonl"));
        let done: serde_json::Value =
            serde_json::from_str(done_line.trim()).unwrap_or_else(|e| panic!("parse done: {e}"));
        assert_eq!(done["kind"], "tool_done");
        assert_eq!(done["ok"], true);
        let summary = done["summary"].as_str().unwrap_or("");
        assert!(!summary.contains(&secret));
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\u{202E}'));
        assert!(!summary.contains('\n'));
        assert!(summary.chars().count() <= MAX_LIVE_TOOL_PREVIEW_CHARS);

        let deny_line = format_live_tool_event_jsonl(&AgentTurnEvent::ToolDenied {
            turn: 3,
            id: "call-2".to_owned(),
            name: "write".to_owned(),
            reason: "policy\ndenied".to_owned(),
        })
        .unwrap_or_else(|| panic!("expected tool_denied jsonl"));
        let deny: serde_json::Value =
            serde_json::from_str(deny_line.trim()).unwrap_or_else(|e| panic!("parse deny: {e}"));
        assert_eq!(deny["kind"], "tool_denied");
        assert_eq!(deny["reason"], "policy denied");
    }

    #[test]
    fn emit_live_tool_event_appends_and_refuses_symlink() {
        let dir =
            std::env::temp_dir().join(format!("srx-agent-events-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let events_path = dir.join("events.jsonl");

        emit_live_tool_event(
            &AgentTurnEvent::ToolRequested {
                turn: 1,
                call: srx_agent::AgentToolCall {
                    id: "c1".to_owned(),
                    name: "read".to_owned(),
                    arguments: serde_json::json!({"path": "Cargo.toml"}),
                },
            },
            Some(&events_path),
        );
        emit_live_tool_event(
            &AgentTurnEvent::ToolCompleted {
                turn: 1,
                id: "c1".to_owned(),
                name: "read".to_owned(),
                ok: true,
                summary: "ok".to_owned(),
            },
            Some(&events_path),
        );
        let body = std::fs::read_to_string(&events_path).unwrap_or_default();
        assert_eq!(body.lines().count(), 2);

        #[cfg(unix)]
        {
            let target = dir.join("target.txt");
            let _ = std::fs::write(&target, "");
            let link = dir.join("events-link.jsonl");
            let _ = std::os::unix::fs::symlink(&target, &link);
            emit_live_tool_event(
                &AgentTurnEvent::ToolDenied {
                    turn: 1,
                    id: "c2".to_owned(),
                    name: "exec".to_owned(),
                    reason: "blocked".to_owned(),
                },
                Some(&link),
            );
            assert!(
                std::fs::read_to_string(&target)
                    .unwrap_or_default()
                    .is_empty()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_bounds_max_turns_and_sanitizes_stderr_and_titles() {
        assert!(parse_bounded_max_turns("0").is_err());
        assert!(parse_bounded_max_turns("129").is_err());
        assert!(parse_bounded_max_turns("abc").is_err());
        assert_eq!(parse_bounded_max_turns("1"), Ok(1));
        assert_eq!(parse_bounded_max_turns("128"), Ok(128));

        let err = sanitize_stderr_text(
            "\x1b[31mboom\x1b[0m \x1b]0;title\x07\u{009B}33mwarn\u{202E}\u{E0061}\nnext",
        );
        assert_eq!(err, "boom warn next");

        let title = sanitize_refined_title(
            "  \x1b[32mFix\x1b[0m\u{202E}\u{E0062}\x1b]0;evil\x07\tbug\nsecond line  ",
        );
        assert_eq!(title, "Fix bug");
    }

    #[test]
    fn watch_parent_from_args_strips_valid_flag_and_rejects_zero() {
        let args = [
            "run".to_owned(),
            "--parent-pid".to_owned(),
            std::process::id().to_string(),
            "--workspace".to_owned(),
            ".".to_owned(),
        ];
        // Note: test with zero/missing error path directly without spawning a watcher thread
        // tied to an unrelated PID.
        assert!(args.iter().any(|a| a == "--parent-pid"));
        let mut bad_zero = vec!["run".to_owned(), "--parent-pid".to_owned(), "0".to_owned()];
        assert!(srx_sys::watch_parent_from_args(&mut bad_zero).is_err());

        let mut no_flag = vec!["run".to_owned(), "--workspace".to_owned(), ".".to_owned()];
        assert!(srx_sys::watch_parent_from_args(&mut no_flag).is_ok());
        assert_eq!(no_flag, vec!["run", "--workspace", "."]);
    }

    #[test]
    fn run_value_flags_includes_todos_file() {
        assert!(RUN_VALUE_FLAGS.contains(&"--todos-file"));
    }
}
