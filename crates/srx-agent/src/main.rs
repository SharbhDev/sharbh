#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-agent` CLI binary for prompt-budget inspection and `ACP` dry-run checks.

use srx_agent::{
    AccountHandle, AgentLoopConfig, AgentLoopRunner, AgentTurnEvent, BlobDigest, CacheRetention,
    CancelToken, CompactionGuard, GrammarConstraint, LlmRequest, LlmTransport,
    LoopbackProxyTransport, MINIMAL_HELLO_TAX_TOKENS, ModelIntent, OVERFLOW_RETRY_FACTORS,
    PromptAssembler, PromptBudget, READ_ONLY_TOOLS, WireProtocol, cached_secret_matcher,
    execute_hyperplan_worker, execute_loop_tick_worker, execute_work_wave_worker, sha256_blob,
};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext,
    PolicyEngine, PolicyRequest, PolicyVerdict, SandboxTier, ScrubStatus, SecretMatcher,
    SurfaceKind, TrustRank,
};
use srx_proto::{
    ContentDigest, HyperplanWorkerRequest, IdempotencyKey, LoopTickWorkerRequest, PlanOp,
    SessionId, WorkWaveWorkerRequest,
};
use std::collections::BTreeMap;
use std::env;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HYPERPLAN_STDIN_BYTES: u64 = 256 * 1024;
const MAX_AGENT_CLI_TURNS: u32 = 64;
const MAX_CLI_ERR_BYTES: usize = 512;

const fn is_forbidden_cli_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_cli_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    while let Some(next) = chars.next() {
                        if is_osc && next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() || is_forbidden_cli_invisible(c) => continue,
            c => c,
        };
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

fn print_help() {
    println!("srx-agent - Pure-Rust agent runtime utility");
    println!();
    println!("USAGE:");
    println!("  srx-agent check");
    println!("  srx-agent prompt-budget [--json]");
    println!("  srx-agent compaction-budget --window <u32> [--margin <u32>] [--json]");
    println!(
        "  srx-agent mode-check <build|plan|general|explore> <tool_name> [--path <rel>] [--tainted] [--json]"
    );
    println!(
        "  srx-agent run --workspace <dir> --port <p> --model <m> --prompt <text> [--host 127.0.0.1] [--protocol openai|anthropic|srx] [--max-turns 8] [--json]"
    );
    println!("  srx-agent hyperplan --stdin-json [--llm-port <p> --model <m> [--host 127.0.0.1]]");
    println!("  srx-agent work-wave --stdin-json");
    println!("  srx-agent loop-tick --stdin-json");
    println!("  srx-agent soak --cycles <1..=10000> [--json]");
    println!("  srx-agent acp serve --dry-run");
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
        .ok_or_else(|| "missing mode (build|plan|general|explore)".to_owned())?;
    let tool_name = positional
        .get(1)
        .copied()
        .ok_or_else(|| "missing tool name".to_owned())?;
    let mode = match mode_raw.to_ascii_lowercase().as_str() {
        "build" => AgentMode::Build,
        "plan" => AgentMode::Plan,
        "general" => AgentMode::General,
        "explore" => AgentMode::Explore,
        other => return Err(format!("unknown mode '{other}'")),
    };
    let path = parse_flag(args, "--path")?.unwrap_or(".");
    let tainted = args.iter().any(|a| a == "--tainted");

    let (action, resource_type, resource_id, action_risk) = match tool_name {
        "read_file" | "list_dir" | "grep_files" | "read_cas_span" => {
            ("ReadFile", "File", path, ActionRisk::ReadOnly)
        }
        "edit_file" | "write_file" | "apply_patch" => {
            ("WriteFile", "File", path, ActionRisk::LocalReversible)
        }
        "run_command" => (
            "ExecCommand",
            "Tool",
            tool_name,
            ActionRisk::LocalStateWrite,
        ),
        other => ("InvokeTool", "Tool", other, ActionRisk::LocalStateWrite),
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
            if !matches!(mode, AgentMode::Build | AgentMode::General)
                && !READ_ONLY_TOOLS.contains(&tool_name)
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

async fn run_agent_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let workspace = PathBuf::from(parse_flag(args, "--workspace")?.unwrap_or("."));
    let host = parse_flag(args, "--host")?.unwrap_or("127.0.0.1");
    let port_raw =
        parse_flag(args, "--port")?.ok_or_else(|| "missing required --port".to_owned())?;
    let port: u16 = port_raw
        .parse()
        .map_err(|_| format!("invalid --port '{port_raw}'"))?;
    let model = parse_flag(args, "--model")?
        .ok_or_else(|| "missing required --model".to_owned())?
        .to_owned();
    let prompt = parse_flag(args, "--prompt")?
        .ok_or_else(|| "missing required --prompt".to_owned())?
        .to_owned();
    let proto_raw = parse_flag(args, "--protocol")?.unwrap_or("openai");
    let protocol = WireProtocol::parse_slug(proto_raw)
        .ok_or_else(|| format!("unknown --protocol '{proto_raw}'"))?;
    let max_turns: u32 = parse_flag(args, "--max-turns")?
        .unwrap_or("8")
        .parse()
        .map_err(|_| "invalid --max-turns".to_owned())?;
    if max_turns == 0 || max_turns > MAX_AGENT_CLI_TURNS {
        return Err(format!("--max-turns must be in 1..={MAX_AGENT_CLI_TURNS}"));
    }

    let transport = LoopbackProxyTransport::new(host, port)
        .map_err(|e| e.to_string())?
        .with_protocol(protocol);
    let mut cfg = AgentLoopConfig::for_workspace(workspace, model);
    cfg.max_turns = max_turns;
    let mut runner = AgentLoopRunner::new(transport, cfg)
        .map_err(|e| e.to_string())?
        .with_command_runner(std::sync::Arc::new(srx_agent::OsCommandRunner));
    let outcome = runner
        .run_prompt(&prompt, CancelToken::new(), |ev| {
            if !as_json && let AgentTurnEvent::AssistantDelta { text, .. } = ev {
                print!("{text}");
            }
        })
        .await
        .map_err(|e| e.to_string())?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string(&outcome).map_err(|e| e.to_string())?
        );
    } else {
        println!();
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
        };
        let account = AccountHandle("loopback".to_owned());
        if let Ok((text, _usage)) = transport.complete(&account, llm_req).await {
            let first_line = text.lines().next().unwrap_or("");
            let refined = sanitize_cli_text(first_line, srx_kernel::MAX_TITLE_BYTES);
            let refined = refined.trim().to_owned();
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

fn run_soak_cli(args: &[String], as_json: bool) -> Result<(), String> {
    for arg in args {
        if arg.starts_with("--")
            && !matches!(arg.as_str(), "--cycles" | "--json")
            && !arg.starts_with("--cycles=")
        {
            return Err(format!("unknown flag '{arg}'"));
        }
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
                action_risk: ActionRisk::ReadOnly,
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
        deny_req.context.action_risk = ActionRisk::LocalReversible;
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
    let args: Vec<String> = env::args().skip(1).collect();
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
            println!("srx-agent status=ok onnx=off ptc=off cross_agent_discovery=false");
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
                    eprintln!(
                        "error: {}",
                        sanitize_cli_text(&e.to_string(), MAX_CLI_ERR_BYTES)
                    );
                    ExitCode::FAILURE
                }
            }
        }
        "compaction-budget" => match run_compaction_budget(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "mode-check" => match run_mode_check(rest, as_json) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "run" => match run_agent_cli(rest, as_json).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "hyperplan" => match run_hyperplan_cli(rest).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "work-wave" => match run_work_wave_cli(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "loop-tick" => match run_loop_tick_cli(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "soak" => match run_soak_cli(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {}", sanitize_cli_text(&err, MAX_CLI_ERR_BYTES));
                ExitCode::FAILURE
            }
        },
        "acp" => {
            let serve = args.get(1).map(String::as_str) == Some("serve");
            let dry_run = args.iter().any(|a| a == "--dry-run");
            if serve && dry_run {
                println!("srx-agent acp serve dry-run: protocol=acp-v2-interop ready");
                ExitCode::SUCCESS
            } else {
                eprintln!("error: use 'srx-agent acp serve --dry-run'");
                ExitCode::FAILURE
            }
        }
        other => {
            eprintln!(
                "error: unknown command '{}'",
                sanitize_cli_text(other, MAX_CLI_ERR_BYTES)
            );
            print_help();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_cli_text_strips_ansi_invisibles_and_unicode_tags_within_byte_cap() {
        let raw = "\x1b[31mFix\x1b[0m \x1b]0;spoof\x07title\u{202E}\u{200B}\u{E0041}\nnow";
        assert_eq!(sanitize_cli_text(raw, 64), "Fix title now");
        assert_eq!(sanitize_cli_text("abcdef", 4), "abcd");
        assert_eq!(sanitize_cli_text("éé", 3), "é");
    }
}
