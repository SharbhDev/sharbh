#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-llm` CLI binary for catalog inspection, loopback probes, and supervised `serve` worker.

use srx_llm::{
    AccountHandle, BlobDigest, CacheRetention, CancelToken, EngineKind, FallbackLadder,
    GrammarConstraint, HyperLocalClient, LlmRequest, LlmTransport, LocalEndpointProbe,
    ModelCatalog, ModelIntent, StaticModelCatalog,
};
use srx_proto::{ContentDigest, EgressTier, IdempotencyKey, LlmStatusResponse, SessionId};
#[cfg(unix)]
use srx_proto::{LlmEngineMode, StandardProfile};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("srx-llm - Airgap-safe LLM router");
    println!();
    println!("USAGE:");
    println!("  srx-llm catalog [--json]");
    println!("  srx-llm probe [--json]");
    println!(
        "  srx-llm route [--intent <quick|standard|deep|verify|local-private|edit-predict>] [--egress <airgap|lan|internet>] [--author-family <family>] [--json]"
    );
    println!(
        "  srx-llm chat --host 127.0.0.1 --port <p> --model <m> --prompt <text> [--engine <llama-server|ollama|mlx-lm|lm-studio|vllm>] [--stream] [--json]"
    );
    println!("  srx-llm status [--worker-sock <path>] [--json]");
    println!(
        "  srx-llm fit <path> [--ctx <tokens>] [--budget-mib <mib>] [--bandwidth-gbs <gbs>] [--device <dev>] [--kv-quant <f16|q8_0|q4_0>] [--calibration-file <path>] [--json]"
    );
    println!(
        "  srx-llm recommend [--use-case <coding|edit-predict|general|reasoning>] [--ctx <tokens>] [--budget-mib <mib>] [--bandwidth-gbs <gbs>] [--kv-quant <f16|q8_0|q4_0>] [--idle] [--limit <n>] [--json]"
    );
    println!(
        "  srx-llm serve --worker-sock <path> --weight-cache-quota-gib <n> --engine <interop|local-infer> --standard-profile <local-only|hybrid> --egress-tier <airgap-local|lan-vpn-mesh|internet-relay> [--kv-quant <f16|q8_0|q4_0>]"
    );
    println!(
        "  srx-llm serve-stage --gguf <path> --stage-index <n> --stage-count <n> --start-layer <n> --end-layer <n> --tensor-sock <path> [--group-size <n>] [--device <cpu|metal>] [--max-ctx <n>] [--kv-quant <f16|q8_0|q4_0>]"
    );
    println!(
        "  srx-llm pipe-run --gguf <path> --stage-spec <start:end:sock>... --tokens <t0,t1,...> [--steps <n>] [--group-size <n>] [--device <cpu|metal>] [--max-ctx <n>] [--kv-quant <f16|q8_0|q4_0>] [--verify-full] [--json]"
    );
    println!(
        "  srx-llm bench-pipe --model <path> [--worker-bin <path>] [--kv-quant <f16|q8_0|q4_0>]"
    );
    println!("  srx-llm --help");
    println!("  srx-llm --version");
}

fn parse_intent(raw: &str) -> Option<ModelIntent> {
    match raw.to_ascii_lowercase().as_str() {
        "quick" => Some(ModelIntent::Quick),
        "standard" => Some(ModelIntent::Standard),
        "deep" => Some(ModelIntent::Deep),
        "verify" => Some(ModelIntent::Verify),
        "local-private" | "local_private" | "local" => Some(ModelIntent::LocalPrivate),
        "edit-predict" | "edit_predict" => Some(ModelIntent::EditPredict),
        _ => None,
    }
}

fn parse_egress(raw: &str) -> Option<EgressTier> {
    match raw.to_ascii_lowercase().as_str() {
        "airgap" | "airgap-local" | "airgap_local" => Some(EgressTier::AirgapLocal),
        "lan" | "lan-only" | "lan_only" | "lan-vpn-mesh" | "lan_vpn_mesh" => {
            Some(EgressTier::LanVpnMesh)
        }
        "internet" | "public" | "internet-relay" | "internet_relay" => {
            Some(EgressTier::InternetRelay)
        }
        _ => None,
    }
}

#[cfg(unix)]
fn parse_engine_mode(raw: &str) -> Option<LlmEngineMode> {
    match raw.to_ascii_lowercase().as_str() {
        "interop" => Some(LlmEngineMode::Interop),
        "local-infer" | "local_infer" => Some(LlmEngineMode::LocalInfer),
        _ => None,
    }
}

#[cfg(unix)]
fn parse_standard_profile(raw: &str) -> Option<StandardProfile> {
    match raw.to_ascii_lowercase().as_str() {
        "local-only" | "local_only" => Some(StandardProfile::LocalOnly),
        "hybrid" => Some(StandardProfile::Hybrid),
        _ => None,
    }
}

fn parse_flag_val<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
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

#[cfg(unix)]
fn default_worker_sock() -> PathBuf {
    let state_dir = if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("srx/daemon")
    } else if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".local/state/srx/daemon")
    } else {
        env::temp_dir().join("srx-daemon")
    };
    state_dir.join("worker.sock")
}

const fn is_unsafe_cli_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn reject_cli_control(raw: &str, flag: &str) -> Result<(), String> {
    if raw.chars().any(|c| c.is_control() || is_unsafe_cli_char(c)) {
        return Err(format!("control or bidi character rejected in {flag}"));
    }
    Ok(())
}

async fn run_chat(args: &[String]) -> Result<(), String> {
    let host = parse_flag_val(args, "--host")?.unwrap_or("127.0.0.1");
    reject_cli_control(host, "--host")?;
    let port_raw =
        parse_flag_val(args, "--port")?.ok_or_else(|| "missing required --port".to_owned())?;
    let port: u16 = port_raw
        .parse()
        .map_err(|_| format!("invalid --port '{port_raw}'"))?;
    let model = parse_flag_val(args, "--model")?
        .ok_or_else(|| "missing required --model".to_owned())?
        .to_owned();
    reject_cli_control(&model, "--model")?;
    let prompt = parse_flag_val(args, "--prompt")?
        .ok_or_else(|| "missing required --prompt".to_owned())?
        .to_owned();
    let engine_raw = parse_flag_val(args, "--engine")?.unwrap_or("llama-server");
    reject_cli_control(engine_raw, "--engine")?;
    let kind = EngineKind::parse_slug(engine_raw)
        .ok_or_else(|| format!("unknown --engine '{engine_raw}'"))?;
    let do_stream = args.iter().any(|a| a == "--stream");
    let as_json = args.iter().any(|a| a == "--json");

    let norm_host = if host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1"
    } else {
        host
    };
    let base_url = if norm_host.contains(':') && !norm_host.starts_with('[') {
        format!("http://[{norm_host}]:{port}")
    } else {
        format!("http://{norm_host}:{port}")
    };
    let client = HyperLocalClient::new(base_url, kind, None, Some(model.clone()), None, 0)
        .map_err(|e| e.to_string())?;
    let messages_json = serde_json::json!([{ "role": "user", "content": prompt }]).to_string();
    let req = LlmRequest {
        session: SessionId([0u8; 16]),
        idempotency_key: IdempotencyKey([0u8; 16]),
        prefix_hash: BlobDigest(ContentDigest::compute(prompt.as_bytes())),
        model_id: model,
        intent: ModelIntent::Quick,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 1024,
        messages_json,
        declassification_receipt_b64: None,
        upstream_host: None,
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    };
    let acct = AccountHandle("local".to_owned());

    if do_stream {
        let mut rx = client
            .stream(&acct, req, CancelToken::new())
            .await
            .map_err(|e| e.to_string())?;
        let mut full = String::new();
        let mut usage = None;
        while let Some(item) = rx.recv().await {
            let chunk = item.map_err(|e| e.to_string())?;
            if !as_json && !chunk.text_delta.is_empty() {
                print!("{}", chunk.text_delta);
            }
            if full.len().saturating_add(chunk.text_delta.len())
                > srx_llm::MAX_HTTP_RESPONSE_BYTES as usize
            {
                return Err("stream output exceeded 16 MiB cap".to_owned());
            }
            full.push_str(&chunk.text_delta);
            if chunk.usage.is_some() {
                usage = chunk.usage;
            }
        }
        if as_json {
            println!("{}", serde_json::json!({ "text": full, "usage": usage }));
        } else {
            println!();
        }
    } else {
        let (text, usage) = client
            .complete(&acct, req)
            .await
            .map_err(|e| e.to_string())?;
        if as_json {
            println!("{}", serde_json::json!({ "text": text, "usage": usage }));
        } else {
            println!("{text}");
        }
    }
    Ok(())
}

async fn run_status(args: &[String], as_json: bool) -> ExitCode {
    let local_infer = cfg!(feature = "local-infer");
    let local_infer_str = if local_infer { "on" } else { "off" };
    if !as_json {
        println!("srx-llm mode=interop local_infer={local_infer_str}");
        return ExitCode::SUCCESS;
    }

    #[cfg(unix)]
    {
        let sock = parse_flag_val(args, "--worker-sock")
            .ok()
            .flatten()
            .map(PathBuf::from)
            .unwrap_or_else(default_worker_sock);
        if sock.exists()
            && let Ok((client, _rx)) = srx_llm::SrxdWorkerClient::connect(&sock).await
            && let Ok(status) = client
                .call_json::<_, LlmStatusResponse>(
                    srx_proto::rpc_kind::CMD_LLM_STATUS,
                    &serde_json::json!({}),
                )
                .await
            && let Ok(json) = serde_json::to_string(&status)
        {
            println!("{json}");
            return ExitCode::SUCCESS;
        }
    }
    let _ = args;

    let offline = LlmStatusResponse {
        mode: "interop".to_owned(),
        local_infer,
        active_engine: None,
        resident_model_sha256: None,
        pressure_level: None,
        active_grants: 0,
        active_device: None,
        kv_backend: None,
        kv_quant: None,
        kv_cache_bytes: None,
    };
    println!(
        "{}",
        serde_json::to_string(&offline).unwrap_or_else(|_| "{}".to_owned())
    );
    ExitCode::SUCCESS
}

fn run_fit(args: &[String], as_json: bool) -> Result<(), String> {
    let mut path: Option<PathBuf> = None;
    let mut ctx_tokens: u32 = 8_192;
    let mut budget_mib_opt: Option<u32> = None;
    let mut bandwidth_gbs_opt: Option<f64> = None;
    let mut device: Option<String> = None;
    let mut calibration_file: Option<PathBuf> = None;
    let mut record_mode = false;
    let mut peak_rss_mib: Option<u32> = None;
    let mut decode_tps: Option<f64> = None;
    let mut ttft_ms: Option<f64> = None;
    let mut kv_quant = srx_llm::fit::KvQuantMode::F16;
    let mut kv_quant_explicit = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--json" => {
                i += 1;
            }
            "--record" => {
                record_mode = true;
                i += 1;
            }
            "--ctx" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --ctx".to_owned())?;
                ctx_tokens = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --ctx '{raw}'"))?;
                i += 2;
            }
            "--budget-mib" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --budget-mib".to_owned())?;
                budget_mib_opt = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --budget-mib '{raw}'"))?,
                );
                i += 2;
            }
            "--bandwidth-gbs" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --bandwidth-gbs".to_owned())?;
                bandwidth_gbs_opt = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --bandwidth-gbs '{raw}'"))?,
                );
                i += 2;
            }
            "--device" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --device".to_owned())?;
                device = Some(raw.to_ascii_lowercase());
                i += 2;
            }
            "--calibration-file" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --calibration-file".to_owned())?;
                calibration_file = Some(PathBuf::from(raw));
                i += 2;
            }
            "--kv-quant" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --kv-quant".to_owned())?;
                kv_quant = srx_llm::fit::KvQuantMode::parse(raw).map_err(|e| e.to_string())?;
                kv_quant_explicit = true;
                i += 2;
            }
            "--peak-rss-mib" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --peak-rss-mib".to_owned())?;
                peak_rss_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --peak-rss-mib '{raw}'"))?,
                );
                i += 2;
            }
            "--decode-tps" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --decode-tps".to_owned())?;
                decode_tps = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --decode-tps '{raw}'"))?,
                );
                i += 2;
            }
            "--ttft-ms" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --ttft-ms".to_owned())?;
                ttft_ms = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --ttft-ms '{raw}'"))?,
                );
                i += 2;
            }
            other => {
                if let Some(v) = other.strip_prefix("--ctx=") {
                    ctx_tokens = v
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --ctx '{v}'"))?;
                } else if let Some(v) = other.strip_prefix("--budget-mib=") {
                    budget_mib_opt = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("invalid --budget-mib '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--bandwidth-gbs=") {
                    bandwidth_gbs_opt = Some(
                        v.parse::<f64>()
                            .map_err(|_| format!("invalid --bandwidth-gbs '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--device=") {
                    device = Some(v.to_ascii_lowercase());
                } else if let Some(v) = other.strip_prefix("--calibration-file=") {
                    calibration_file = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--kv-quant=") {
                    kv_quant = srx_llm::fit::KvQuantMode::parse(v).map_err(|e| e.to_string())?;
                    kv_quant_explicit = true;
                } else if let Some(v) = other.strip_prefix("--peak-rss-mib=") {
                    peak_rss_mib = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("invalid --peak-rss-mib '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--decode-tps=") {
                    decode_tps = Some(
                        v.parse::<f64>()
                            .map_err(|_| format!("invalid --decode-tps '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--ttft-ms=") {
                    ttft_ms = Some(
                        v.parse::<f64>()
                            .map_err(|_| format!("invalid --ttft-ms '{v}'"))?,
                    );
                } else if other.starts_with('-') {
                    return Err(format!("unknown flag '{other}'"));
                } else if path.is_none() {
                    path = Some(PathBuf::from(other));
                } else {
                    return Err(format!("unexpected positional argument '{other}'"));
                }
                i += 1;
            }
        }
    }
    let model_path = path.ok_or_else(|| "missing required GGUF <path>".to_owned())?;
    if ctx_tokens == 0 {
        return Err("--ctx must be greater than zero".to_owned());
    }
    if let Some(bw) = bandwidth_gbs_opt
        && (!bw.is_finite() || bw <= 0.0)
    {
        return Err("--bandwidth-gbs must be finite and greater than zero".to_owned());
    }
    if let Some(tps) = decode_tps
        && (!tps.is_finite() || tps <= 0.0)
    {
        return Err("--decode-tps must be finite and greater than zero".to_owned());
    }
    if let Some(ttft) = ttft_ms
        && (!ttft.is_finite() || ttft < 0.0)
    {
        return Err("--ttft-ms must be finite and non-negative".to_owned());
    }
    if let Some(ref dev) = device {
        reject_cli_control(dev, "--device")?;
    }
    if record_mode {
        let rss = peak_rss_mib
            .ok_or_else(|| "missing required --peak-rss-mib for --record".to_owned())?;
        let cal_path = calibration_file
            .or_else(srx_llm::fit::default_calibration_path)
            .ok_or_else(|| {
                "cannot resolve default calibration path; pass --calibration-file".to_owned()
            })?;
        let dev = device.as_deref().unwrap_or("cpu");
        let rec = srx_llm::fit::record_calibration_with_kv_quant(
            &cal_path,
            &model_path,
            dev,
            ctx_tokens,
            rss,
            decode_tps,
            ttft_ms,
            kv_quant_explicit.then_some(kv_quant.as_str()),
        )
        .map_err(|e| e.to_string())?;
        if as_json {
            let s = serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?;
            println!("{s}");
        } else {
            let kvq_suffix = rec
                .kv_quant
                .as_deref()
                .map_or_else(String::new, |q| format!(" kv_quant={q}"));
            println!(
                "recorded key={} device={} ctx={} peak_rss_mib={}{} path={}",
                rec.model_key,
                rec.device,
                rec.ctx_tokens,
                rec.observed_peak_rss_mib,
                kvq_suffix,
                cal_path.display()
            );
        }
        return Ok(());
    }

    let (budget_mib, bandwidth_gbs) = match (budget_mib_opt, bandwidth_gbs_opt) {
        (Some(b), Some(bw)) => (b, bw),
        (b_opt, bw_opt) => {
            let hw = srx_llm::fit::detect_hardware();
            (
                b_opt.unwrap_or(hw.active_build_budget_mib),
                bw_opt.unwrap_or(hw.bandwidth_gb_s),
            )
        }
    };

    let loaded_store = if let Some(ref cp) = calibration_file {
        Some(srx_llm::fit::CalibrationStore::load(cp).map_err(|e| e.to_string())?)
    } else {
        srx_llm::fit::default_calibration_path()
            .and_then(|cp| srx_llm::fit::CalibrationStore::load(&cp).ok())
    };
    let est = srx_llm::fit::predict_fit_calibrated_with_kv_quant(
        &model_path,
        ctx_tokens,
        budget_mib,
        bandwidth_gbs,
        device.as_deref(),
        kv_quant,
        loaded_store.as_ref(),
    )
    .map_err(|e| e.to_string())?;
    if as_json {
        let s = serde_json::to_string_pretty(&est).map_err(|e| e.to_string())?;
        println!("{s}");
    } else {
        let rec = est
            .recommended_max_ctx
            .map_or_else(|| "none".to_owned(), |v| v.to_string());
        let tps = est
            .estimated_tok_per_s
            .map_or_else(|| "n/a".to_owned(), |v| format!("{v:.2}"));
        let mut line = format!(
            "arch={} quant={} weights_mib={} kv_cache_mib={} overhead_mib={} total_mib={} budget_mib={} verdict={:?} recommended_max_ctx={rec} header_kv={} est_tps={tps}",
            est.architecture,
            est.quant_label,
            est.weights_mib,
            est.kv_cache_mib,
            est.overhead_mib,
            est.total_mib,
            est.budget_mib,
            est.verdict,
            est.used_header_kv_formula
        );
        if let Some(cal_rss) = est.calibrated_rss_mib {
            line.push_str(&format!(" cal_rss_mib={cal_rss}"));
        }
        if let Some(ref cal_dev) = est.calibrated_device {
            line.push_str(&format!(" cal_device={cal_dev}"));
        }
        if let Some(ref kvq) = est.kv_quant {
            line.push_str(&format!(" kv_quant={kvq}"));
        }
        println!("{line}");
    }
    Ok(())
}

fn run_recommend(args: &[String], as_json: bool) -> Result<(), String> {
    let mut use_case = srx_llm::fit::UseCase::Coding;
    let mut ctx_override: Option<u32> = None;
    let mut budget_override: Option<u32> = None;
    let mut bandwidth_override: Option<f64> = None;
    let mut idle = false;
    let mut limit: usize = 5;
    let mut kv_quant = srx_llm::fit::KvQuantMode::F16;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--json" => {
                i += 1;
            }
            "--idle" => {
                idle = true;
                i += 1;
            }
            "--use-case" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --use-case".to_owned())?;
                use_case = srx_llm::fit::UseCase::parse(raw).map_err(|e| e.to_string())?;
                i += 2;
            }
            "--ctx" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --ctx".to_owned())?;
                ctx_override = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --ctx '{raw}'"))?,
                );
                i += 2;
            }
            "--budget-mib" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --budget-mib".to_owned())?;
                budget_override = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --budget-mib '{raw}'"))?,
                );
                i += 2;
            }
            "--bandwidth-gbs" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --bandwidth-gbs".to_owned())?;
                bandwidth_override = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --bandwidth-gbs '{raw}'"))?,
                );
                i += 2;
            }
            "--limit" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --limit".to_owned())?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit '{raw}'"))?;
                i += 2;
            }
            "--kv-quant" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --kv-quant".to_owned())?;
                kv_quant = srx_llm::fit::KvQuantMode::parse(raw).map_err(|e| e.to_string())?;
                i += 2;
            }
            other => {
                if let Some(v) = other.strip_prefix("--use-case=") {
                    use_case = srx_llm::fit::UseCase::parse(v).map_err(|e| e.to_string())?;
                } else if let Some(v) = other.strip_prefix("--ctx=") {
                    ctx_override = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("invalid --ctx '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--budget-mib=") {
                    budget_override = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("invalid --budget-mib '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--bandwidth-gbs=") {
                    bandwidth_override = Some(
                        v.parse::<f64>()
                            .map_err(|_| format!("invalid --bandwidth-gbs '{v}'"))?,
                    );
                } else if let Some(v) = other.strip_prefix("--limit=") {
                    limit = v
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --limit '{v}'"))?;
                } else if let Some(v) = other.strip_prefix("--kv-quant=") {
                    kv_quant = srx_llm::fit::KvQuantMode::parse(v).map_err(|e| e.to_string())?;
                } else {
                    return Err(format!("unknown flag '{other}'"));
                }
                i += 1;
            }
        }
    }

    if ctx_override == Some(0) {
        return Err("--ctx must be greater than zero".to_owned());
    }
    if let Some(bw) = bandwidth_override
        && (!bw.is_finite() || bw <= 0.0)
    {
        return Err("--bandwidth-gbs must be finite and greater than zero".to_owned());
    }
    let mut hw = srx_llm::fit::detect_hardware();
    if let Some(bw) = bandwidth_override {
        hw.bandwidth_gb_s = bw;
    }
    let ctx_tokens = ctx_override.unwrap_or_else(|| use_case.default_ctx());
    let budget_mib = budget_override.unwrap_or(if idle {
        hw.idle_budget_mib
    } else {
        hw.active_build_budget_mib
    });
    let recs = srx_llm::fit::recommend_models_with_kv_quant(
        &hw,
        use_case,
        ctx_tokens,
        budget_override,
        idle,
        limit,
        kv_quant,
    );
    if as_json {
        let payload = serde_json::json!({
            "hardware": hw,
            "use_case": use_case.as_str(),
            "budget_mib": budget_mib,
            "ctx_tokens": ctx_tokens,
            "kv_quant": kv_quant.as_str(),
            "recommendations": recs,
        });
        let s = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{s}");
    } else {
        let kvq_suffix = if kv_quant != srx_llm::fit::KvQuantMode::F16 {
            format!(" kv_quant={}", kv_quant.as_str())
        } else {
            String::new()
        };
        println!(
            "hardware={} accelerator={:?} ram_mib={} bw_gbs={:.1} budget_mib={} use_case={} ctx={}{}",
            hw.chip_name,
            hw.accelerator,
            hw.total_ram_mib,
            hw.bandwidth_gb_s,
            budget_mib,
            use_case.as_str(),
            ctx_tokens,
            kvq_suffix
        );
        for (idx, r) in recs.iter().enumerate() {
            println!(
                "#{:<2} {:<30} {:<6} total={:>5}MiB/{:>5}MiB {:>6.1}tok/s score={:>3} (fit={} spd={} qlt={} ctx={}) {:?}",
                idx + 1,
                r.model_id,
                r.selected_quant,
                r.total_mib,
                r.budget_mib,
                r.estimated_tok_per_s,
                r.score.total,
                r.score.memory_fit,
                r.score.speed,
                r.score.quality,
                r.score.context,
                r.verdict,
            );
        }
    }
    Ok(())
}

const MAX_BENCH_RSS_FILE_BYTES: u64 = 64 * 1024;
static NEXT_RSS_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn create_private_bench_rss_file() -> Option<PathBuf> {
    use std::sync::atomic::Ordering;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NEXT_RSS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "srx-bench-pipe-rss-{}-{nanos}-{seq}.txt",
        std::process::id()
    ));
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};
        let fd = openat(
            rustix::fs::CWD,
            &path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .ok()?;
        drop(fd);
    }
    #[cfg(not(unix))]
    {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .ok()?;
        drop(file);
    }
    Some(path)
}

fn read_temp_file_bounded_nofollow(path: &std::path::Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let pre = std::fs::symlink_metadata(path).ok()?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() || pre.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, openat};
        let fd = openat(
            rustix::fs::CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .ok()?;
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).ok()?;
    let post = file.metadata().ok()?;
    if !post.file_type().is_file() || post.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return None;
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn run_bench_pipe(args: &[String]) -> Result<(), String> {
    use srx_llm::{LeaseRevoke, LlmError, WorkerInferReq, WorkerPipeClient};
    use std::io::{BufRead, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let model_path = parse_flag_val(args, "--model")?
        .ok_or_else(|| "missing required --model".to_owned())?
        .to_owned();
    let worker_bin = parse_flag_val(args, "--worker-bin")?
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/local-infer/debug/srx-llm-local"));
    let calibration_file = parse_flag_val(args, "--calibration-file")?.map(PathBuf::from);
    let ctx_tokens: u32 = match parse_flag_val(args, "--ctx")? {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| format!("invalid --ctx '{raw}'"))?,
        None => 8_192,
    };
    let explicit_device = parse_flag_val(args, "--device")?.map(|s| s.to_ascii_lowercase());
    let explicit_kv_quant = match parse_flag_val(args, "--kv-quant")? {
        Some(raw) => Some(srx_llm::fit::KvQuantMode::parse(raw).map_err(|e| e.to_string())?),
        None => None,
    };

    let handle = std::thread::spawn(move || -> Result<(), String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async move {
            struct TempFileGuard(Option<PathBuf>);
            impl Drop for TempFileGuard {
                fn drop(&mut self) {
                    if let Some(p) = self.0.take() {
                        let _ = std::fs::remove_file(p);
                    }
                }
            }

            let time_file = if cfg!(target_os = "macos")
                && std::path::Path::new("/usr/bin/time").is_file()
            {
                create_private_bench_rss_file()
            } else {
                None
            };
            let mut time_guard = TempFileGuard(time_file.clone());

            let mut cmd = if let Some(ref tf) = time_file {
                let mut c = Command::new("/usr/bin/time");
                c.arg("-l").arg("-o").arg(tf).arg(&worker_bin);
                c
            } else {
                Command::new(&worker_bin)
            };
            if let Some(kvq) = explicit_kv_quant {
                cmd.arg("--kv-quant").arg(kvq.as_str());
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(|e| format!("spawn {}: {e}", worker_bin.display()))?;
            let child_pid = child.id();
            let mut child_stdin = child
                .stdin
                .take()
                .ok_or_else(|| "missing child stdin".to_owned())?;
            let mut child_stdout = child
                .stdout
                .take()
                .ok_or_else(|| "missing child stdout".to_owned())?;

            let (to_worker_async, mut to_worker_pump) = tokio::io::duplex(512 * 1024);
            let (mut from_worker_pump, from_worker_async) = tokio::io::duplex(512 * 1024);
            let stdin_pump = tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = to_worker_pump.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if std::io::Write::write_all(&mut child_stdin, &buf[..n]).is_err()
                        || std::io::Write::flush(&mut child_stdin).is_err()
                    {
                        break;
                    }
                }
                drop(child_stdin);
            });
            let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
            let stdout_reader = std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match std::io::Read::read(&mut child_stdout, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            let stdout_pump = tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                while let Some(chunk) = out_rx.recv().await {
                    if from_worker_pump.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });

            let client = WorkerPipeClient::new(from_worker_async, to_worker_async);
            let stdin_io = std::io::stdin();
            let mut stdout_io = std::io::stdout();
            let mut saw_quit = false;
            let mut ttft_samples: Vec<f64> = Vec::new();
            let mut tps_samples: Vec<f64> = Vec::new();
            let mut observed_device: Option<String> = None;
            let mut observed_kv_quant: Option<String> = None;
            let mut peak_kv_cache_bytes: Option<u64> = None;
            for line_res in stdin_io.lock().lines() {
                let line = line_res.map_err(|e| e.to_string())?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: serde_json::Value =
                    serde_json::from_str(trimmed).map_err(|e| format!("bad json op: {e}"))?;
                let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
                let reply = match op {
                    "load" => match client.load(model_path.clone()).await {
                        Ok(ok) => {
                            let (_, kv_q, kv_b) = client.last_kv_telemetry();
                            if let Some(q) = kv_q {
                                observed_kv_quant = Some(q);
                            }
                            if let Some(b) = kv_b {
                                peak_kv_cache_bytes =
                                    Some(peak_kv_cache_bytes.map_or(b, |prev| prev.max(b)));
                            }
                            serde_json::json!({
                                "id": 0, "ok": ok, "ttft_ms": null, "decode_tok_per_s": null,
                                "cancel_ms": null, "soft_unload_ms": null, "text": null, "error": null
                            })
                        }
                        Err(e) => serde_json::json!({
                            "id": 0, "ok": false, "ttft_ms": null, "decode_tok_per_s": null,
                            "cancel_ms": null, "soft_unload_ms": null, "text": null, "error": e.to_string()
                        }),
                    },
                    "soft_unload" => {
                        let t0 = Instant::now();
                        match client
                            .lease_revoke(LeaseRevoke {
                                grant_id: [0u8; 16],
                                grace_ms: 2_000,
                            })
                            .await
                        {
                            Ok(ack) => serde_json::json!({
                                "id": 0, "ok": ack.released, "ttft_ms": null, "decode_tok_per_s": null,
                                "cancel_ms": null, "soft_unload_ms": t0.elapsed().as_secs_f64() * 1_000.0,
                                "text": null, "error": null
                            }),
                            Err(e) => serde_json::json!({
                                "id": 0, "ok": false, "ttft_ms": null, "decode_tok_per_s": null,
                                "cancel_ms": null, "soft_unload_ms": null, "text": null, "error": e.to_string()
                            }),
                        }
                    }
                    "infer" => {
                        let id = val.get("id").and_then(|v| v.as_u64()).unwrap_or(1);
                        let prompt = val
                            .get("prompt")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        let max_tokens = val
                            .get("max_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(256)
                            .min(u32::MAX as u64) as u32;
                        let intent = val
                            .get("intent")
                            .and_then(|v| v.as_str())
                            .and_then(parse_intent)
                            .unwrap_or(ModelIntent::Quick);
                        let model_label = val
                            .get("model_label")
                            .and_then(|v| v.as_str())
                            .unwrap_or("local")
                            .to_owned();
                        let grammar = match val.get("grammar_json").and_then(|v| v.as_str()) {
                            Some(s) if !s.is_empty() => GrammarConstraint::JsonSchema(s.to_owned()),
                            _ => GrammarConstraint::None,
                        };
                        let cache_retention = match val
                            .get("cache_retention")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_ascii_lowercase())
                            .as_deref()
                        {
                            Some("none") => CacheRetention::None,
                            _ => CacheRetention::Default,
                        };
                        let cancel_after_ms = val.get("cancel_after_ms").and_then(|v| v.as_u64());
                        let t0 = Instant::now();
                        let infer_res = client
                            .infer_stream(WorkerInferReq {
                                req_id: id,
                                model_label,
                                prompt,
                                max_tokens,
                                grammar,
                                intent,
                                cache_retention,
                                trace_ctx: None,
                            })
                            .await;
                        match infer_res {
                            Ok((rid, mut rx)) => {
                                let cancel_issued: std::sync::Arc<
                                    std::sync::Mutex<Option<Instant>>,
                                > = std::sync::Arc::new(std::sync::Mutex::new(None));
                                if let Some(delay) = cancel_after_ms {
                                    let c = client.clone();
                                    let issued = std::sync::Arc::clone(&cancel_issued);
                                    tokio::spawn(async move {
                                        tokio::time::sleep(Duration::from_millis(delay)).await;
                                        if let Ok(mut g) = issued.lock() {
                                            *g = Some(Instant::now());
                                        }
                                        let _ = c.cancel(rid).await;
                                    });
                                }
                                let mut ttft_ms: Option<f64> = None;
                                let mut text = String::new();
                                let mut chunks = 0u64;
                                let mut input_tokens: Option<u32> = None;
                                let mut cached_input_tokens: Option<u32> = None;
                                let mut output_tokens: Option<u32> = None;
                                let mut err_msg: Option<String> = None;
                                let mut cancel_ms: Option<f64> = None;
                                while let Some(item) = rx.recv().await {
                                    match item {
                                        Ok(ch) => {
                                            if ttft_ms.is_none() {
                                                ttft_ms = Some(t0.elapsed().as_secs_f64() * 1_000.0);
                                            }
                                            chunks = chunks.saturating_add(1);
                                            text.push_str(&ch.text_delta);
                                            if let Some(u) = ch.usage.as_ref() {
                                                input_tokens = Some(u.input_tokens);
                                                cached_input_tokens = Some(u.cached_input_tokens);
                                                output_tokens = Some(u.output_tokens);
                                            }
                                            if ch.done {
                                                break;
                                            }
                                        }
                                        Err(LlmError::StreamCancelled) => {
                                            let issued_at = cancel_issued
                                                .lock()
                                                .ok()
                                                .and_then(|g| *g);
                                            cancel_ms = Some(
                                                issued_at
                                                    .unwrap_or(t0)
                                                    .elapsed()
                                                    .as_secs_f64()
                                                    * 1_000.0,
                                            );
                                            break;
                                        }
                                        Err(e) => {
                                            err_msg = Some(e.to_string());
                                            break;
                                        }
                                    }
                                }
                                let ttft_s = ttft_ms.unwrap_or(0.0) / 1_000.0;
                                let total_s = t0.elapsed().as_secs_f64().max(0.001);
                                let tok_count = f64::from(output_tokens.unwrap_or_else(|| {
                                    u32::try_from(chunks).unwrap_or(u32::MAX)
                                }));
                                let decode_s = if tok_count > 1.0 && total_s > ttft_s + 0.0005 {
                                    total_s - ttft_s
                                } else {
                                    total_s
                                };
                                let decode_tps = tok_count / decode_s.max(0.001);
                                if err_msg.is_none() && cancel_ms.is_none() {
                                    if let Some(t) = ttft_ms {
                                        ttft_samples.push(t);
                                    }
                                    if tok_count > 0.0 && decode_tps.is_finite() {
                                        tps_samples.push(decode_tps);
                                    }
                                }
                                if observed_device.is_none() {
                                    observed_device = client.last_device();
                                }
                                let (_, kv_q, kv_b) = client.last_kv_telemetry();
                                if let Some(q) = kv_q {
                                    observed_kv_quant = Some(q);
                                }
                                if let Some(b) = kv_b {
                                    peak_kv_cache_bytes =
                                        Some(peak_kv_cache_bytes.map_or(b, |prev| prev.max(b)));
                                }
                                serde_json::json!({
                                    "id": id,
                                    "ok": err_msg.is_none(),
                                    "ttft_ms": ttft_ms,
                                    "decode_tok_per_s": decode_tps,
                                    "cancel_ms": cancel_ms,
                                    "soft_unload_ms": null,
                                    "input_tokens": input_tokens,
                                    "cached_input_tokens": cached_input_tokens,
                                    "kv_cache_bytes": kv_b,
                                    "text": text,
                                    "error": err_msg,
                                })
                            }
                            Err(e) => serde_json::json!({
                                "id": id, "ok": false, "ttft_ms": null, "decode_tok_per_s": null,
                                "cancel_ms": null, "soft_unload_ms": null, "text": null, "error": e.to_string()
                            }),
                        }
                    }
                    "quit" => {
                        saw_quit = true;
                        break;
                    }
                    other => serde_json::json!({
                        "id": 0, "ok": false, "ttft_ms": null, "decode_tok_per_s": null,
                        "cancel_ms": null, "soft_unload_ms": null, "text": null,
                        "error": format!("unknown op '{other}'")
                    }),
                };
                writeln!(stdout_io, "{reply}").map_err(|e| e.to_string())?;
                stdout_io.flush().map_err(|e| e.to_string())?;
            }

            let linux_rss_mib: Option<f64> = if cfg!(target_os = "linux") {
                std::fs::read_to_string(format!("/proc/{child_pid}/status"))
                    .ok()
                    .and_then(|s| parse_proc_vmhwm_mib(&s))
            } else {
                None
            };
            if observed_device.is_none() {
                observed_device = client.last_device();
            }
            let (_, last_kv_q, last_kv_b) = client.last_kv_telemetry();
            if observed_kv_quant.is_none() {
                observed_kv_quant = last_kv_q;
            }
            if let Some(b) = last_kv_b {
                peak_kv_cache_bytes = Some(peak_kv_cache_bytes.map_or(b, |prev| prev.max(b)));
            }
            let kv_cache_mib: Option<f64> =
                peak_kv_cache_bytes.map(|b| (b as f64) / (1024.0 * 1024.0));
            drop(client);
            let _ = stdin_pump.await;
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stdout_pump.await;

            let macos_rss_mib: Option<f64> = time_guard
                .0
                .take()
                .and_then(|p| {
                    let txt = read_temp_file_bounded_nofollow(&p, MAX_BENCH_RSS_FILE_BYTES);
                    let _ = std::fs::remove_file(&p);
                    txt
                })
                .and_then(|s| parse_macos_peak_rss_mib(&s));
            let peak_rss_mib = macos_rss_mib.or(linux_rss_mib);

            if saw_quit {
                if let (Some(cal_path), Some(rss)) = (calibration_file.as_ref(), peak_rss_mib)
                    && rss.is_finite()
                    && rss > 0.0
                {
                    let dev = explicit_device
                        .as_deref()
                        .or(observed_device.as_deref())
                        .unwrap_or("cpu");
                    let med_tps = median_f64(&mut tps_samples);
                    let med_ttft = median_f64(&mut ttft_samples);
                    let rss_mib = rss.ceil().clamp(1.0, u32::MAX as f64) as u32;
                    if let Err(e) = srx_llm::fit::record_calibration_with_kv_quant(
                        cal_path,
                        std::path::Path::new(&model_path),
                        dev,
                        ctx_tokens,
                        rss_mib,
                        med_tps,
                        med_ttft,
                        observed_kv_quant.as_deref(),
                    ) {
                        eprintln!("WARN: failed to record calibration: {e}");
                    }
                }
                let reply = serde_json::json!({
                    "id": 0, "ok": true, "ttft_ms": null, "decode_tok_per_s": null,
                    "cancel_ms": null, "soft_unload_ms": null, "peak_rss_mib": peak_rss_mib,
                    "kv_quant": observed_kv_quant, "kv_cache_mib": kv_cache_mib,
                    "text": null, "error": null
                });
                let _ = writeln!(stdout_io, "{reply}");
                let _ = stdout_io.flush();
            }
            Ok(())
        })
    });
    handle
        .join()
        .map_err(|_| "bench-pipe thread panicked".to_owned())?
}

fn median_f64(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}

fn parse_macos_peak_rss_mib(text: &str) -> Option<f64> {
    for line in text.lines() {
        if line
            .to_ascii_lowercase()
            .contains("maximum resident set size")
        {
            let bytes = line
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())?;
            return Some(bytes as f64 / 1_048_576.0);
        }
    }
    None
}

fn parse_proc_vmhwm_mib(text: &str) -> Option<f64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib as f64 / 1_024.0);
        }
    }
    None
}

#[cfg(unix)]
mod serve_impl {
    use super::*;
    use async_trait::async_trait;
    use sha2::{Digest, Sha256};
    use srx_llm::{
        AuthKind, LeaseRevoke, LeaseRevokeAck, LlmError, PoolSyncSink, PoolSyncUpdate,
        RouteDecision, RouterState, RuntimeClass, SrxdWorkerClient, StickyCredentialPool,
        TokenRefresher, WeightCasStore, WorkerFrame, WorkerInferReq, default_weights_dir,
        encode_req_id, estimate_model_mib, extract_req_id, select_route, verify_model,
    };
    use srx_proto::rpc_kind::{
        CMD_AUDIT_ENVELOPE, CMD_LEASE_RELEASE, CMD_LEASE_REQUEST, CMD_LLM_CANCEL,
        CMD_LLM_DOCTOR_LOCAL, CMD_LLM_INFER, CMD_LLM_MODEL_IMPORT, CMD_LLM_POOL_SYNC,
        CMD_LLM_REGISTER, CMD_LLM_RESET_QUARANTINE, CMD_LLM_ROLLBACK, CMD_LLM_ROUTE_EXPLAIN,
        CMD_LLM_STATUS, CMD_PRESSURE_UPDATE, CMD_SUP_SPAWN_LLAMA, CMD_SUP_SPAWN_LOCAL,
        CMD_SUP_STOP_WORKER, CMD_SUP_VERIFY_PORT, CMD_WORKER_CANCEL, CMD_WORKER_HEADROOM,
        CMD_WORKER_LEASE_REVOKE, CMD_WORKER_LOAD,
    };
    use srx_proto::{
        ComputeReceiptDto, DoctorLocalResponse, ErrorPayload, FrameFlags, LlmInferChunk,
        LlmInferRequest, ModelImportRequest, PressureLevel, ProtoVersion, ResetQuarantineRequest,
        ResourceGrantDto, ResourceRequestDto, RollbackRequest, RouteExplainRequest,
        RouteExplainResponse, RpcEnvelope, SpawnLlamaResp, StreamChunk,
        WORKER_ID_LLAMA_SERVER_BYTES, WORKER_ID_LLM_LOCAL_BYTES,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct NoopRefresher;

    #[async_trait]
    impl TokenRefresher for NoopRefresher {
        async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            Err(LlmError::PermissionDenied { status: 401 })
        }
    }

    struct DaemonPoolSync {
        client: SrxdWorkerClient,
    }

    impl PoolSyncSink for DaemonPoolSync {
        fn sync_account(&self, row: PoolSyncUpdate) {
            let client = self.client.clone();
            let payload = serde_json::json!({
                "account_id": row.account_id,
                "provider": row.provider,
                "handle_label": row.handle_label,
                "auth_kind": row.auth_kind_wire(),
                "status": row.status_wire(),
                "reason_code": row.reason_code,
                "consecutive_faults": row.consecutive_faults,
                "retry_wall_ms": row.retry_wall_ms,
                "cooldown_until_ns": row.cooldown_until_ns(),
                "weight": row.weight,
            });
            tokio::spawn(async move {
                let _: Result<serde_json::Value, _> =
                    client.call_json(CMD_LLM_POOL_SYNC, &payload).await;
            });
        }
    }

    enum SupervisedTransport {
        Http(HyperLocalClient),
        LocalPipe,
    }

    #[derive(Clone)]
    struct ResidentWorker {
        worker_id: [u8; 16],
        model_sha256: String,
        grant_id: [u8; 16],
        expires_ns: i64,
        endpoint_url: Option<String>,
        uds_path: Option<PathBuf>,
        api_key: Option<String>,
    }

    const MAX_INBOUND_CONCURRENCY: usize = 32;
    const MAX_ACTIVE_CANCELS: usize = 256;
    const MAX_RECEIPT_BUF: usize = 512;
    const MAX_INFER_PROMPT_BYTES: usize = 4 * 1024 * 1024;
    const LOCAL_CRASH_BREAKER_THRESHOLD: u32 = 2;
    const LOCAL_CRASH_BREAKER_WINDOW_NS: i64 = 60_000_000_000;

    #[derive(Debug, Default)]
    struct LocalCrashBreaker {
        consecutive_crashes: u32,
        window_start_ns: i64,
    }

    impl LocalCrashBreaker {
        fn record_crash(&mut self, now_ns: i64) -> bool {
            if self.consecutive_crashes == 0
                || now_ns.saturating_sub(self.window_start_ns) > LOCAL_CRASH_BREAKER_WINDOW_NS
            {
                self.consecutive_crashes = 1;
                self.window_start_ns = now_ns;
            } else {
                self.consecutive_crashes = self.consecutive_crashes.saturating_add(1);
            }
            self.consecutive_crashes >= LOCAL_CRASH_BREAKER_THRESHOLD
        }

        fn reset(&mut self) -> bool {
            let had_state = self.consecutive_crashes > 0 || self.window_start_ns != 0;
            self.consecutive_crashes = 0;
            self.window_start_ns = 0;
            had_state
        }
    }

    fn supervised_engine_slug(
        resident_worker_id: Option<[u8; 16]>,
        engine_mode: LlmEngineMode,
    ) -> &'static str {
        if resident_worker_id == Some(WORKER_ID_LLM_LOCAL_BYTES) {
            "srx-llm-local"
        } else if resident_worker_id == Some(WORKER_ID_LLAMA_SERVER_BYTES) {
            "llama-server"
        } else if engine_mode == LlmEngineMode::LocalInfer {
            "srx-llm-local"
        } else {
            "llama-server"
        }
    }

    const fn is_foreground_intent(intent: ModelIntent) -> bool {
        matches!(
            intent,
            ModelIntent::Quick
                | ModelIntent::Standard
                | ModelIntent::LocalPrivate
                | ModelIntent::Verify
        )
    }

    fn remove_matching_cancel(
        map: &Mutex<HashMap<u64, CancelToken>>,
        req_id: u64,
        cancel: &CancelToken,
    ) {
        if let Ok(mut m) = map.lock()
            && m.get(&req_id)
                .is_some_and(|tok| Arc::ptr_eq(tok.notify_handle(), cancel.notify_handle()))
        {
            m.remove(&req_id);
        }
    }

    fn cancel_all_foreground(
        fg_cancels: &Mutex<HashMap<u64, CancelToken>>,
        router: &Mutex<RouterState>,
    ) -> usize {
        let drained: Vec<CancelToken> = fg_cancels
            .lock()
            .ok()
            .map(|mut m| m.drain().map(|(_, tok)| tok).collect())
            .unwrap_or_default();
        let count = drained.len();
        for tok in drained {
            tok.cancel();
        }
        if let Ok(mut r) = router.lock() {
            r.cancel_foreground();
        }
        count
    }

    struct ActiveCancelGuard {
        state: Arc<ServeState>,
        req_id: u64,
        cancel: CancelToken,
    }

    impl Drop for ActiveCancelGuard {
        fn drop(&mut self) {
            remove_matching_cancel(&self.state.active_cancels, self.req_id, &self.cancel);
            remove_matching_cancel(&self.state.fg_cancels, self.req_id, &self.cancel);
        }
    }

    struct KvStatusSnapshot {
        kv_backend: Option<String>,
        kv_quant: Option<String>,
        kv_cache_bytes: Option<u64>,
    }

    struct ServeState {
        client: SrxdWorkerClient,
        cas: WeightCasStore,
        pool: Arc<StickyCredentialPool>,
        engine_mode: Mutex<LlmEngineMode>,
        standard_profile: StandardProfile,
        egress_ceiling: EgressTier,
        kv_quant: srx_llm::fit::KvQuantMode,
        boot_nonce: [u8; 16],
        router: Mutex<RouterState>,
        resident: tokio::sync::Mutex<Option<ResidentWorker>>,
        active_cancels: Mutex<HashMap<u64, CancelToken>>,
        fg_cancels: Mutex<HashMap<u64, CancelToken>>,
        active_grants: Mutex<HashMap<[u8; 16], [u8; 16]>>,
        last_pressure: Mutex<Option<PressureLevel>>,
        active_device: Mutex<Option<String>>,
        kv_telemetry: Mutex<KvStatusSnapshot>,
        local_crash_breaker: Mutex<LocalCrashBreaker>,
        receipt_buf: Mutex<Vec<ComputeReceiptDto>>,
    }

    fn clear_worker_telemetry(state: &ServeState) {
        if let Ok(mut d) = state.active_device.lock() {
            *d = None;
        }
        if let Ok(mut kv) = state.kv_telemetry.lock() {
            kv.kv_backend = None;
            kv.kv_quant = None;
            kv.kv_cache_bytes = None;
        }
    }

    fn handle_local_pipe_crash(state: &ServeState, now_ns: i64) -> bool {
        clear_worker_telemetry(state);
        let tripped = state
            .local_crash_breaker
            .lock()
            .ok()
            .is_some_and(|mut b| b.record_crash(now_ns));
        if tripped {
            let switched = if let Ok(mut m) = state.engine_mode.lock() {
                if *m == LlmEngineMode::LocalInfer {
                    *m = LlmEngineMode::Interop;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if switched {
                if let Ok(mut b) = state.local_crash_breaker.lock() {
                    b.reset();
                }
                return true;
            }
        }
        false
    }

    fn now_ns() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0)
    }

    fn make_boot_nonce() -> [u8; 16] {
        let mut h = Sha256::new();
        h.update(now_ns().to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    fn derive_idem_key(boot_nonce: &[u8; 16], session: &[u8; 16], req_id: u64) -> IdempotencyKey {
        let mut h = Sha256::new();
        h.update(boot_nonce);
        h.update(session);
        h.update(req_id.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        IdempotencyKey(out)
    }

    async fn send_json_reply<T: serde::Serialize>(
        client: &SrxdWorkerClient,
        kind: u16,
        req_id: Option<u64>,
        val: &T,
    ) {
        let body_bytes = serde_json::to_vec(val).unwrap_or_default();
        let _ = client
            .send_frame(WorkerFrame {
                flags: FrameFlags::RESPONSE,
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind,
                    body_bytes,
                    ext_bytes: req_id.map(encode_req_id).unwrap_or_default(),
                },
            })
            .await;
    }

    async fn send_err_reply(
        client: &SrxdWorkerClient,
        kind: u16,
        req_id: Option<u64>,
        code: &str,
        message: &str,
    ) {
        let body_bytes = serde_json::to_vec(&ErrorPayload {
            code: code.to_owned(),
            message: message.to_owned(),
        })
        .unwrap_or_default();
        let _ = client
            .send_frame(WorkerFrame {
                flags: FrameFlags::RESPONSE | FrameFlags::ERROR,
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind,
                    body_bytes,
                    ext_bytes: req_id.map(encode_req_id).unwrap_or_default(),
                },
            })
            .await;
    }

    pub async fn run_serve(args: &[String]) -> Result<(), String> {
        let worker_sock = parse_flag_val(args, "--worker-sock")?
            .map(PathBuf::from)
            .ok_or_else(|| "missing required --worker-sock".to_owned())?;
        let quota_gib: u32 = parse_flag_val(args, "--weight-cache-quota-gib")?
            .unwrap_or("16")
            .parse()
            .map_err(|_| "invalid --weight-cache-quota-gib".to_owned())?;
        let engine_mode = parse_engine_mode(parse_flag_val(args, "--engine")?.unwrap_or("interop"))
            .ok_or_else(|| "invalid --engine".to_owned())?;
        let standard_profile = parse_standard_profile(
            parse_flag_val(args, "--standard-profile")?.unwrap_or("local-only"),
        )
        .ok_or_else(|| "invalid --standard-profile".to_owned())?;
        let egress_ceiling =
            parse_egress(parse_flag_val(args, "--egress-tier")?.unwrap_or("airgap-local"))
                .ok_or_else(|| "invalid --egress-tier".to_owned())?;
        let kv_quant = match parse_flag_val(args, "--kv-quant")? {
            Some(raw) => srx_llm::fit::KvQuantMode::parse(raw).map_err(|e| e.to_string())?,
            None => srx_llm::fit::KvQuantMode::F16,
        };

        let (client, mut inbound_rx) = SrxdWorkerClient::connect(&worker_sock)
            .await
            .map_err(|e| e.to_string())?;
        let _: serde_json::Value = client
            .call_json(
                CMD_LLM_REGISTER,
                &serde_json::json!({
                    "pid": std::process::id(),
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            )
            .await
            .map_err(|e| e.to_string())?;

        let pool = Arc::new(StickyCredentialPool::new(Arc::new(NoopRefresher)));
        pool.set_sync_sink(Arc::new(DaemonPoolSync {
            client: client.clone(),
        }));
        let _ = pool
            .add_account_with_kind(
                "local",
                AccountHandle("supervised-local".to_owned()),
                1,
                AuthKind::StaticApiKey,
            )
            .await;

        let state = Arc::new(ServeState {
            client: client.clone(),
            cas: WeightCasStore::new(default_weights_dir(), quota_gib),
            pool,
            engine_mode: Mutex::new(engine_mode),
            standard_profile,
            egress_ceiling,
            kv_quant,
            boot_nonce: make_boot_nonce(),
            router: Mutex::new(RouterState::default()),
            resident: tokio::sync::Mutex::new(None),
            active_cancels: Mutex::new(HashMap::new()),
            fg_cancels: Mutex::new(HashMap::new()),
            active_grants: Mutex::new(HashMap::new()),
            last_pressure: Mutex::new(None),
            active_device: Mutex::new(None),
            kv_telemetry: Mutex::new(KvStatusSnapshot {
                kv_backend: None,
                kv_quant: None,
                kv_cache_bytes: None,
            }),
            local_crash_breaker: Mutex::new(LocalCrashBreaker::default()),
            receipt_buf: Mutex::new(Vec::new()),
        });

        let flush_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                flush_receipts(&flush_state).await;
            }
        });

        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_CONCURRENCY));
        while let Some(frame) = inbound_rx.recv().await {
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                let req_id = extract_req_id(&frame.env.ext_bytes);
                if req_id.is_some()
                    && !matches!(frame.env.kind, CMD_WORKER_HEADROOM | CMD_PRESSURE_UPDATE)
                {
                    send_err_reply(
                        &state.client,
                        frame.env.kind,
                        req_id,
                        "overloaded",
                        "too many concurrent worker requests",
                    )
                    .await;
                }
                continue;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _permit = permit;
                handle_inbound(st, frame).await;
            });
        }
        flush_receipts(&state).await;
        Ok(())
    }

    async fn flush_receipts(state: &ServeState) {
        let batch: Vec<ComputeReceiptDto> = match state.receipt_buf.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => Vec::new(),
        };
        for dto in batch {
            let payload_json = serde_json::to_string(&dto).unwrap_or_default();
            let _: Result<serde_json::Value, _> = state
                .client
                .call_json(
                    CMD_AUDIT_ENVELOPE,
                    &serde_json::json!({
                        "category": "ComputeReceipt",
                        "payload_json": payload_json,
                    }),
                )
                .await;
        }
    }

    async fn handle_inbound(state: Arc<ServeState>, frame: WorkerFrame) {
        let kind = frame.env.kind;
        let req_id = extract_req_id(&frame.env.ext_bytes);
        match kind {
            CMD_WORKER_HEADROOM => {
                if let Ok(rep) =
                    serde_json::from_slice::<srx_proto::HeadroomReport>(&frame.env.body_bytes)
                {
                    if let Ok(mut g) = state.active_device.lock() {
                        *g = rep.active_device;
                    }
                    if let Ok(mut kv) = state.kv_telemetry.lock() {
                        kv.kv_backend = rep.kv_backend;
                        kv.kv_quant = rep.kv_quant;
                        kv.kv_cache_bytes = rep.kv_cache_bytes;
                    }
                }
            }
            CMD_PRESSURE_UPDATE => {
                handle_pressure_push(&state, &frame.env.body_bytes).await;
            }
            CMD_LLM_STATUS => {
                let res_guard = state.resident.lock().await;
                let (active_engine, resident_sha) = match res_guard.as_ref() {
                    Some(r) => {
                        let eng = if r.worker_id == WORKER_ID_LLM_LOCAL_BYTES {
                            "srx-llm-local"
                        } else {
                            "llama-server"
                        };
                        (Some(eng.to_owned()), Some(r.model_sha256.clone()))
                    }
                    None => (None, None),
                };
                drop(res_guard);
                let current_mode = state
                    .engine_mode
                    .lock()
                    .map(|g| *g)
                    .unwrap_or(LlmEngineMode::Interop);
                let mode = match current_mode {
                    LlmEngineMode::Interop => "interop",
                    LlmEngineMode::LocalInfer => "local_infer",
                };
                let pressure_level = state.last_pressure.lock().ok().and_then(|g| *g);
                let active_grants = state
                    .active_grants
                    .lock()
                    .map(|g| u32::try_from(g.len()).unwrap_or(u32::MAX))
                    .unwrap_or(0);
                let (active_device, kv_backend, kv_quant, kv_cache_bytes) =
                    if active_engine.is_some() {
                        let dev = state.active_device.lock().ok().and_then(|g| g.clone());
                        let (kb, kq, kbytes) = state
                            .kv_telemetry
                            .lock()
                            .ok()
                            .map(|kv| {
                                (
                                    kv.kv_backend.clone(),
                                    kv.kv_quant.clone(),
                                    kv.kv_cache_bytes,
                                )
                            })
                            .unwrap_or((None, None, None));
                        (dev, kb, kq, kbytes)
                    } else {
                        (None, None, None, None)
                    };
                let resp = LlmStatusResponse {
                    mode: mode.to_owned(),
                    local_infer: current_mode == LlmEngineMode::LocalInfer,
                    active_engine,
                    resident_model_sha256: resident_sha,
                    pressure_level,
                    active_grants,
                    active_device,
                    kv_backend,
                    kv_quant,
                    kv_cache_bytes,
                };
                send_json_reply(&state.client, kind, req_id, &resp).await;
            }
            CMD_LLM_DOCTOR_LOCAL => {
                let discovered = LocalEndpointProbe::default().probe_all().await;
                let engines: Vec<String> = discovered
                    .into_iter()
                    .map(|e| format!("{}:{}", e.engine, e.port))
                    .collect();
                let resp = DoctorLocalResponse {
                    total_mib: 0,
                    available_mib: 0,
                    discovered_engines: engines,
                    cas_model_count: state.cas.model_count(),
                };
                send_json_reply(&state.client, kind, req_id, &resp).await;
            }
            CMD_LLM_ROUTE_EXPLAIN => {
                let Ok(req) = serde_json::from_slice::<RouteExplainRequest>(&frame.env.body_bytes)
                else {
                    send_err_reply(
                        &state.client,
                        kind,
                        req_id,
                        "bad_request",
                        "invalid route explain request",
                    )
                    .await;
                    return;
                };
                if (req.egress_tier as u8) > (state.egress_ceiling as u8) {
                    send_json_reply(
                        &state.client,
                        kind,
                        req_id,
                        &RouteExplainResponse {
                            decision: "deny".to_owned(),
                            reason: "egress_tier exceeds daemon ceiling".to_owned(),
                        },
                    )
                    .await;
                    return;
                }
                let resident_wid = state.resident.lock().await.as_ref().map(|r| r.worker_id);
                let current_mode = state
                    .engine_mode
                    .lock()
                    .map(|g| *g)
                    .unwrap_or(LlmEngineMode::Interop);
                let available_local = if resident_wid.is_some() || state.cas.model_count() > 0 {
                    Some((RuntimeClass::SupervisedAirgap, EngineKind::LlamaServer))
                } else {
                    let discovered = LocalEndpointProbe::default().probe_all().await;
                    discovered.first().and_then(|e| {
                        EngineKind::parse_slug(&e.engine).map(|k| (e.runtime_class, k))
                    })
                };
                let has_distinct = state
                    .active_grants
                    .lock()
                    .map(|g| g.len() > 1)
                    .unwrap_or(false);
                let decision = select_route(
                    req.intent,
                    req.egress_tier,
                    available_local,
                    has_distinct,
                    None,
                    state.standard_profile,
                    srx_proto::MeshPrivateScope::LocalOnly,
                );
                let (dec_str, reason) = match decision {
                    RouteDecision::Local(class, eng) => {
                        if class == RuntimeClass::SupervisedAirgap {
                            let slug = supervised_engine_slug(resident_wid, current_mode);
                            (
                                format!("local:{slug}"),
                                format!("selected {class:?} {slug}"),
                            )
                        } else {
                            (
                                format!("local:{}", eng.as_str()),
                                format!("selected {class:?} {}", eng.as_str()),
                            )
                        }
                    }
                    RouteDecision::LanVpn(ep) => {
                        ("lan_vpn".to_owned(), format!("lan endpoint {ep}"))
                    }
                    RouteDecision::CloudProxy => {
                        ("cloud_proxy".to_owned(), "remote proxy fallback".to_owned())
                    }
                    RouteDecision::AvailabilityHold { reason } => {
                        ("availability_hold".to_owned(), format!("hold:{reason:?}"))
                    }
                    RouteDecision::Hold(r) => ("hold".to_owned(), r),
                    RouteDecision::Deny(r) => ("deny".to_owned(), r),
                };
                send_json_reply(
                    &state.client,
                    kind,
                    req_id,
                    &RouteExplainResponse {
                        decision: dec_str,
                        reason,
                    },
                )
                .await;
            }
            CMD_LLM_MODEL_IMPORT => {
                let Ok(req) = serde_json::from_slice::<ModelImportRequest>(&frame.env.body_bytes)
                else {
                    send_err_reply(
                        &state.client,
                        kind,
                        req_id,
                        "bad_request",
                        "invalid model import request",
                    )
                    .await;
                    return;
                };
                let cas = state.cas.clone();
                let res = tokio::task::spawn_blocking(move || match req.move_from_staging {
                    Some(staged) => cas.import_from_staging(std::path::Path::new(&staged)),
                    None => cas.import(std::path::Path::new(&req.source_path)),
                })
                .await;
                match res {
                    Ok(Ok(resp)) => send_json_reply(&state.client, kind, req_id, &resp).await,
                    Ok(Err(err @ LlmError::InsufficientMemory { .. })) => {
                        send_err_reply(
                            &state.client,
                            kind,
                            req_id,
                            "insufficient_memory",
                            &err.to_string(),
                        )
                        .await;
                    }
                    Ok(Err(err @ LlmError::WeightDigestMismatch { .. })) => {
                        send_err_reply(
                            &state.client,
                            kind,
                            req_id,
                            "weight_digest_mismatch",
                            &err.to_string(),
                        )
                        .await;
                    }
                    Ok(Err(err)) => {
                        send_err_reply(
                            &state.client,
                            kind,
                            req_id,
                            "bad_request",
                            &err.to_string(),
                        )
                        .await;
                    }
                    Err(e) => {
                        send_err_reply(
                            &state.client,
                            kind,
                            req_id,
                            "worker_crashed",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            CMD_LLM_RESET_QUARANTINE => {
                let Ok(req) =
                    serde_json::from_slice::<ResetQuarantineRequest>(&frame.env.body_bytes)
                else {
                    send_err_reply(
                        &state.client,
                        kind,
                        req_id,
                        "bad_request",
                        "invalid reset request",
                    )
                    .await;
                    return;
                };
                let mut reset = false;
                if let Some(aid) = req.account_id {
                    reset |= state.pool.reset_account_by_id(aid).await;
                }
                if req.account_id.is_none() || req.worker_id == Some(WORKER_ID_LLM_LOCAL_BYTES) {
                    reset |= state
                        .local_crash_breaker
                        .lock()
                        .ok()
                        .is_some_and(|mut b| b.reset());
                }
                send_json_reply(
                    &state.client,
                    kind,
                    req_id,
                    &serde_json::json!({ "reset": reset }),
                )
                .await;
            }
            CMD_LLM_CANCEL => {
                #[derive(serde::Deserialize)]
                struct CancelBody {
                    req_id: u64,
                }
                let Ok(body) = serde_json::from_slice::<CancelBody>(&frame.env.body_bytes) else {
                    send_err_reply(
                        &state.client,
                        kind,
                        req_id,
                        "bad_request",
                        "invalid cancel payload",
                    )
                    .await;
                    return;
                };
                let removed = state
                    .active_cancels
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&body.req_id));
                let cancelled = if let Some(tok) = removed {
                    tok.cancel();
                    send_err_reply(
                        &state.client,
                        CMD_LLM_INFER,
                        Some(body.req_id),
                        "stream_cancelled",
                        "stream cancelled by caller",
                    )
                    .await;
                    true
                } else {
                    false
                };
                send_json_reply(
                    &state.client,
                    kind,
                    req_id,
                    &serde_json::json!({ "cancelled": cancelled }),
                )
                .await;
            }
            CMD_LLM_ROLLBACK => {
                let Ok(rb) = serde_json::from_slice::<RollbackRequest>(&frame.env.body_bytes)
                else {
                    send_err_reply(
                        &state.client,
                        kind,
                        req_id,
                        "bad_request",
                        "invalid RollbackRequest",
                    )
                    .await;
                    return;
                };
                let target_wid = match rb.target {
                    LlmEngineMode::Interop => WORKER_ID_LLAMA_SERVER_BYTES,
                    LlmEngineMode::LocalInfer => WORKER_ID_LLM_LOCAL_BYTES,
                };
                {
                    let mut res_guard = state.resident.lock().await;
                    if let Some(res) = res_guard
                        .as_ref()
                        .filter(|r| r.worker_id != target_wid)
                        .cloned()
                    {
                        *res_guard = None;
                        clear_worker_telemetry(&state);
                        drop(res_guard);
                        let _: Result<serde_json::Value, _> = state
                            .client
                            .call_json(
                                CMD_SUP_STOP_WORKER,
                                &serde_json::json!({ "worker_id": res.worker_id, "grace_ms": 2000u64 }),
                            )
                            .await;
                        let _: Result<serde_json::Value, _> = state
                            .client
                            .call_json(
                                CMD_LEASE_RELEASE,
                                &serde_json::json!({ "grant_id": res.grant_id }),
                            )
                            .await;
                        if let Ok(mut g) = state.active_grants.lock() {
                            g.remove(&res.worker_id);
                        }
                    } else {
                        drop(res_guard);
                    }
                }
                if let Ok(mut b) = state.local_crash_breaker.lock() {
                    b.reset();
                }
                if let Ok(mut m) = state.engine_mode.lock() {
                    *m = rb.target;
                }
                let active_engine = match rb.target {
                    LlmEngineMode::Interop => "interop",
                    LlmEngineMode::LocalInfer => "local_infer",
                };
                send_json_reply(
                    &state.client,
                    kind,
                    req_id,
                    &serde_json::json!({ "active_engine": active_engine }),
                )
                .await;
            }
            CMD_LLM_INFER => {
                handle_infer(state, frame.env.body_bytes, req_id).await;
            }
            _ => {
                send_err_reply(
                    &state.client,
                    kind,
                    req_id,
                    "bad_request",
                    &format!("unsupported command {kind:#06x}"),
                )
                .await;
            }
        }
    }

    async fn handle_pressure_push(state: &ServeState, body_bytes: &[u8]) {
        #[derive(serde::Deserialize)]
        struct PushBody {
            level: PressureLevel,
            revoke: Vec<[u8; 16]>,
            #[serde(default)]
            advisory_reclaim: bool,
        }
        let Ok(push) = serde_json::from_slice::<PushBody>(body_bytes) else {
            return;
        };
        if let Ok(mut lp) = state.last_pressure.lock() {
            *lp = Some(push.level);
        }
        for wid in &push.revoke {
            let grant_id_opt = state
                .active_grants
                .lock()
                .ok()
                .and_then(|g| g.get(wid).copied());
            if *wid == WORKER_ID_LLAMA_SERVER_BYTES {
                let res_snap = state.resident.lock().await.clone();
                if let Some(res) = res_snap
                    && res.worker_id == *wid
                    && let Ok(c) = HyperLocalClient::new(
                        res.endpoint_url
                            .clone()
                            .unwrap_or_else(|| "http://localhost".to_owned()),
                        EngineKind::LlamaServer,
                        res.uds_path.clone(),
                        None,
                        res.api_key.clone(),
                        0,
                    )
                {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(2), c.soft_unload(2_000)).await;
                }
                let _: Result<serde_json::Value, _> = state
                    .client
                    .call_json(
                        CMD_SUP_STOP_WORKER,
                        &serde_json::json!({ "worker_id": wid, "grace_ms": 2000u64 }),
                    )
                    .await;
                if let Some(gid) = grant_id_opt {
                    let _: Result<serde_json::Value, _> = state
                        .client
                        .call_json(CMD_LEASE_RELEASE, &serde_json::json!({ "grant_id": gid }))
                        .await;
                }
            } else if *wid == WORKER_ID_LLM_LOCAL_BYTES {
                let mut released = false;
                if let Some(gid) = grant_id_opt {
                    let ack_res: Result<LeaseRevokeAck, _> = tokio::time::timeout(
                        Duration::from_secs(2),
                        state.client.call_json(
                            CMD_WORKER_LEASE_REVOKE,
                            &LeaseRevoke {
                                grant_id: gid,
                                grace_ms: 2_000,
                            },
                        ),
                    )
                    .await
                    .unwrap_or(Err(LlmError::UnloadTimeout { timeout_ms: 2_000 }));
                    released = ack_res.is_ok_and(|a| a.released);
                }
                if !released {
                    let _: Result<serde_json::Value, _> = state
                        .client
                        .call_json(
                            CMD_SUP_STOP_WORKER,
                            &serde_json::json!({ "worker_id": wid, "grace_ms": 2000u64 }),
                        )
                        .await;
                }
                if let Some(gid) = grant_id_opt {
                    let _: Result<serde_json::Value, _> = state
                        .client
                        .call_json(CMD_LEASE_RELEASE, &serde_json::json!({ "grant_id": gid }))
                        .await;
                }
            }
            if let Ok(mut g) = state.active_grants.lock() {
                g.remove(wid);
            }
            let mut res_guard = state.resident.lock().await;
            if res_guard.as_ref().is_some_and(|r| r.worker_id == *wid) {
                *res_guard = None;
                clear_worker_telemetry(state);
            }
        }

        if push.advisory_reclaim {
            let local_held = state
                .active_grants
                .lock()
                .ok()
                .is_some_and(|g| g.contains_key(&WORKER_ID_LLM_LOCAL_BYTES))
                && !push.revoke.contains(&WORKER_ID_LLM_LOCAL_BYTES);
            if local_held {
                let _: Result<LeaseRevokeAck, _> = state
                    .client
                    .call_json(
                        CMD_WORKER_LEASE_REVOKE,
                        &LeaseRevoke {
                            grant_id: [0u8; 16],
                            grace_ms: 0,
                        },
                    )
                    .await;
            }
        }
    }

    async fn handle_infer(state: Arc<ServeState>, body_bytes: Vec<u8>, orig_req_id: Option<u64>) {
        let Ok(req) = serde_json::from_slice::<LlmInferRequest>(&body_bytes) else {
            send_err_reply(
                &state.client,
                CMD_LLM_INFER,
                orig_req_id,
                "bad_request",
                "invalid LlmInferRequest",
            )
            .await;
            return;
        };
        let req_id = req.req_id;
        if req.prompt.len() > MAX_INFER_PROMPT_BYTES {
            send_err_reply(
                &state.client,
                CMD_LLM_INFER,
                Some(req_id),
                "bad_request",
                "prompt exceeds 4 MiB cap",
            )
            .await;
            return;
        }
        if (req.egress_tier as u8) > (state.egress_ceiling as u8) {
            send_err_reply(
                &state.client,
                CMD_LLM_INFER,
                Some(req_id),
                "airgap_blocked",
                "egress_tier exceeds ceiling",
            )
            .await;
            return;
        }

        let cancel = CancelToken::new();
        let insert_err = match state.active_cancels.lock() {
            Ok(mut m) => {
                if m.contains_key(&req_id) {
                    Some("duplicate in-flight req_id")
                } else if m.len() >= MAX_ACTIVE_CANCELS {
                    Some("too many active inference requests")
                } else {
                    m.insert(req_id, cancel.clone());
                    None
                }
            }
            Err(_) => Some("active cancel ledger poisoned"),
        };
        if let Some(msg) = insert_err {
            send_err_reply(
                &state.client,
                CMD_LLM_INFER,
                Some(req_id),
                "bad_request",
                msg,
            )
            .await;
            return;
        }
        let _cancel_guard = ActiveCancelGuard {
            state: Arc::clone(&state),
            req_id,
            cancel: cancel.clone(),
        };
        if req.intent == ModelIntent::EditPredict {
            let _ = cancel_all_foreground(&state.fg_cancels, &state.router);
        } else if is_foreground_intent(req.intent)
            && let Ok(mut fg) = state.fg_cancels.lock()
        {
            fg.insert(req_id, cancel.clone());
        }

        let has_distinct = state
            .active_grants
            .lock()
            .map(|g| g.len() > 1)
            .unwrap_or(false);
        let available_local = if state.cas.model_count() > 0 {
            Some((RuntimeClass::SupervisedAirgap, EngineKind::LlamaServer))
        } else {
            let discovered = LocalEndpointProbe::default().probe_all().await;
            discovered
                .first()
                .and_then(|e| EngineKind::parse_slug(&e.engine).map(|k| (e.runtime_class, k)))
        };

        let decision = select_route(
            req.intent,
            req.egress_tier,
            available_local,
            has_distinct,
            None,
            state.standard_profile,
            srx_proto::MeshPrivateScope::LocalOnly,
        );

        let transport = match decision {
            RouteDecision::Local(RuntimeClass::SupervisedAirgap, _)
            | RouteDecision::Local(RuntimeClass::PersonalMeshSupervised, _) => {
                match ensure_supervised_worker(&state, &req.model_id).await {
                    Ok(t) => t,
                    Err((code, msg)) => {
                        if state
                            .active_cancels
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&req_id))
                            .is_some()
                        {
                            send_err_reply(&state.client, CMD_LLM_INFER, Some(req_id), &code, &msg)
                                .await;
                        }
                        return;
                    }
                }
            }
            RouteDecision::Local(RuntimeClass::DiscoveredBestEffort, kind) => {
                let discovered = LocalEndpointProbe::default().probe_all().await;
                let Some(eng) = discovered
                    .into_iter()
                    .find(|e| EngineKind::parse_slug(&e.engine) == Some(kind))
                else {
                    if state
                        .active_cancels
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&req_id))
                        .is_some()
                    {
                        send_err_reply(
                            &state.client,
                            CMD_LLM_INFER,
                            Some(req_id),
                            "llm_unavailable",
                            "discovered engine vanished",
                        )
                        .await;
                    }
                    return;
                };
                #[derive(serde::Deserialize)]
                struct VerifyPortResp {
                    exe_path: Option<String>,
                }
                let verify_res: Result<VerifyPortResp, _> = state
                    .client
                    .call_json(
                        CMD_SUP_VERIFY_PORT,
                        &serde_json::json!({ "port": eng.port }),
                    )
                    .await;
                let verified_ok = match verify_res {
                    Ok(v) => {
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        {
                            v.exe_path.is_some_and(|p| {
                                !p.trim().is_empty() && !p.chars().any(char::is_control)
                            })
                        }
                        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                        {
                            let _ = v.exe_path;
                            true
                        }
                    }
                    Err(_) => false,
                };
                if !verified_ok {
                    if state
                        .active_cancels
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&req_id))
                        .is_some()
                    {
                        send_err_reply(
                            &state.client,
                            CMD_LLM_INFER,
                            Some(req_id),
                            "llm_unavailable",
                            "discovered local port verification failed",
                        )
                        .await;
                    }
                    return;
                }
                let url = if eng.host.contains(':') {
                    format!("http://[{}]:{}", eng.host, eng.port)
                } else {
                    format!("http://{}:{}", eng.host, eng.port)
                };
                match HyperLocalClient::new(url, kind, None, None, None, 0) {
                    Ok(c) => SupervisedTransport::Http(c),
                    Err(e) => {
                        if state
                            .active_cancels
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&req_id))
                            .is_some()
                        {
                            send_err_reply(
                                &state.client,
                                CMD_LLM_INFER,
                                Some(req_id),
                                "llm_unavailable",
                                &e.to_string(),
                            )
                            .await;
                        }
                        return;
                    }
                }
            }
            RouteDecision::AvailabilityHold { reason } => {
                if state
                    .active_cancels
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&req_id))
                    .is_some()
                {
                    send_err_reply(
                        &state.client,
                        CMD_LLM_INFER,
                        Some(req_id),
                        "availability_hold",
                        &format!("{reason:?}"),
                    )
                    .await;
                }
                return;
            }
            RouteDecision::Hold(reason) | RouteDecision::Deny(reason) => {
                if state
                    .active_cancels
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&req_id))
                    .is_some()
                {
                    send_err_reply(
                        &state.client,
                        CMD_LLM_INFER,
                        Some(req_id),
                        "airgap_blocked",
                        &reason,
                    )
                    .await;
                }
                return;
            }
            RouteDecision::LanVpn(_) | RouteDecision::CloudProxy => {
                if state
                    .active_cancels
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&req_id))
                    .is_some()
                {
                    send_err_reply(
                        &state.client,
                        CMD_LLM_INFER,
                        Some(req_id),
                        "policy_denied",
                        "outbound proxy transport is deferred past Phase 1",
                    )
                    .await;
                }
                return;
            }
        };

        let grammar = match req.grammar_json {
            Some(s) if !s.is_empty() => GrammarConstraint::JsonSchema(s),
            _ => GrammarConstraint::None,
        };
        let started = std::time::Instant::now();
        let mut last_usage: Option<srx_llm::LlmUsage> = None;
        let is_local_pipe = matches!(&transport, SupervisedTransport::LocalPipe);
        let resolved_prefix_hash = req
            .prefix_hash
            .map(|b| BlobDigest(ContentDigest(b)))
            .unwrap_or_else(|| BlobDigest(ContentDigest::compute(req.prompt.as_bytes())));
        match transport {
            SupervisedTransport::Http(transport_client) => {
                let messages_json =
                    serde_json::json!([{ "role": "user", "content": req.prompt }]).to_string();
                let llm_req = LlmRequest {
                    session: SessionId(req.session),
                    idempotency_key: derive_idem_key(&state.boot_nonce, &req.session, req_id),
                    prefix_hash: resolved_prefix_hash,
                    model_id: req.model_id,
                    intent: req.intent,
                    cache_retention: req.cache_retention,
                    grammar,
                    max_output_tokens: req.max_tokens,
                    messages_json,
                    declassification_receipt_b64: req.declassification_receipt_b64,
                    upstream_host: req.upstream_host,
                    upstream_scheme: req.upstream_scheme,
                    upstream_path: None,
                    wire_protocol: None,
                    trace_ctx: None,
                };
                let mut rx = match transport_client
                    .stream(
                        &AccountHandle("supervised-local".to_owned()),
                        llm_req,
                        cancel,
                    )
                    .await
                {
                    Ok(rx) => rx,
                    Err(err) => {
                        if state
                            .active_cancels
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&req_id))
                            .is_some()
                        {
                            send_err_reply(
                                &state.client,
                                CMD_LLM_INFER,
                                Some(req_id),
                                "llm_unavailable",
                                &err.to_string(),
                            )
                            .await;
                        }
                        return;
                    }
                };

                while let Some(item) = rx.recv().await {
                    match item {
                        Ok(chunk) => {
                            if let Some(ref u) = chunk.usage {
                                accumulate_stream_usage(&mut last_usage, u);
                            }
                            if chunk.done {
                                if state
                                    .active_cancels
                                    .lock()
                                    .ok()
                                    .and_then(|mut m| m.remove(&req_id))
                                    .is_some()
                                {
                                    send_json_reply(
                                        &state.client,
                                        CMD_LLM_INFER,
                                        Some(req_id),
                                        &LlmInferChunk { req_id, chunk },
                                    )
                                    .await;
                                }
                                break;
                            }
                            send_json_reply(
                                &state.client,
                                CMD_LLM_INFER,
                                Some(req_id),
                                &LlmInferChunk { req_id, chunk },
                            )
                            .await;
                        }
                        Err(LlmError::StreamCancelled) => {
                            if state
                                .active_cancels
                                .lock()
                                .ok()
                                .and_then(|mut m| m.remove(&req_id))
                                .is_some()
                            {
                                send_err_reply(
                                    &state.client,
                                    CMD_LLM_INFER,
                                    Some(req_id),
                                    "stream_cancelled",
                                    "stream cancelled",
                                )
                                .await;
                            }
                            break;
                        }
                        Err(err) => {
                            if state
                                .active_cancels
                                .lock()
                                .ok()
                                .and_then(|mut m| m.remove(&req_id))
                                .is_some()
                            {
                                send_err_reply(
                                    &state.client,
                                    CMD_LLM_INFER,
                                    Some(req_id),
                                    "llm_unavailable",
                                    &err.to_string(),
                                )
                                .await;
                            }
                            break;
                        }
                    }
                }
            }
            SupervisedTransport::LocalPipe => {
                let worker_req = WorkerInferReq {
                    req_id: 0,
                    model_label: req.model_id.clone(),
                    prompt: req.prompt.clone(),
                    grammar,
                    max_tokens: req.max_tokens,
                    intent: req.intent,
                    cache_retention: req.cache_retention,
                    trace_ctx: None,
                };
                let mut pipe_stream = match state.client.call_worker_infer_stream(worker_req).await
                {
                    Ok(s) => s,
                    Err(err) => {
                        if state
                            .active_cancels
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&req_id))
                            .is_some()
                        {
                            send_err_reply(
                                &state.client,
                                CMD_LLM_INFER,
                                Some(req_id),
                                "llm_unavailable",
                                &err.to_string(),
                            )
                            .await;
                        }
                        return;
                    }
                };
                let pipe_req_id = pipe_stream.req_id;
                loop {
                    tokio::select! {
                        () = cancel.cancelled() => {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(200),
                                state.client.call_json::<_, serde_json::Value>(
                                    CMD_WORKER_CANCEL,
                                    &serde_json::json!({ "req_id": pipe_req_id }),
                                ),
                            )
                            .await;
                            if state
                                .active_cancels
                                .lock()
                                .ok()
                                .and_then(|mut m| m.remove(&req_id))
                                .is_some()
                            {
                                send_err_reply(
                                    &state.client,
                                    CMD_LLM_INFER,
                                    Some(req_id),
                                    "stream_cancelled",
                                    "stream cancelled",
                                )
                                .await;
                            }
                            break;
                        }
                        maybe_frame = pipe_stream.rx.recv() => {
                            match maybe_frame {
                                Some(wf) if wf.flags.contains(FrameFlags::ERROR) => {
                                    let err = serde_json::from_slice::<ErrorPayload>(&wf.env.body_bytes)
                                        .unwrap_or_else(|_| ErrorPayload {
                                            code: "llm_unavailable".to_owned(),
                                            message: String::from_utf8_lossy(&wf.env.body_bytes).into_owned(),
                                        });
                                    if err.code == "worker_crashed" || err.code == "worker_not_running" {
                                        let mut res_guard = state.resident.lock().await;
                                        if res_guard.as_ref().is_some_and(|r| r.worker_id == WORKER_ID_LLM_LOCAL_BYTES) {
                                            *res_guard = None;
                                        }
                                        drop(res_guard);
                                        if let Ok(mut g) = state.active_grants.lock() {
                                            g.remove(&WORKER_ID_LLM_LOCAL_BYTES);
                                        }
                                        let _ = handle_local_pipe_crash(&state, now_ns());
                                    }
                                    if state
                                        .active_cancels
                                        .lock()
                                        .ok()
                                        .and_then(|mut m| m.remove(&req_id))
                                        .is_some()
                                    {
                                        send_err_reply(
                                            &state.client,
                                            CMD_LLM_INFER,
                                            Some(req_id),
                                            &err.code,
                                            &err.message,
                                        )
                                        .await;
                                    }
                                    break;
                                }
                                Some(wf) => {
                                    let Ok(chunk) = serde_json::from_slice::<StreamChunk>(&wf.env.body_bytes) else {
                                        if state
                                            .active_cancels
                                            .lock()
                                            .ok()
                                            .and_then(|mut m| m.remove(&req_id))
                                            .is_some()
                                        {
                                            send_err_reply(
                                                &state.client,
                                                CMD_LLM_INFER,
                                                Some(req_id),
                                                "llm_unavailable",
                                                "invalid StreamChunk from srx-llm-local",
                                            )
                                            .await;
                                        }
                                        break;
                                    };
                                    if let Some(ref u) = chunk.usage {
                                        accumulate_stream_usage(&mut last_usage, u);
                                    }
                                    if chunk.done {
                                        if let Ok(mut b) = state.local_crash_breaker.lock() {
                                            b.reset();
                                        }
                                        if state
                                            .active_cancels
                                            .lock()
                                            .ok()
                                            .and_then(|mut m| m.remove(&req_id))
                                            .is_some()
                                        {
                                            send_json_reply(
                                                &state.client,
                                                CMD_LLM_INFER,
                                                Some(req_id),
                                                &LlmInferChunk { req_id, chunk },
                                            )
                                            .await;
                                        }
                                        break;
                                    }
                                    send_json_reply(
                                        &state.client,
                                        CMD_LLM_INFER,
                                        Some(req_id),
                                        &LlmInferChunk { req_id, chunk },
                                    )
                                    .await;
                                }
                                None => {
                                    let mut res_guard = state.resident.lock().await;
                                    if res_guard.as_ref().is_some_and(|r| r.worker_id == WORKER_ID_LLM_LOCAL_BYTES) {
                                        *res_guard = None;
                                    }
                                    drop(res_guard);
                                    if let Ok(mut g) = state.active_grants.lock() {
                                        g.remove(&WORKER_ID_LLM_LOCAL_BYTES);
                                    }
                                    let _ = handle_local_pipe_crash(&state, now_ns());
                                    if state
                                        .active_cancels
                                        .lock()
                                        .ok()
                                        .and_then(|mut m| m.remove(&req_id))
                                        .is_some()
                                    {
                                        send_err_reply(
                                            &state.client,
                                            CMD_LLM_INFER,
                                            Some(req_id),
                                            "llm_unavailable",
                                            "srx-llm-local stream closed unexpectedly",
                                        )
                                        .await;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        let active_device = state.active_device.lock().ok().and_then(|g| g.clone());
        let (kv_backend, kv_quant, kv_cache_bytes) = if is_local_pipe {
            state
                .kv_telemetry
                .lock()
                .ok()
                .map(|kv| {
                    (
                        kv.kv_backend.clone(),
                        kv.kv_quant.clone(),
                        kv.kv_cache_bytes,
                    )
                })
                .unwrap_or((None, None, None))
        } else {
            (None, None, None)
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let receipt = build_compute_receipt(
            *uuid_v4_like_bytes(req_id, &req.session),
            derive_idem_key(&state.boot_nonce, &req.session, req_id).0,
            resolved_prefix_hash.0.0,
            req.intent,
            req.cache_retention,
            is_local_pipe,
            active_device.as_deref(),
            kv_backend.as_deref(),
            kv_quant.as_deref(),
            kv_cache_bytes,
            last_usage.as_ref(),
            elapsed_ms,
            now_ns(),
        );
        let mut flush_now = false;
        if let Ok(mut buf) = state.receipt_buf.lock() {
            if buf.len() >= MAX_RECEIPT_BUF {
                buf.remove(0);
            }
            buf.push(receipt);
            flush_now = req.intent != ModelIntent::EditPredict || buf.len() >= 50;
        }
        if flush_now {
            flush_receipts(&state).await;
        }
    }

    fn accumulate_stream_usage(acc: &mut Option<srx_llm::LlmUsage>, delta: &srx_llm::LlmUsage) {
        if let Some(existing) = acc {
            srx_llm::merge_stream_usage(existing, delta);
        } else {
            *acc = Some(delta.clone());
        }
    }

    const fn intent_target_id(intent: ModelIntent) -> &'static str {
        match intent {
            ModelIntent::EditPredict => "edit_predict",
            ModelIntent::Quick => "quick",
            ModelIntent::Standard => "standard",
            ModelIntent::Deep => "deep",
            ModelIntent::Verify => "verify",
            ModelIntent::LocalPrivate => "local_private",
        }
    }

    fn hex_bytes_32(bytes: &[u8; 32]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(64);
        for b in bytes {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    const fn resolve_kv_slot_id(
        intent: ModelIntent,
        retention: CacheRetention,
        is_local_pipe: bool,
    ) -> Option<u8> {
        if !is_local_pipe || matches!(retention, CacheRetention::None) {
            None
        } else if matches!(intent, ModelIntent::EditPredict) {
            Some(0)
        } else {
            Some(1)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_compute_receipt(
        receipt_id: [u8; 16],
        idempotency_key: [u8; 16],
        request_digest: [u8; 32],
        intent: ModelIntent,
        retention: CacheRetention,
        is_local_pipe: bool,
        active_device: Option<&str>,
        kv_backend: Option<&str>,
        kv_quant: Option<&str>,
        kv_cache_bytes: Option<u64>,
        last_usage: Option<&srx_llm::LlmUsage>,
        elapsed_ms: u64,
        created_ns: i64,
    ) -> ComputeReceiptDto {
        let kv_slot_id = resolve_kv_slot_id(intent, retention, is_local_pipe);
        let prefix_hash_hex = hex_bytes_32(&request_digest);
        let ext_jcs = match last_usage {
            Some(u) => serde_json::json!({
                "active_device": active_device,
                "cache_creation_input_tokens": u.cache_creation_input_tokens,
                "cache_miss_reason": u.cache_miss_reason,
                "cached_input_tokens": u.cached_input_tokens,
                "input_tokens": u.input_tokens,
                "kv_backend": kv_backend,
                "kv_cache_bytes": kv_cache_bytes,
                "kv_quant": kv_quant,
                "kv_slot_id": kv_slot_id,
                "output_tokens": u.output_tokens,
                "prefix_hash_hex": prefix_hash_hex,
            })
            .to_string(),
            None => serde_json::json!({
                "active_device": active_device,
                "kv_backend": kv_backend,
                "kv_cache_bytes": kv_cache_bytes,
                "kv_quant": kv_quant,
                "kv_slot_id": kv_slot_id,
                "prefix_hash_hex": prefix_hash_hex,
            })
            .to_string(),
        };
        ComputeReceiptDto {
            receipt_id,
            idempotency_key,
            request_digest,
            change_id: [0u8; 16],
            target_id: intent_target_id(intent).to_owned(),
            input_digest: [0u8; 32],
            duration_ms: elapsed_ms,
            llm_ms: elapsed_ms,
            cost_micro_usd: last_usage.map_or(0, |u| u.estimated_usd_micros),
            ext_jcs,
            created_ns,
        }
    }

    fn uuid_v4_like_bytes(req_id: u64, session: &[u8; 16]) -> Box<[u8; 16]> {
        let mut h = Sha256::new();
        h.update(req_id.to_le_bytes());
        h.update(session);
        h.update(now_ns().to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Box::new(out)
    }

    async fn ensure_supervised_worker(
        state: &ServeState,
        model_id: &str,
    ) -> Result<SupervisedTransport, (String, String)> {
        let (sha256, model_path) =
            if model_id.len() == 64 && model_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                (
                    model_id.to_ascii_lowercase(),
                    state.cas.model_path(&model_id.to_ascii_lowercase()),
                )
            } else {
                state
                    .cas
                    .default_model()
                    .ok_or_else(|| ("bad_request".to_owned(), "no CAS model imported".to_owned()))?
            };
        let sidecar = verify_model(&model_path)
            .map_err(|e| ("weight_digest_mismatch".to_owned(), e.to_string()))?;
        let preferred_dev: Option<String> = state.active_device.lock().ok().and_then(|g| g.clone());
        let cal_store = srx_llm::fit::default_calibration_path()
            .and_then(|cp| srx_llm::fit::CalibrationStore::load(&cp).ok());
        let estimated_mib = srx_llm::fit::predict_fit_calibrated_with_kv_quant(
            &model_path,
            8_192,
            u32::MAX,
            srx_llm::fit::DEFAULT_BANDWIDTH_GB_S,
            preferred_dev.as_deref(),
            state.kv_quant,
            cal_store.as_ref(),
        )
        .map(|e| e.total_mib)
        .unwrap_or_else(|_| estimate_model_mib(sidecar.byte_size, 8_192));
        let now = now_ns();
        let current_mode = state
            .engine_mode
            .lock()
            .map(|g| *g)
            .unwrap_or(LlmEngineMode::Interop);
        let preferred_wid = match current_mode {
            LlmEngineMode::LocalInfer => WORKER_ID_LLM_LOCAL_BYTES,
            LlmEngineMode::Interop => WORKER_ID_LLAMA_SERVER_BYTES,
        };

        let mut res_guard = state.resident.lock().await;
        if let Some(ref r) = *res_guard
            && r.worker_id == preferred_wid
            && r.model_sha256 == sha256
            && now.saturating_add(30_000_000_000) < r.expires_ns
        {
            if r.worker_id == WORKER_ID_LLM_LOCAL_BYTES {
                return Ok(SupervisedTransport::LocalPipe);
            }
            return HyperLocalClient::new(
                r.endpoint_url
                    .clone()
                    .unwrap_or_else(|| "http://localhost".to_owned()),
                EngineKind::LlamaServer,
                r.uds_path.clone(),
                None,
                r.api_key.clone(),
                0,
            )
            .map(SupervisedTransport::Http)
            .map_err(|e| ("llm_unavailable".to_owned(), e.to_string()));
        }

        if let Some(old) = res_guard.take() {
            clear_worker_telemetry(state);
            let _: Result<serde_json::Value, _> = state
                .client
                .call_json(
                    CMD_SUP_STOP_WORKER,
                    &serde_json::json!({ "worker_id": old.worker_id, "grace_ms": 2000u64 }),
                )
                .await;
            let _: Result<serde_json::Value, _> = state
                .client
                .call_json(
                    CMD_LEASE_RELEASE,
                    &serde_json::json!({ "grant_id": old.grant_id }),
                )
                .await;
            if let Ok(mut g) = state.active_grants.lock() {
                g.remove(&old.worker_id);
            }
        }

        let model_path_str = model_path.to_string_lossy().into_owned();
        if preferred_wid == WORKER_ID_LLM_LOCAL_BYTES {
            let grant =
                request_lease(&state.client, WORKER_ID_LLM_LOCAL_BYTES, estimated_mib, now).await?;
            if let Ok(mut g) = state.active_grants.lock() {
                g.insert(WORKER_ID_LLM_LOCAL_BYTES, grant.grant_id);
            }
            let spawn_res: Result<serde_json::Value, _> = state
                .client
                .call_json(
                    CMD_SUP_SPAWN_LOCAL,
                    &serde_json::json!({ "model_path": model_path_str }),
                )
                .await;
            let load_ok = if spawn_res.is_ok() {
                let load_res: Result<serde_json::Value, _> = state
                    .client
                    .call_json(
                        CMD_WORKER_LOAD,
                        &serde_json::json!({ "model_path": model_path_str }),
                    )
                    .await;
                if load_res.is_err() {
                    let _: Result<serde_json::Value, _> = state
                        .client
                        .call_json(
                            CMD_SUP_STOP_WORKER,
                            &serde_json::json!({ "worker_id": WORKER_ID_LLM_LOCAL_BYTES, "grace_ms": 2000u64 }),
                        )
                        .await;
                }
                load_res.is_ok()
            } else {
                false
            };
            if load_ok {
                *res_guard = Some(ResidentWorker {
                    worker_id: WORKER_ID_LLM_LOCAL_BYTES,
                    model_sha256: sha256,
                    grant_id: grant.grant_id,
                    expires_ns: grant.expires_ns,
                    endpoint_url: None,
                    uds_path: None,
                    api_key: None,
                });
                return Ok(SupervisedTransport::LocalPipe);
            }
            let _: Result<serde_json::Value, _> = state
                .client
                .call_json(
                    CMD_LEASE_RELEASE,
                    &serde_json::json!({ "grant_id": grant.grant_id }),
                )
                .await;
            if let Ok(mut g) = state.active_grants.lock() {
                g.remove(&WORKER_ID_LLM_LOCAL_BYTES);
            }
            clear_worker_telemetry(state);
        }

        // Spawn supervised llama-server (primary in Interop mode, fallback in LocalInfer).
        let grant = request_lease(
            &state.client,
            WORKER_ID_LLAMA_SERVER_BYTES,
            estimated_mib,
            now,
        )
        .await?;
        if let Ok(mut g) = state.active_grants.lock() {
            g.insert(WORKER_ID_LLAMA_SERVER_BYTES, grant.grant_id);
        }
        let spawn_resp: SpawnLlamaResp = match state
            .client
            .call_json(
                CMD_SUP_SPAWN_LLAMA,
                &serde_json::json!({ "model_path": model_path_str }),
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let _: Result<serde_json::Value, _> = state
                    .client
                    .call_json(
                        CMD_LEASE_RELEASE,
                        &serde_json::json!({ "grant_id": grant.grant_id }),
                    )
                    .await;
                if let Ok(mut g) = state.active_grants.lock() {
                    g.remove(&WORKER_ID_LLAMA_SERVER_BYTES);
                }
                return Err(("llm_unavailable".to_owned(), err.to_string()));
            }
        };
        let resident = ResidentWorker {
            worker_id: WORKER_ID_LLAMA_SERVER_BYTES,
            model_sha256: sha256,
            grant_id: grant.grant_id,
            expires_ns: grant.expires_ns,
            endpoint_url: spawn_resp.endpoint_url.clone(),
            uds_path: spawn_resp.uds_path.clone().map(PathBuf::from),
            api_key: spawn_resp.api_key.clone(),
        };
        let client = match HyperLocalClient::new(
            resident
                .endpoint_url
                .clone()
                .unwrap_or_else(|| "http://localhost".to_owned()),
            EngineKind::LlamaServer,
            resident.uds_path.clone(),
            None,
            resident.api_key.clone(),
            0,
        ) {
            Ok(c) => c,
            Err(e) => {
                let _: Result<serde_json::Value, _> = state
                    .client
                    .call_json(
                        CMD_SUP_STOP_WORKER,
                        &serde_json::json!({ "worker_id": WORKER_ID_LLAMA_SERVER_BYTES, "grace_ms": 2000u64 }),
                    )
                    .await;
                let _: Result<serde_json::Value, _> = state
                    .client
                    .call_json(
                        CMD_LEASE_RELEASE,
                        &serde_json::json!({ "grant_id": grant.grant_id }),
                    )
                    .await;
                if let Ok(mut g) = state.active_grants.lock() {
                    g.remove(&WORKER_ID_LLAMA_SERVER_BYTES);
                }
                return Err(("llm_unavailable".to_owned(), e.to_string()));
            }
        };
        *res_guard = Some(resident);
        Ok(SupervisedTransport::Http(client))
    }

    async fn request_lease(
        client: &SrxdWorkerClient,
        holder_id: [u8; 16],
        estimated_mib: u32,
        now_ns: i64,
    ) -> Result<ResourceGrantDto, (String, String)> {
        let req = ResourceRequestDto {
            holder_id,
            task_id: None,
            priority: 2,
            cpu_rss_bytes: 0,
            gpu_vram_bytes: u64::from(estimated_mib).saturating_mul(1_048_576),
            codec_slots: 0,
            ttl_ns: 300_000_000_000,
            parent_grant_id: None,
            enqueued_ns: now_ns,
            pid: None,
            single_gpu_cap: true,
        };
        let grant_opt: Option<ResourceGrantDto> =
            client
                .call_json(CMD_LEASE_REQUEST, &req)
                .await
                .map_err(|e| ("insufficient_memory".to_owned(), e.to_string()))?;
        grant_opt.ok_or_else(|| {
            (
                "insufficient_memory".to_owned(),
                "resource lease denied by srxd".to_owned(),
            )
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use srx_llm::LlmUsage;
        use srx_proto::CacheMissReason;

        #[test]
        fn compute_receipt_covers_all_intents_with_redacted_cache_telemetry() {
            let digest = [0xabu8; 32];
            let usage = LlmUsage {
                input_tokens: 120,
                cached_input_tokens: 96,
                cache_creation_input_tokens: 24,
                output_tokens: 16,
                cache_miss_reason: Some(CacheMissReason::CacheRetentionNone),
                estimated_usd_micros: 42,
            };

            let r_quick = build_compute_receipt(
                [1u8; 16],
                [2u8; 16],
                digest,
                ModelIntent::Quick,
                CacheRetention::Default,
                true,
                Some("metal"),
                Some("native"),
                Some("Q8_0"),
                Some(4096),
                Some(&usage),
                123,
                456,
            );
            assert_eq!(r_quick.target_id, "quick");
            assert_eq!(r_quick.cost_micro_usd, 42);
            let j_quick: serde_json::Value = serde_json::from_str(&r_quick.ext_jcs)
                .unwrap_or_else(|e| panic!("invalid ext_jcs: {e}"));
            assert_eq!(j_quick["kv_slot_id"], 1);
            assert_eq!(j_quick["kv_backend"], "native");
            assert_eq!(j_quick["kv_quant"], "Q8_0");
            assert_eq!(j_quick["kv_cache_bytes"], 4096);
            assert_eq!(j_quick["cached_input_tokens"], 96);
            assert_eq!(j_quick["input_tokens"], 120);
            assert_eq!(j_quick["output_tokens"], 16);
            assert_eq!(j_quick["prefix_hash_hex"].as_str().map(str::len), Some(64));
            assert!(!r_quick.ext_jcs.contains("prompt"));

            let r_eph = build_compute_receipt(
                [3u8; 16],
                [4u8; 16],
                digest,
                ModelIntent::Quick,
                CacheRetention::None,
                true,
                Some("metal"),
                Some("native"),
                Some("Q8_0"),
                Some(4096),
                Some(&usage),
                50,
                60,
            );
            let j_eph: serde_json::Value = serde_json::from_str(&r_eph.ext_jcs)
                .unwrap_or_else(|e| panic!("invalid ext_jcs: {e}"));
            assert!(j_eph["kv_slot_id"].is_null());

            let r_remote = build_compute_receipt(
                [5u8; 16],
                [6u8; 16],
                digest,
                ModelIntent::EditPredict,
                CacheRetention::Default,
                false,
                None,
                None,
                None,
                None,
                None,
                10,
                20,
            );
            let j_remote: serde_json::Value = serde_json::from_str(&r_remote.ext_jcs)
                .unwrap_or_else(|e| panic!("invalid remote ext_jcs: {e}"));
            assert!(j_remote["kv_quant"].is_null());
            assert_eq!(r_remote.target_id, "edit_predict");
            let j_remote: serde_json::Value = serde_json::from_str(&r_remote.ext_jcs)
                .unwrap_or_else(|e| panic!("invalid ext_jcs: {e}"));
            assert!(j_remote["kv_slot_id"].is_null());
        }

        #[test]
        fn local_crash_breaker_trips_at_threshold_within_window_and_resets() {
            let mut b = LocalCrashBreaker::default();
            assert!(!b.record_crash(10_000_000_000));
            assert!(b.record_crash(40_000_000_000));
            assert!(b.reset());
            assert!(!b.reset());

            assert!(!b.record_crash(100_000_000_000));
            assert!(!b.record_crash(170_000_000_000));
            assert!(b.record_crash(200_000_000_000));
        }

        #[test]
        fn supervised_engine_slug_reflects_resident_and_mode() {
            assert_eq!(
                supervised_engine_slug(Some(WORKER_ID_LLM_LOCAL_BYTES), LlmEngineMode::Interop),
                "srx-llm-local"
            );
            assert_eq!(
                supervised_engine_slug(
                    Some(WORKER_ID_LLAMA_SERVER_BYTES),
                    LlmEngineMode::LocalInfer
                ),
                "llama-server"
            );
            assert_eq!(
                supervised_engine_slug(None, LlmEngineMode::LocalInfer),
                "srx-llm-local"
            );
            assert_eq!(
                supervised_engine_slug(None, LlmEngineMode::Interop),
                "llama-server"
            );
        }

        #[test]
        fn foreground_cancel_map_preempts_all_and_preserves_sibling_on_cleanup() {
            let fg_cancels = Mutex::new(HashMap::new());
            let router = Mutex::new(RouterState::default());
            let tok1 = CancelToken::new();
            let tok2 = CancelToken::new();
            let tok3 = CancelToken::new();
            let wrong_tok = CancelToken::new();

            if let Ok(mut m) = fg_cancels.lock() {
                m.insert(1, tok1.clone());
                m.insert(2, tok2.clone());
            }

            remove_matching_cancel(&fg_cancels, 1, &wrong_tok);
            assert!(
                fg_cancels.lock().ok().is_some_and(|m| m.contains_key(&1)),
                "mismatched token must not remove entry"
            );

            remove_matching_cancel(&fg_cancels, 1, &tok1);
            assert!(
                fg_cancels
                    .lock()
                    .ok()
                    .is_some_and(|m| !m.contains_key(&1) && m.contains_key(&2))
            );
            assert!(!tok2.is_cancelled());

            if let Ok(mut m) = fg_cancels.lock() {
                m.insert(3, tok3.clone());
            }

            assert_eq!(cancel_all_foreground(&fg_cancels, &router), 2);
            assert!(tok2.is_cancelled());
            assert!(tok3.is_cancelled());
            assert!(fg_cancels.lock().ok().is_some_and(|m| m.is_empty()));
        }

        #[test]
        fn accumulate_stream_usage_merges_usage_and_timings_chunks() {
            let mut acc: Option<srx_llm::LlmUsage> = None;
            let first = srx_llm::LlmUsage {
                input_tokens: 1_200,
                cached_input_tokens: 900,
                cache_creation_input_tokens: 200,
                output_tokens: 0,
                cache_miss_reason: Some(srx_llm::CacheMissReason::AccountRotated),
                estimated_usd_micros: 0,
            };
            let second = srx_llm::LlmUsage {
                input_tokens: 0,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 48,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            };
            accumulate_stream_usage(&mut acc, &first);
            accumulate_stream_usage(&mut acc, &second);
            let merged = acc.unwrap_or_else(|| panic!("expected merged usage"));
            assert_eq!(merged.input_tokens, 1_200);
            assert_eq!(merged.cached_input_tokens, 900);
            assert_eq!(merged.cache_creation_input_tokens, 200);
            assert_eq!(merged.output_tokens, 48);
            assert_eq!(
                merged.cache_miss_reason,
                Some(srx_llm::CacheMissReason::AccountRotated)
            );
        }

        #[test]
        fn parse_strict_kv_quant_flag_validates_modes_and_rejects_unknown() {
            assert_eq!(super::super::parse_strict_kv_quant_flag(&[]), Ok(None));
            assert_eq!(
                super::super::parse_strict_kv_quant_flag(&[
                    "--kv-quant".to_owned(),
                    "q8_0".to_owned()
                ]),
                Ok(Some(srx_llm::KvQuantMode::Q8_0))
            );
            assert_eq!(
                super::super::parse_strict_kv_quant_flag(&["--kv-quant=q4_0".to_owned()]),
                Ok(Some(srx_llm::KvQuantMode::Q4_0))
            );
            assert_eq!(
                super::super::parse_strict_kv_quant_flag(&["--kv-quant=f16".to_owned()]),
                Ok(Some(srx_llm::KvQuantMode::F16))
            );
            assert!(
                super::super::parse_strict_kv_quant_flag(&["--kv-quant=fp8".to_owned()]).is_err()
            );
            assert!(
                super::super::parse_strict_kv_quant_flag(&["--kv-quant=q8_0\n".to_owned()])
                    .is_err()
            );
        }
    }
}

#[cfg(all(unix, any(feature = "local-infer", test)))]
fn parse_strict_kv_quant_flag(args: &[String]) -> Result<Option<srx_llm::KvQuantMode>, String> {
    match parse_flag_val(args, "--kv-quant")? {
        Some(raw) => {
            reject_cli_control(raw, "--kv-quant")?;
            srx_llm::KvQuantMode::parse(raw)
                .map(Some)
                .map_err(|e| e.to_string())
        }
        None => Ok(None),
    }
}

#[cfg(all(feature = "local-infer", unix))]
fn resolve_stage_kv_quant(args: &[String]) -> Result<srx_llm::kv::KvQuant, String> {
    use srx_llm::KvQuantMode;
    use srx_llm::kv::KvQuant;
    match parse_strict_kv_quant_flag(args)? {
        Some(KvQuantMode::F16) => Ok(KvQuant::Uncompressed),
        Some(KvQuantMode::Q8_0) => Ok(KvQuant::Q8_0),
        Some(KvQuantMode::Q4_0) => Ok(KvQuant::Q4_0),
        None => Ok(srx_llm::kv::parse_kv_quant_env()),
    }
}

#[cfg(all(feature = "local-infer", unix))]
fn run_serve_stage(args: &[String]) -> Result<(), String> {
    use candle_core::quantized::gguf_file;
    use candle_core::{DType, Device};
    use srx_llm::kv::KvSlot;
    use srx_llm::{
        GqaStage, GqaStageSession, bind_stage_session_uds, serve_stage_session_listener,
    };
    use srx_proto::PipelineStagePlan;
    use std::fs;
    use std::io::{BufReader, Write};
    use std::path::Component;
    use std::sync::atomic::AtomicBool;

    let gguf_raw =
        parse_flag_val(args, "--gguf")?.ok_or_else(|| "missing required --gguf".to_owned())?;
    reject_cli_control(gguf_raw, "--gguf")?;
    if gguf_raw.is_empty() {
        return Err("--gguf must not be empty".to_owned());
    }
    let gguf_path = PathBuf::from(gguf_raw);
    if gguf_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("--gguf must not contain parent traversal".to_owned());
    }
    let kv_quant = resolve_stage_kv_quant(args)?;
    let (file, _) =
        srx_llm::open_verified_regular_readonly(&gguf_path, "--gguf").map_err(|e| e.to_string())?;

    let parse_req_u16 = |flag: &str| -> Result<u16, String> {
        let raw = parse_flag_val(args, flag)?.ok_or_else(|| format!("missing required {flag}"))?;
        reject_cli_control(raw, flag)?;
        raw.parse::<u16>()
            .map_err(|_| format!("invalid {flag} '{raw}'"))
    };
    let stage_index = parse_req_u16("--stage-index")?;
    let stage_count = parse_req_u16("--stage-count")?;
    let start_layer = parse_req_u16("--start-layer")?;
    let end_layer = parse_req_u16("--end-layer")?;
    if stage_count == 0 {
        return Err("--stage-count must be greater than zero".to_owned());
    }
    if stage_index >= stage_count {
        return Err(format!(
            "--stage-index {stage_index} must be less than --stage-count {stage_count}"
        ));
    }
    if start_layer >= end_layer {
        return Err(format!(
            "--start-layer {start_layer} must be less than --end-layer {end_layer}"
        ));
    }

    let sock_raw = parse_flag_val(args, "--tensor-sock")?
        .ok_or_else(|| "missing required --tensor-sock".to_owned())?;
    reject_cli_control(sock_raw, "--tensor-sock")?;
    if sock_raw.is_empty() {
        return Err("--tensor-sock must not be empty".to_owned());
    }
    let tensor_sock = PathBuf::from(sock_raw);
    if tensor_sock
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("--tensor-sock must not contain parent traversal".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(&tensor_sock)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "--tensor-sock must not be a symlink: {}",
            tensor_sock.display()
        ));
    }

    let group_size: u16 = match parse_flag_val(args, "--group-size")? {
        Some(raw) => {
            reject_cli_control(raw, "--group-size")?;
            let gs = raw
                .parse::<u16>()
                .map_err(|_| format!("invalid --group-size '{raw}'"))?;
            if gs == 0 {
                return Err("--group-size must be greater than zero".to_owned());
            }
            gs
        }
        None => 32,
    };

    let device_raw = parse_flag_val(args, "--device")?.unwrap_or("cpu");
    reject_cli_control(device_raw, "--device")?;
    let device = match device_raw.to_ascii_lowercase().as_str() {
        "cpu" => Device::Cpu,
        "metal" => {
            #[cfg(feature = "local-infer-metal")]
            {
                Device::new_metal(0).map_err(|e| format!("open metal device: {e}"))?
            }
            #[cfg(not(feature = "local-infer-metal"))]
            {
                return Err("metal device requires feature local-infer-metal".to_owned());
            }
        }
        other => {
            return Err(format!(
                "invalid --device '{other}': expected 'cpu' or 'metal'"
            ));
        }
    };

    let max_ctx: Option<usize> = match parse_flag_val(args, "--max-ctx")? {
        Some(raw) => {
            reject_cli_control(raw, "--max-ctx")?;
            let ctx = raw
                .parse::<usize>()
                .map_err(|_| format!("invalid --max-ctx '{raw}'"))?;
            if ctx == 0 {
                return Err("--max-ctx must be greater than zero".to_owned());
            }
            Some(ctx)
        }
        None => None,
    };

    let mut reader = BufReader::new(file);
    let ct = gguf_file::Content::read(&mut reader)
        .map_err(|e| format!("read gguf header {}: {e}", gguf_path.display()))?;
    let arch = match ct.metadata.get("general.architecture") {
        Some(gguf_file::Value::String(s)) if !s.is_empty() => s.to_ascii_lowercase(),
        _ => return Err("missing or invalid general.architecture in gguf metadata".to_owned()),
    };

    let plan = PipelineStagePlan {
        stage_index,
        stage_count,
        start_layer,
        end_layer,
        owns_embedding: stage_index == 0,
        owns_lm_head: stage_index.saturating_add(1) == stage_count,
    };
    let stage = GqaStage::from_gguf_stage(&arch, &ct, &mut reader, plan, &device)
        .map_err(|e| format!("load gguf stage {stage_index}: {e}"))?;
    let eff_ctx = max_ctx
        .unwrap_or_else(|| stage.spec().context_length.min(4_096))
        .min(stage.spec().context_length)
        .min(stage.max_rope_len())
        .max(1);
    let kv_dtype = if device.is_metal() {
        DType::F16
    } else {
        DType::F32
    };
    let kv = KvSlot::new_with_quant(
        stage.local_layer_count(),
        stage.spec().head_count_kv,
        stage.spec().head_dim,
        eff_ctx,
        kv_dtype,
        kv_quant,
        device.clone(),
    );
    let mut session = GqaStageSession::new(stage, kv, group_size)?;
    let listener = bind_stage_session_uds(&tensor_sock)?;
    println!(
        "{}",
        serde_json::json!({
            "ready": true,
            "arch": arch,
            "stage_index": stage_index,
            "stage_count": stage_count,
            "start_layer": start_layer,
            "end_layer": end_layer,
            "kv_quant": session.kv().quant_label(),
            "tensor_sock": tensor_sock.to_string_lossy(),
        })
    );
    std::io::stdout()
        .flush()
        .map_err(|e| format!("flush serve-stage ready line: {e}"))?;
    let shutdown = AtomicBool::new(false);
    serve_stage_session_listener(&mut session, listener, &tensor_sock, &shutdown)
}

#[cfg(not(all(feature = "local-infer", unix)))]
fn run_serve_stage(_args: &[String]) -> Result<(), String> {
    Err("serve-stage requires a Unix build with feature local-infer".to_owned())
}

#[cfg(all(feature = "local-infer", unix))]
fn run_pipe_run(args: &[String]) -> Result<(), String> {
    use candle_core::quantized::gguf_file;
    use candle_core::{DType, Device};
    use srx_llm::kv::KvSlot;
    use srx_llm::{
        ArchSpec, GqaModel, GqaStage, GqaStageSession, SrxtFrame, SrxtFrameKind,
        decode_final_logits_wire, read_srxt_frame, write_srxt_frame,
    };
    use srx_proto::PipelineStagePlan;
    use std::fs;
    use std::io::BufReader;
    use std::os::unix::net::UnixStream;
    use std::path::{Component, Path};
    use std::time::{Duration, Instant};

    const MAX_REMOTE_STAGES: usize = 16;
    const MAX_PROMPT_TOKENS: usize = 4_096;
    const MAX_DECODE_STEPS: usize = 256;

    let gguf_raw =
        parse_flag_val(args, "--gguf")?.ok_or_else(|| "missing required --gguf".to_owned())?;
    reject_cli_control(gguf_raw, "--gguf")?;
    if gguf_raw.is_empty() {
        return Err("--gguf must not be empty".to_owned());
    }
    let gguf_path = PathBuf::from(gguf_raw);
    if gguf_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("--gguf must not contain parent traversal".to_owned());
    }
    let kv_quant = resolve_stage_kv_quant(args)?;
    let (file, _) =
        srx_llm::open_verified_regular_readonly(&gguf_path, "--gguf").map_err(|e| e.to_string())?;

    let mut stage_specs: Vec<(u16, u16, PathBuf)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let raw_spec = if args[i] == "--stage-spec" {
            let v = args
                .get(i + 1)
                .ok_or_else(|| "missing value for --stage-spec".to_owned())?;
            i += 2;
            Some(v.as_str())
        } else if let Some(v) = args[i].strip_prefix("--stage-spec=") {
            i += 1;
            Some(v)
        } else {
            i += 1;
            None
        };
        if let Some(raw) = raw_spec {
            reject_cli_control(raw, "--stage-spec")?;
            let mut parts = raw.splitn(3, ':');
            let start_s = parts
                .next()
                .ok_or_else(|| format!("invalid --stage-spec '{raw}'"))?;
            let end_s = parts
                .next()
                .ok_or_else(|| format!("invalid --stage-spec '{raw}'"))?;
            let sock_s = parts
                .next()
                .ok_or_else(|| format!("invalid --stage-spec '{raw}'"))?;
            let start: u16 = start_s
                .parse()
                .map_err(|_| format!("invalid stage start layer '{start_s}'"))?;
            let end: u16 = end_s
                .parse()
                .map_err(|_| format!("invalid stage end layer '{end_s}'"))?;
            if start >= end {
                return Err(format!(
                    "--stage-spec start {start} must be less than end {end}"
                ));
            }
            if sock_s.is_empty() {
                return Err("--stage-spec socket path must not be empty".to_owned());
            }
            let sock = PathBuf::from(sock_s);
            if sock.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err("--stage-spec socket must not contain parent traversal".to_owned());
            }
            if let Ok(meta) = fs::symlink_metadata(&sock)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "--stage-spec socket must not be a symlink: {}",
                    sock.display()
                ));
            }
            stage_specs.push((start, end, sock));
            if stage_specs.len() > MAX_REMOTE_STAGES {
                return Err(format!(
                    "--stage-spec count exceeds cap {MAX_REMOTE_STAGES}"
                ));
            }
        }
    }
    if stage_specs.is_empty() {
        return Err("at least one --stage-spec <start:end:sock> is required".to_owned());
    }

    let tokens_raw =
        parse_flag_val(args, "--tokens")?.ok_or_else(|| "missing required --tokens".to_owned())?;
    reject_cli_control(tokens_raw, "--tokens")?;
    let mut prompt_tokens: Vec<u32> = Vec::new();
    for tok in tokens_raw.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let id: u32 = t
            .parse()
            .map_err(|_| format!("invalid token id '{t}' in --tokens"))?;
        prompt_tokens.push(id);
        if prompt_tokens.len() > MAX_PROMPT_TOKENS {
            return Err(format!("--tokens length exceeds cap {MAX_PROMPT_TOKENS}"));
        }
    }
    if prompt_tokens.is_empty() {
        return Err("--tokens must contain at least one token id".to_owned());
    }

    let steps: usize = match parse_flag_val(args, "--steps")? {
        Some(raw) => {
            reject_cli_control(raw, "--steps")?;
            let n: usize = raw
                .parse()
                .map_err(|_| format!("invalid --steps '{raw}'"))?;
            if n > MAX_DECODE_STEPS {
                return Err(format!("--steps exceeds cap {MAX_DECODE_STEPS}"));
            }
            n
        }
        None => 1,
    };
    let group_size: u16 = match parse_flag_val(args, "--group-size")? {
        Some(raw) => {
            reject_cli_control(raw, "--group-size")?;
            let gs: u16 = raw
                .parse()
                .map_err(|_| format!("invalid --group-size '{raw}'"))?;
            if gs == 0 {
                return Err("--group-size must be greater than zero".to_owned());
            }
            gs
        }
        None => 32,
    };
    let device_raw = parse_flag_val(args, "--device")?.unwrap_or("cpu");
    reject_cli_control(device_raw, "--device")?;
    let device = match device_raw.to_ascii_lowercase().as_str() {
        "cpu" => Device::Cpu,
        "metal" => {
            #[cfg(feature = "local-infer-metal")]
            {
                Device::new_metal(0).map_err(|e| format!("open metal device: {e}"))?
            }
            #[cfg(not(feature = "local-infer-metal"))]
            {
                return Err("metal device requires feature local-infer-metal".to_owned());
            }
        }
        other => {
            return Err(format!(
                "invalid --device '{other}': expected 'cpu' or 'metal'"
            ));
        }
    };
    let max_ctx: Option<usize> = match parse_flag_val(args, "--max-ctx")? {
        Some(raw) => {
            reject_cli_control(raw, "--max-ctx")?;
            let ctx: usize = raw
                .parse()
                .map_err(|_| format!("invalid --max-ctx '{raw}'"))?;
            if ctx == 0 {
                return Err("--max-ctx must be greater than zero".to_owned());
            }
            Some(ctx)
        }
        None => None,
    };
    let verify_full = args.iter().any(|a| a == "--verify-full");
    let as_json = args.iter().any(|a| a == "--json");

    let mut reader = BufReader::new(file);
    let ct = gguf_file::Content::read(&mut reader)
        .map_err(|e| format!("read gguf header {}: {e}", gguf_path.display()))?;
    let arch = match ct.metadata.get("general.architecture") {
        Some(gguf_file::Value::String(s)) if !s.is_empty() => s.to_ascii_lowercase(),
        _ => return Err("missing or invalid general.architecture in gguf metadata".to_owned()),
    };
    let spec = ArchSpec::from_gguf(&arch, &ct).map_err(|e| format!("parse arch spec: {e}"))?;

    let stage_count = u16::try_from(stage_specs.len() + 1)
        .map_err(|_| "stage count exceeds u16::MAX".to_owned())?;
    let stage0_end = stage_specs[0].0;
    if stage0_end == 0 {
        return Err("stage 0 must own at least 1 layer".to_owned());
    }
    let stage0_plan = PipelineStagePlan {
        stage_index: 0,
        stage_count,
        start_layer: 0,
        end_layer: stage0_end,
        owns_embedding: true,
        owns_lm_head: false,
    };
    let mut remote_plans: Vec<(PipelineStagePlan, PathBuf)> = Vec::with_capacity(stage_specs.len());
    let mut prev_end = stage0_end;
    for (idx, (start, end, sock)) in stage_specs.into_iter().enumerate() {
        if start != prev_end {
            return Err(format!(
                "non-contiguous stage boundary: expected start_layer {prev_end}, got {start}"
            ));
        }
        let stage_index =
            u16::try_from(idx + 1).map_err(|_| "stage index exceeds u16::MAX".to_owned())?;
        remote_plans.push((
            PipelineStagePlan {
                stage_index,
                stage_count,
                start_layer: start,
                end_layer: end,
                owns_embedding: false,
                owns_lm_head: stage_index.saturating_add(1) == stage_count,
            },
            sock,
        ));
        prev_end = end;
    }
    if usize::from(prev_end) != spec.block_count {
        return Err(format!(
            "stage topology ends at layer {prev_end}, model has {} layers",
            spec.block_count
        ));
    }

    let stage0 = GqaStage::from_gguf_stage(&arch, &ct, &mut reader, stage0_plan, &device)
        .map_err(|e| format!("load gguf stage 0: {e}"))?;
    let eff_ctx = max_ctx
        .unwrap_or_else(|| spec.context_length.min(4_096))
        .min(spec.context_length)
        .min(stage0.max_rope_len())
        .max(1);
    let kv_dtype = if device.is_metal() {
        DType::F16
    } else {
        DType::F32
    };
    let kv0 = KvSlot::new_with_quant(
        stage0.local_layer_count(),
        spec.head_count_kv,
        spec.head_dim,
        eff_ctx,
        kv_dtype,
        kv_quant,
        device.clone(),
    );
    let mut s0 = GqaStageSession::new(stage0, kv0, group_size)?;

    let io_timeout = Duration::from_secs(30);
    let call_stage = |sock: &Path, frame: &SrxtFrame| -> Result<SrxtFrame, String> {
        let mut stream = UnixStream::connect(sock)
            .map_err(|e| format!("connect stage socket {}: {e}", sock.display()))?;
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));
        write_srxt_frame(&mut stream, frame)?;
        read_srxt_frame(&mut stream)
    };
    let argmax = |xs: &[f32]| -> Result<u32, String> {
        let (idx, _) = xs
            .iter()
            .copied()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .ok_or_else(|| "empty logits".to_owned())?;
        u32::try_from(idx).map_err(|_| "argmax index exceeds u32::MAX".to_owned())
    };
    let run_remote_chain = |first_wire: Vec<u8>| -> Result<Vec<f32>, String> {
        let mut wire = first_wire;
        for (idx, (plan, sock)) in remote_plans.iter().enumerate() {
            let resp = call_stage(
                sock,
                &SrxtFrame {
                    kind: SrxtFrameKind::ActivationChunk,
                    flags: 0,
                    payload: wire,
                },
            )?;
            let is_last = idx + 1 == remote_plans.len();
            if is_last {
                if resp.kind != SrxtFrameKind::FinalLogits {
                    return Err(format!(
                        "final stage {} returned unexpected frame {:?}",
                        plan.stage_index, resp.kind
                    ));
                }
                let (st_idx, logits) = decode_final_logits_wire(&resp.payload)?;
                if st_idx != plan.stage_index {
                    return Err(format!(
                        "final logits stage mismatch: expected {}, got {st_idx}",
                        plan.stage_index
                    ));
                }
                return Ok(logits);
            }
            if resp.kind != SrxtFrameKind::ActivationChunk {
                return Err(format!(
                    "intermediate stage {} returned unexpected frame {:?}",
                    plan.stage_index, resp.kind
                ));
            }
            wire = resp.payload;
        }
        Err("remote stage chain is empty".to_owned())
    };

    for (plan, sock) in &remote_plans {
        let payload =
            serde_json::to_vec(plan).map_err(|e| format!("encode StageInit plan: {e}"))?;
        let resp = call_stage(
            sock,
            &SrxtFrame {
                kind: SrxtFrameKind::StageInit,
                flags: 0,
                payload,
            },
        )?;
        if resp.kind != SrxtFrameKind::StageInit || resp.flags != 1 {
            return Err(format!(
                "stage {} rejected StageInit: {:?}",
                plan.stage_index, resp.kind
            ));
        }
        let echoed: PipelineStagePlan = serde_json::from_slice(&resp.payload)
            .map_err(|e| format!("decode StageInit echo: {e}"))?;
        if echoed != *plan {
            return Err(format!(
                "stage {} echoed mismatched StageInit plan",
                plan.stage_index
            ));
        }
    }

    let mut generated_tokens: Vec<u32> = Vec::with_capacity(steps + 1);
    let pre_start = Instant::now();
    let w0_pre = s0.step_entry_tokens_to_wire(&prompt_tokens, 0)?;
    let pre_logits = run_remote_chain(w0_pre)?;
    let mut last_tok = argmax(&pre_logits)?;
    let prefill_ms = pre_start.elapsed().as_secs_f64() * 1_000.0;
    generated_tokens.push(last_tok);

    let dec_start = Instant::now();
    for step in 0..steps {
        let pos = prompt_tokens.len() + step;
        let w0 = s0.step_entry_tokens_to_wire(&[last_tok], pos)?;
        let logits = run_remote_chain(w0)?;
        last_tok = argmax(&logits)?;
        generated_tokens.push(last_tok);
    }
    let total_decode_ms = dec_start.elapsed().as_secs_f64() * 1_000.0;
    let decode_tps = if total_decode_ms > 0.0 && steps > 0 {
        (steps as f64) / (total_decode_ms / 1_000.0)
    } else {
        0.0
    };

    let mut verified_full_match: Option<bool> = None;
    if verify_full {
        let (full_file, _) = srx_llm::open_verified_regular_readonly(&gguf_path, "--gguf")
            .map_err(|e| format!("reopen --gguf for verify: {e}"))?;
        let mut full_reader = BufReader::new(full_file);
        let full_ct = gguf_file::Content::read(&mut full_reader)
            .map_err(|e| format!("reread gguf for verify: {e}"))?;
        let full = GqaModel::from_gguf(&arch, &full_ct, &mut full_reader, &device)
            .map_err(|e| format!("load full model for verify: {e}"))?;
        let full_ctx = eff_ctx.min(full.max_rope_len()).max(1);
        let mut kv_full = KvSlot::new_with_quant(
            spec.block_count,
            spec.head_count_kv,
            spec.head_dim,
            full_ctx,
            kv_dtype,
            kv_quant,
            device,
        );
        let full_pre = full
            .forward_last_logits(&mut kv_full, &prompt_tokens, 0)
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(|e| format!("full prefill verify: {e}"))?;
        let expected_pre = argmax(&full_pre)?;
        if expected_pre != generated_tokens[0] {
            return Err(format!(
                "prefill argmax mismatch: pipeline={}, full={expected_pre}",
                generated_tokens[0]
            ));
        }
        for step in 0..steps {
            let pos = prompt_tokens.len() + step;
            let full_step = full
                .forward_last_logits(&mut kv_full, &[generated_tokens[step]], pos)
                .and_then(|t| t.to_vec1::<f32>())
                .map_err(|e| format!("full decode verify step {step}: {e}"))?;
            let expected_tok = argmax(&full_step)?;
            if expected_tok != generated_tokens[step + 1] {
                return Err(format!(
                    "decode step {step} argmax mismatch: pipeline={}, full={expected_tok}",
                    generated_tokens[step + 1]
                ));
            }
        }
        verified_full_match = Some(true);
    }

    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "arch": arch,
                "stage_count": stage_count,
                "prompt_len": prompt_tokens.len(),
                "decode_steps": steps,
                "generated_tokens": generated_tokens,
                "prefill_ms": prefill_ms,
                "decode_ms": total_decode_ms,
                "decode_tps": decode_tps,
                "verified_full_match": verified_full_match,
            })
        );
    } else {
        println!(
            "pipe-run arch={arch} stages={stage_count} tokens={generated_tokens:?} prefill_ms={prefill_ms:.2} decode_ms={total_decode_ms:.2} decode_tps={decode_tps:.2} verified={verified_full_match:?}"
        );
    }
    Ok(())
}

#[cfg(not(all(feature = "local-infer", unix)))]
fn run_pipe_run(_args: &[String]) -> Result<(), String> {
    Err("pipe-run requires a Unix build with feature local-infer".to_owned())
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
            println!("srx-llm {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "catalog" => {
            let catalog = StaticModelCatalog::new();
            let digest = catalog.catalog_digest();
            let hex: String = digest.0.0.iter().map(|b| format!("{b:02x}")).collect();
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "providers": catalog.provider_count(),
                        "models": catalog.models().len(),
                        "digest_sha256": hex,
                    })
                );
            } else {
                println!(
                    "providers={} models={} digest={hex}",
                    catalog.provider_count(),
                    catalog.models().len()
                );
            }
            ExitCode::SUCCESS
        }
        "probe" => {
            let engines = LocalEndpointProbe::default().probe_all().await;
            if as_json {
                match serde_json::to_string(&engines) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("error: failed to serialize probe output: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if engines.is_empty() {
                println!("no local LLM engines found on loopback");
            } else {
                for engine in engines {
                    println!(
                        "{} {}:{} ({} ms, class={:?})",
                        engine.engine,
                        engine.host,
                        engine.port,
                        engine.latency_ms,
                        engine.runtime_class
                    );
                }
            }
            ExitCode::SUCCESS
        }
        "route" => {
            let mut intent_raw: Option<&str> = None;
            let mut egress_raw: Option<&str> = None;
            let mut author_family: Option<&str> = None;
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                match arg {
                    "--json" => {
                        i += 1;
                    }
                    "--intent" | "--egress" | "--author-family" => {
                        let Some(val) = rest.get(i + 1).map(String::as_str) else {
                            eprintln!("error: missing value for {arg}");
                            return ExitCode::FAILURE;
                        };
                        if val.starts_with("--") {
                            eprintln!("error: flag '{val}' passed as value for {arg}");
                            return ExitCode::FAILURE;
                        }
                        let slot = match arg {
                            "--intent" => &mut intent_raw,
                            "--egress" => &mut egress_raw,
                            _ => &mut author_family,
                        };
                        if slot.is_some() {
                            eprintln!("error: duplicate flag {arg}");
                            return ExitCode::FAILURE;
                        }
                        *slot = Some(val);
                        i += 2;
                    }
                    other => {
                        let matched = other
                            .strip_prefix("--intent=")
                            .map(|v| ("--intent", v))
                            .or_else(|| other.strip_prefix("--egress=").map(|v| ("--egress", v)))
                            .or_else(|| {
                                other
                                    .strip_prefix("--author-family=")
                                    .map(|v| ("--author-family", v))
                            });
                        let Some((flag, val)) = matched else {
                            eprintln!("error: unknown flag '{other}'");
                            return ExitCode::FAILURE;
                        };
                        let slot = match flag {
                            "--intent" => &mut intent_raw,
                            "--egress" => &mut egress_raw,
                            _ => &mut author_family,
                        };
                        if slot.is_some() {
                            eprintln!("error: duplicate flag {flag}");
                            return ExitCode::FAILURE;
                        }
                        *slot = Some(val);
                        i += 1;
                    }
                }
            }
            let intent_str = intent_raw.unwrap_or("standard");
            let Some(intent) = parse_intent(intent_str) else {
                eprintln!("error: unknown intent '{intent_str}'");
                return ExitCode::FAILURE;
            };
            let egress_str = egress_raw.unwrap_or("airgap");
            let Some(egress) = parse_egress(egress_str) else {
                eprintln!("error: unknown egress tier '{egress_str}'");
                return ExitCode::FAILURE;
            };

            let ladder = FallbackLadder::default_ladder();
            let resolved = match ladder.resolve(intent, egress, author_family) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "intent": format!("{intent:?}"),
                        "egress": format!("{egress:?}"),
                        "author_family": author_family,
                        "candidates": resolved,
                    })
                );
            } else {
                for candidate in resolved {
                    println!(
                        "{}/{} family={} local={}",
                        candidate.provider,
                        candidate.model_id,
                        candidate.family,
                        candidate.is_local
                    );
                }
            }
            ExitCode::SUCCESS
        }
        "chat" => match run_chat(rest).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "status" => run_status(rest, as_json).await,
        "fit" => match run_fit(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "recommend" => match run_recommend(rest, as_json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "bench-pipe" => match run_bench_pipe(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "serve" => {
            #[cfg(unix)]
            {
                match serve_impl::run_serve(rest).await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::FAILURE
                    }
                }
            }
            #[cfg(not(unix))]
            {
                eprintln!("error: srx-llm serve is not yet supported on non-Unix platforms");
                ExitCode::FAILURE
            }
        }
        "serve-stage" => match run_serve_stage(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "pipe-run" => match run_pipe_run(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        other => {
            eprintln!("error: unknown command '{other}'");
            print_help();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod bench_rss_tests {
    use super::*;

    #[test]
    fn bench_rss_temp_file_read_is_bounded_and_rejects_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-llm-rss-t-{}-{nanos}", std::process::id()));
        assert!(std::fs::create_dir_all(&dir).is_ok());

        let normal = dir.join("rss.txt");
        assert!(std::fs::write(&normal, "123456 maximum resident set size\n").is_ok());
        assert!(
            read_temp_file_bounded_nofollow(&normal, MAX_BENCH_RSS_FILE_BYTES)
                .is_some_and(|s| s.contains("123456"))
        );

        let oversized = dir.join("big.txt");
        assert!(
            std::fs::write(
                &oversized,
                vec![b'a'; (MAX_BENCH_RSS_FILE_BYTES + 1) as usize]
            )
            .is_ok()
        );
        assert!(read_temp_file_bounded_nofollow(&oversized, MAX_BENCH_RSS_FILE_BYTES).is_none());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            assert!(std::os::unix::fs::symlink(&normal, &link).is_ok());
            assert!(read_temp_file_bounded_nofollow(&link, MAX_BENCH_RSS_FILE_BYTES).is_none());
        }

        let created = create_private_bench_rss_file();
        assert!(created.as_ref().is_some_and(|p| p.is_file()));
        if let Some(p) = created {
            let _ = std::fs::remove_file(p);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
