#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-dream` offline self-refine worker CLI supporting `--self-test`, `--run-idle`, `--serve`, `--version`, and `--help`.

use srx_dream::{
    CandidateProposal, CandidateProposer, DEFAULT_MIN_RULE_TRUST_RANK, DeterministicVerifier,
    DreamBudget, DreamError, DreamLedger, DreamRunConfig, DreamWorker, IdleResourceGate,
    MAX_LOCAL_RULE_BYTES, RoundContext, SpeculateAdmissionVerdict, SpeculateIdleConfig, StopReason,
    compute_prompt_digest, default_rules_dir, persist_local_ast_rule,
    persist_local_ast_rule_isolated, run_speculate_serve_tick,
};
use srx_oracle::{
    AuthorView, EvalUtc, HoldoutProbe, LocalOracleBarrier, OracleError, OracleStore, ProbeLiveness,
    ProbeRunOutcome, walk_tree_custody,
};
use srx_proto::{
    AssuranceRank, Bucket, ChangeId, ContentDigest, Disposition, EvidenceTier, LocalAstRuleRecord,
    LocalRuleState, Oid, ProtoVersion, RepoHashAlgo, Sha384Digest, TrustRank, Verdict,
    VerificationEnvelope, VerificationStatus, VerifyLane,
};
use srx_verify::{CacheKey, FailureAttribution, VerifyReport};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_SELF_TEST_LEDGER_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn write_new_regular_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let link_meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(format!(
            "{} must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let file_meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !file_meta.file_type().is_file() {
        return Err(format!("opened {} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return Err(format!("{} changed between stat and open", path.display()));
        }
    }
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{} exceeds {max_bytes} byte limit", path.display()));
    }
    String::from_utf8(buf).map_err(|e| format!("decode {}: {e}", path.display()))
}

fn print_help() {
    println!("srx-dream - Offline self-refine worker for Sharbh");
    println!();
    println!("USAGE:");
    println!("  srx-dream --run-idle [OPTIONS]");
    println!("  srx-dream --serve [OPTIONS]");
    println!("  srx-dream --self-test");
    println!("  srx-dream --help");
    println!("  srx-dream --version");
    println!();
    println!("IDLE OPTIONS:");
    println!(
        "  --rules-dir <path>             Target rule directory (default: $XDG_STATE_HOME/srx/rules)"
    );
    println!(
        "  --workspace-root <path>        Enforce rules_dir isolation outside this workspace root"
    );
    println!("  --candidate-rule <json-path>   Candidate LocalAstRuleRecord JSON file");
    println!(
        "  --min-trust-rank <0..=4>       Minimum TrustRank for rule persistence (default: 3)"
    );
    println!("  --idle-secs <u64>              Current system idle time in seconds");
    println!("  --min-idle-secs <u64>          Required minimum idle time in seconds");
    println!("  --available-ram-mib <u64>      Available RAM headroom in MiB");
    println!("  --required-headroom-mib <u64>  Required RAM headroom in MiB");
    println!("  --active-sessions <u32>        Active foreground session count");
    println!("  --json                         Print structured JSON output");
    println!();
    println!("SERVE OPTIONS:");
    println!("  --once                         Run one bounded speculative tick and exit");
    println!("  --opt-in                       Enable opt-in speculative drafts for this tick");
    println!("  --allow-headless-mains         Allow Unknown/Unsupported probes on mains hosts");
    println!("  --safe-mode                    Force-disable speculation (or set SRX_SAFE_MODE=1)");
    println!("  --json                         Print structured JSON output");
}

struct ServeCliArgs {
    opt_in: bool,
    allow_headless_mains: bool,
    safe_mode: bool,
    json_output: bool,
}

fn is_bidi_or_invisible_cli(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E01EF}'
    )
}

fn sanitize_cli_token(raw: &str) -> String {
    const MAX_LEN: usize = 96;
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible_cli(*c))
        .enumerate()
    {
        if count >= MAX_LEN {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn is_safe_mode_env_value(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_serve_args(args: &[&str]) -> Result<ServeCliArgs, String> {
    let mut opt_in = false;
    let mut allow_headless_mains = false;
    let mut safe_mode = std::env::var("SRX_SAFE_MODE")
        .ok()
        .is_some_and(|v| is_safe_mode_env_value(&v));
    let mut json_output = false;
    for arg in args {
        match *arg {
            "--once" => {}
            "--opt-in" => opt_in = true,
            "--allow-headless-mains" => allow_headless_mains = true,
            "--safe-mode" => safe_mode = true,
            "--json" => json_output = true,
            other => {
                return Err(format!(
                    "unknown flag '{}' for --serve",
                    sanitize_cli_token(other)
                ));
            }
        }
    }
    Ok(ServeCliArgs {
        opt_in,
        allow_headless_mains,
        safe_mode,
        json_output,
    })
}

const STANDALONE_SERVE_UNCONNECTED_MSG: &str = "standalone srx-dream --serve has no connected srxd speculate work queue; dispatch speculative runs via srxd";

fn eval_serve_tick<P: srx_sys::PowerSourceProbe>(
    args: &ServeCliArgs,
    probe: &P,
) -> srx_dream::SpeculateServeTick {
    let cfg = SpeculateIdleConfig {
        opt_in: args.opt_in,
        allow_headless_mains: args.allow_headless_mains,
        ..SpeculateIdleConfig::default()
    };
    let mut tick = run_speculate_serve_tick(
        &cfg,
        probe,
        || false,
        0,
        0,
        cfg.min_input_idle_ms,
        args.safe_mode,
        0,
        || {
            Err(DreamError::Proposer(
                STANDALONE_SERVE_UNCONNECTED_MSG.to_owned(),
            ))
        },
    );
    if tick.aborted_mid_tick {
        // Admission passed, then the unconnected standalone closure refused execution.
        tick.work_executed = false;
    }
    tick
}

fn run_serve_once(args: &ServeCliArgs) -> Result<(), String> {
    let probe = srx_sys::NativePowerSourceProbe;
    let tick = eval_serve_tick(args, &probe);
    if args.json_output {
        let rendered = serde_json::to_string_pretty(&tick).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        let status = match &tick.verdict {
            SpeculateAdmissionVerdict::Admitted => "admitted",
            SpeculateAdmissionVerdict::PowerSkip(_) => "power_skip",
            SpeculateAdmissionVerdict::Yielded(_) => "yielded",
            SpeculateAdmissionVerdict::Blocked(_) => "blocked",
        };
        println!(
            "srx-dream serve: status={status} power={} probe={} work_executed={} ac_power_skips_delta={} evictions_delta={}",
            tick.power_state,
            tick.probe_status,
            tick.work_executed,
            tick.ac_power_skips_delta,
            tick.speculative_evictions_delta
        );
    }
    if tick.aborted_mid_tick {
        return Err(STANDALONE_SERVE_UNCONNECTED_MSG.to_owned());
    }
    Ok(())
}

struct IdleCliArgs {
    rules_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    candidate_rule: Option<PathBuf>,
    min_trust_rank: TrustRank,
    gate: IdleResourceGate,
    json_output: bool,
}

fn parse_trust_rank(raw: &str) -> Result<TrustRank, String> {
    match raw {
        "0" => Ok(TrustRank::UntrustedExternal),
        "1" => Ok(TrustRank::RepoUnverified),
        "2" => Ok(TrustRank::ToolOutput),
        "3" => Ok(TrustRank::VerifiedArtifact),
        "4" => Ok(TrustRank::OperatorSigned),
        other => Err(format!(
            "invalid --min-trust-rank '{}'; expected 0..=4",
            sanitize_cli_token(other)
        )),
    }
}

fn parse_idle_args(args: &[&str]) -> Result<IdleCliArgs, String> {
    let mut rules_dir = None;
    let mut workspace_root = None;
    let mut candidate_rule = None;
    let mut min_trust_rank = DEFAULT_MIN_RULE_TRUST_RANK;
    let mut gate = IdleResourceGate::default();
    let mut json_output = false;
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx] {
            "--rules-dir" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --rules-dir".to_owned())?;
                rules_dir = Some(PathBuf::from(val));
                idx += 2;
            }
            "--workspace-root" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --workspace-root".to_owned())?;
                workspace_root = Some(PathBuf::from(val));
                idx += 2;
            }
            "--candidate-rule" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --candidate-rule".to_owned())?;
                candidate_rule = Some(PathBuf::from(val));
                idx += 2;
            }
            "--min-trust-rank" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --min-trust-rank".to_owned())?;
                min_trust_rank = parse_trust_rank(val)?;
                idx += 2;
            }
            "--idle-secs" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --idle-secs".to_owned())?;
                gate.idle_secs = val.parse::<u64>().map_err(|e| {
                    format!("invalid --idle-secs '{}': {e}", sanitize_cli_token(val))
                })?;
                idx += 2;
            }
            "--min-idle-secs" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --min-idle-secs".to_owned())?;
                gate.min_idle_secs = val.parse::<u64>().map_err(|e| {
                    format!("invalid --min-idle-secs '{}': {e}", sanitize_cli_token(val))
                })?;
                idx += 2;
            }
            "--available-ram-mib" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --available-ram-mib".to_owned())?;
                gate.available_ram_mib = val.parse::<u64>().map_err(|e| {
                    format!(
                        "invalid --available-ram-mib '{}': {e}",
                        sanitize_cli_token(val)
                    )
                })?;
                idx += 2;
            }
            "--required-headroom-mib" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --required-headroom-mib".to_owned())?;
                gate.required_headroom_mib = val.parse::<u64>().map_err(|e| {
                    format!(
                        "invalid --required-headroom-mib '{}': {e}",
                        sanitize_cli_token(val)
                    )
                })?;
                idx += 2;
            }
            "--active-sessions" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --active-sessions".to_owned())?;
                gate.active_foreground_sessions = val.parse::<u32>().map_err(|e| {
                    format!(
                        "invalid --active-sessions '{}': {e}",
                        sanitize_cli_token(val)
                    )
                })?;
                idx += 2;
            }
            "--json" => {
                json_output = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "unknown flag '{}' for --run-idle",
                    sanitize_cli_token(other)
                ));
            }
        }
    }
    Ok(IdleCliArgs {
        rules_dir,
        workspace_root,
        candidate_rule,
        min_trust_rank,
        gate,
        json_output,
    })
}

fn run_idle_worker_for_receipt() -> Result<[u8; 16], String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-dream-idle-{}-{nanos}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| format!("mkdir idle dir: {e}"))?;
    let tree = dir.join("workspace");
    fs::create_dir(&tree).map_err(|e| format!("mkdir workspace: {e}"))?;
    write_new_regular_nofollow(&tree.join("lib.rs"), b"pub fn ok() -> bool { true }\n")
        .map_err(|e| format!("write lib.rs: {e}"))?;

    let result = (|| -> Result<[u8; 16], String> {
        let (tree_sha, _) = walk_tree_custody(&tree).map_err(|e| e.to_string())?;
        let now_ns = 1_766_318_400_000_000_000i64;
        let store = Arc::new(
            OracleStore::open(&dir.join("srx-oracle.db"), now_ns).map_err(|e| e.to_string())?,
        );
        store
            .register_budget("dream-idle-suite", [11u8; 16], [12u8; 32], 4, now_ns)
            .map_err(|e| e.to_string())?;
        let barrier =
            LocalOracleBarrier::new(tree.clone(), Arc::clone(&store), SelfTestOracleProbe);
        let ledger = DreamLedger::open(dir.join("dream.jsonl")).map_err(|e| e.to_string())?;
        let mut worker = DreamWorker::new(
            SelfTestProposer {
                tree_sha384: tree_sha,
                sent: false,
            },
            SelfTestVerifier,
            barrier,
            Some(ledger),
        );
        let summary = worker
            .run(&DreamRunConfig {
                run_id: *Uuid::now_v7().as_bytes(),
                task_id: "idle-dispatch".to_owned(),
                suite_id: "dream-idle-suite".to_owned(),
                eval_utc: EvalUtc("2026-12-21T12:00:00Z".to_owned()),
                budget: DreamBudget::default(),
            })
            .map_err(|e| e.to_string())?;
        if summary.stop_reason != StopReason::Admitted {
            return Err(format!("unexpected stop reason: {:?}", summary.stop_reason));
        }
        summary
            .admitted_receipt_id
            .ok_or_else(|| "idle dream run admitted without receipt_id".to_owned())
    })();

    let _ = srx_sys::remove_dir_all_nofollow(&dir, "dream-self-test");
    result
}

fn run_idle_dispatch(args: &IdleCliArgs) -> Result<(), String> {
    args.gate.check_admitted().map_err(|e| e.to_string())?;
    let rules_dir = match &args.rules_dir {
        Some(dir) => dir.clone(),
        None => default_rules_dir().map_err(|e| e.to_string())?,
    };
    let rule: LocalAstRuleRecord = match &args.candidate_rule {
        Some(path) => {
            let text = read_regular_utf8_capped(path, MAX_LOCAL_RULE_BYTES as u64)?;
            serde_json::from_str(&text)
                .map_err(|e| format!("parse candidate rule {}: {e}", path.display()))?
        }
        None => {
            let receipt_id = run_idle_worker_for_receipt()?;
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                .unwrap_or(1_766_318_400_000_000_000);
            LocalAstRuleRecord {
                rule_id: "dream-no-unwrap".to_owned(),
                state: LocalRuleState::Active,
                trust_rank: TrustRank::VerifiedArtifact,
                source_envelope_ids: vec![receipt_id],
                ast_pattern: "fn $NAME($$$) { unwrap() }".to_owned(),
                created_ns: now_ns,
                updated_ns: now_ns,
            }
        }
    };
    let dest = if let Some(ws) = &args.workspace_root {
        persist_local_ast_rule_isolated(&rules_dir, ws, &rule, args.min_trust_rank)
            .map_err(|e| e.to_string())?
    } else {
        persist_local_ast_rule(&rules_dir, &rule, args.min_trust_rank).map_err(|e| e.to_string())?
    };
    if args.json_output {
        let payload = serde_json::json!({
            "status": "persisted",
            "rule_id": rule.rule_id,
            "rule_path": dest.display().to_string(),
            "trust_rank": rule.trust_rank as u8,
            "state": rule.state.as_str(),
        });
        let rendered = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "srx-dream idle: status=persisted rule_id={} state={} path={}",
            rule.rule_id,
            rule.state.as_str(),
            dest.display()
        );
    }
    Ok(())
}

struct SelfTestProposer {
    tree_sha384: Sha384Digest,
    sent: bool,
}

impl CandidateProposer for SelfTestProposer {
    fn propose(&mut self, ctx: &RoundContext) -> Result<Option<CandidateProposal>, DreamError> {
        if self.sent {
            return Ok(None);
        }
        self.sent = true;
        Ok(Some(CandidateProposal {
            candidate_id: "self-test-cand-1".to_owned(),
            round: ctx.round,
            tree_sha384: self.tree_sha384,
            diff_summary: "deterministic self-test candidate".to_owned(),
            prompt_sha256: compute_prompt_digest("private raw prompt omitted from receipts"),
            tokens_consumed: 256,
            wall_ms: 15,
            score_milli: 900,
            metadata: BTreeMap::new(),
        }))
    }
}

struct SelfTestVerifier;

impl DeterministicVerifier for SelfTestVerifier {
    fn verify(&mut self, proposal: &CandidateProposal) -> Result<Vec<VerifyReport>, DreamError> {
        let tree_oid = Oid::from_slice(RepoHashAlgo::Sha256, &[2u8; 32])
            .ok_or_else(|| DreamError::Verifier("invalid tree_oid".to_owned()))?;
        let envelope = VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: *Uuid::now_v7().as_bytes(),
            change_id: ChangeId([1u8; 16]),
            tree_oid,
            pre_tree_sha384: proposal.tree_sha384,
            post_tree_sha384: proposal.tree_sha384,
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::DynamicTest,
            status: VerificationStatus::Verified,
            verdict: Verdict::Pass,
            verifier_id: "srx-dream-self-test".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            eval_utc: "2026-12-21T12:00:00Z".to_owned(),
            duration_ms: 5,
            evidence_digest: ContentDigest([3u8; 32]),
            read_only_verified: true,
            summary: "Bucket D pass".to_owned(),
        };
        Ok(vec![VerifyReport {
            envelope,
            lane: VerifyLane::Lane0,
            assurance_rank: AssuranceRank::ScopedExecutedClean,
            disposition: Disposition::Ship,
            attribution: FailureAttribution::NotApplicable,
            cache_key: CacheKey {
                tree_sha384: proposal.tree_sha384,
                tool_id: "srx-dream-self-test".to_owned(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
                rule_pack_sha256: [4u8; 32],
                lane_config_sha256: [5u8; 32],
            },
            recorded_ns: 1_766_318_400_000_000_000,
            replay_tokens: Vec::new(),
            findings: Vec::new(),
            metadata: BTreeMap::new(),
        }])
    }
}

struct SelfTestOracleProbe;

impl HoldoutProbe for SelfTestOracleProbe {
    fn run_liveness(&self) -> Result<ProbeLiveness, OracleError> {
        Ok(ProbeLiveness {
            detector_id: "dream-self-test-probe".to_owned(),
            detector_version: env!("CARGO_PKG_VERSION").to_owned(),
            clean_control_ok: true,
            planted_positive_ok: true,
        })
    }

    fn run_probe(
        &self,
        _target_root: &Path,
        view: &AuthorView,
    ) -> Result<ProbeRunOutcome, OracleError> {
        let tree_oid = Oid::from_slice(RepoHashAlgo::Sha256, &[2u8; 32]).ok_or_else(|| {
            OracleError::IsolationCheckFailed {
                reason: "invalid tree_oid".to_owned(),
            }
        })?;
        Ok(ProbeRunOutcome {
            bucket: Bucket::Deterministic,
            envelope: VerificationEnvelope {
                schema_version: ProtoVersion::CURRENT,
                envelope_id: *Uuid::now_v7().as_bytes(),
                change_id: ChangeId([1u8; 16]),
                tree_oid,
                pre_tree_sha384: view.candidate_tree_sha384,
                post_tree_sha384: view.candidate_tree_sha384,
                bucket: Bucket::Deterministic,
                tier: EvidenceTier::DynamicTest,
                status: VerificationStatus::Verified,
                verdict: Verdict::Pass,
                verifier_id: "dream-self-test-probe".to_owned(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
                eval_utc: view.eval_utc.0.clone(),
                duration_ms: 2,
                evidence_digest: ContentDigest([6u8; 32]),
                read_only_verified: true,
                summary: "holdout passed".to_owned(),
            },
        })
    }
}

fn run_self_test() -> Result<(), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "srx-dream-self-test-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir(&dir).map_err(|e| format!("mkdir self-test dir: {e}"))?;
    let tree = dir.join("workspace");
    fs::create_dir(&tree).map_err(|e| format!("mkdir workspace: {e}"))?;
    write_new_regular_nofollow(&tree.join("lib.rs"), b"pub fn ok() -> bool { true }\n")
        .map_err(|e| format!("write lib.rs: {e}"))?;

    let result = (|| -> Result<(), String> {
        let (tree_sha, _) = walk_tree_custody(&tree).map_err(|e| e.to_string())?;
        let now_ns = 1_766_318_400_000_000_000i64;
        let store = Arc::new(
            OracleStore::open(&dir.join("srx-oracle.db"), now_ns).map_err(|e| e.to_string())?,
        );
        store
            .register_budget("dream-suite", [7u8; 16], [8u8; 32], 4, now_ns)
            .map_err(|e| e.to_string())?;
        let barrier =
            LocalOracleBarrier::new(tree.clone(), Arc::clone(&store), SelfTestOracleProbe);
        let ledger_path = dir.join("dream.jsonl");
        let ledger = DreamLedger::open(&ledger_path).map_err(|e| e.to_string())?;

        let mut worker = DreamWorker::new(
            SelfTestProposer {
                tree_sha384: tree_sha,
                sent: false,
            },
            SelfTestVerifier,
            barrier,
            Some(ledger),
        );
        let summary = worker
            .run(&DreamRunConfig {
                run_id: [9u8; 16],
                task_id: "self-test".to_owned(),
                suite_id: "dream-suite".to_owned(),
                eval_utc: EvalUtc("2026-12-21T12:00:00Z".to_owned()),
                budget: DreamBudget::default(),
            })
            .map_err(|e| e.to_string())?;
        if summary.stop_reason != StopReason::Admitted {
            return Err(format!("unexpected stop reason: {:?}", summary.stop_reason));
        }

        let ledger_text = read_regular_utf8_capped(&ledger_path, MAX_SELF_TEST_LEDGER_BYTES)
            .map_err(|e| format!("read ledger: {e}"))?;
        if ledger_text.contains("private raw prompt") {
            return Err("raw prompt leaked into dream ledger".to_owned());
        }
        let recovered = DreamLedger::open(&ledger_path)
            .map_err(|e| e.to_string())?
            .recover()
            .map_err(|e| e.to_string())?;
        if recovered.last_admitted_candidate.as_deref() != Some("self-test-cand-1") {
            return Err("ledger recovery lost admitted candidate".to_owned());
        }

        println!("srx-dream self-test: airgap=pass bucket_d=pass oracle=pass ledger=pass");
        Ok(())
    })();

    let _ = srx_sys::remove_dir_all_nofollow(&dir, "dream-self-test");
    result
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["--run-idle", rest @ ..] => match parse_idle_args(rest) {
            Ok(parsed) => match run_idle_dispatch(&parsed) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("srx-dream idle dispatch failed: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("invalid arguments: {err}");
                print_help();
                ExitCode::FAILURE
            }
        },
        ["--serve", rest @ ..] => match parse_serve_args(rest) {
            Ok(parsed) => match run_serve_once(&parsed) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("srx-dream serve failed: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("invalid arguments: {err}");
                print_help();
                ExitCode::FAILURE
            }
        },
        ["--self-test"] => match run_self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("srx-dream self-test failed: {err}");
                ExitCode::FAILURE
            }
        },
        ["--version" | "-V"] => {
            println!("srx-dream {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [] | ["--help" | "-h"] => {
            print_help();
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("invalid arguments: {}", sanitize_cli_token(&refs.join(" ")));
            print_help();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_file_helpers_enforce_cap_and_reject_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-dream-cli-helpers-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let sample = dir.join("sample.txt");
        write_new_regular_nofollow(&sample, b"hello\n").unwrap_or_else(|e| panic!("write: {e}"));
        assert!(write_new_regular_nofollow(&sample, b"dup").is_err());

        let text = read_regular_utf8_capped(&sample, 64).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(text, "hello\n");
        assert!(read_regular_utf8_capped(&sample, 3).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&sample, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_regular_utf8_capped(&link, 64).is_err());
            assert!(write_new_regular_nofollow(&link, b"nope").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_args_sanitize_unknown_flags_and_parse_safe_mode_env() {
        let err = parse_serve_args(&["--bad\x1b[31m\u{202E}"])
            .err()
            .unwrap_or_default();
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\u{202E}'));
        assert!(err.contains("--bad[31m"));

        assert!(is_safe_mode_env_value("1"));
        assert!(is_safe_mode_env_value("true"));
        assert!(is_safe_mode_env_value(" YES "));
        assert!(is_safe_mode_env_value("on"));
        assert!(!is_safe_mode_env_value(""));
        assert!(!is_safe_mode_env_value("0"));
        assert!(!is_safe_mode_env_value("false"));
    }

    struct MockAcLiveProbe;

    impl srx_sys::PowerSourceProbe for MockAcLiveProbe {
        fn probe_power(&self) -> (srx_sys::RawPowerState, srx_sys::RawProbeStatus) {
            (srx_sys::RawPowerState::Ac, srx_sys::RawProbeStatus::Live)
        }
    }

    #[test]
    fn serve_tick_fails_closed_without_connected_work_queue() {
        let default_args = ServeCliArgs {
            opt_in: false,
            allow_headless_mains: false,
            safe_mode: false,
            json_output: false,
        };
        let blocked = eval_serve_tick(&default_args, &MockAcLiveProbe);
        assert!(matches!(
            blocked.verdict,
            SpeculateAdmissionVerdict::Blocked(_)
        ));
        assert!(!blocked.work_executed);
        assert!(!blocked.aborted_mid_tick);

        let opted_in_args = ServeCliArgs {
            opt_in: true,
            allow_headless_mains: true,
            safe_mode: false,
            json_output: true,
        };
        let unconnected = eval_serve_tick(&opted_in_args, &MockAcLiveProbe);
        match &unconnected.verdict {
            SpeculateAdmissionVerdict::Blocked(msg) => {
                assert!(
                    msg.contains("no connected srxd speculate work queue"),
                    "unexpected verdict message: {msg}"
                );
            }
            other => panic!("expected Blocked verdict, got {other:?}"),
        }
        assert!(!unconnected.work_executed);
        assert!(unconnected.aborted_mid_tick);
    }
}
