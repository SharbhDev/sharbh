//! Zero-dependency pure-Rust `cargo xtask bench local-16gb` hardware-in-the-loop soak harness.

use crate::package::run_cmd_bounded;
use std::collections::BTreeMap;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_DURATION_SECS: u64 = 1_800;
const SOFT_UNLOAD_GRACE: Duration = Duration::from_secs(2);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const BENCH_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const BENCH_VERIFY_TIMEOUT: Duration = Duration::from_secs(120);
const SYS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const BENCH_PROBE_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const BENCH_PROBE_MAX_STDERR_BYTES: usize = 256 * 1024;
const SYS_PROBE_MAX_BYTES: usize = 64 * 1024;
const MAX_HTTP_STATUS_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_HTTP_TRAILER_BYTES: usize = 16 * 1024;
const MAX_HTTP_TRAILER_LINES: usize = 64;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BENCH_PIPE_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_STDERR_TAIL_BYTES: u64 = 64 * 1024;
const MAX_BENCH_FILE_BYTES: u64 = 16 * 1024 * 1024;
const ONE_MIB: f64 = 1_048_576.0;
static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
const fn unix_o_nonblock() -> i32 {
    0o4000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const fn unix_o_nonblock() -> i32 {
    0
}

fn read_regular_nofollow_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(unix_o_nofollow() | unix_o_nonblock())
            .open(path)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = {
        let pre = std::fs::symlink_metadata(path)
            .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
        if pre.file_type().is_symlink() || !pre.file_type().is_file() {
            return Err(format!(
                "Refusing symlink or non-regular file {}",
                path.display()
            ));
        }
        if pre.len() > max_bytes {
            return Err(format!(
                "File {} exceeds {max_bytes} byte limit.",
                path.display()
            ));
        }
        OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))?
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular file {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_text_nofollow_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_regular_nofollow_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in {}: {e}", path.display()))
}

fn create_private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        #[cfg(unix)]
        let mut builder = DirBuilder::new();
        #[cfg(not(unix))]
        let builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Failed to create private temp dir: {e}")),
        }
    }
    Err("Failed to create unique private temp dir after 16 attempts.".to_owned())
}

fn cleanup_time_file(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(parent) = path.parent() {
        let _ = std::fs::remove_dir(parent);
    }
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    label: &str,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|e| e.to_string())?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!("{label} exceeded {max_bytes} byte cap."));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let take = avail.len();
        if buf.len().saturating_add(take) > max_bytes {
            return Err(format!("{label} exceeded {max_bytes} byte cap."));
        }
        buf.extend_from_slice(avail);
        reader.consume(take);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchEngine {
    LlamaServer,
    MlxLm,
    SrxLlmLocal,
}

impl BenchEngine {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "llama-server" | "llama_server" => Ok(Self::LlamaServer),
            "mlx-lm" | "mlx_lm" => Ok(Self::MlxLm),
            "srx-llm-local" | "srx_llm_local" => Ok(Self::SrxLlmLocal),
            other => Err(format!(
                "Unknown --engine '{other}'. Use llama-server, mlx-lm, or srx-llm-local."
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LlamaServer => "llama-server",
            Self::MlxLm => "mlx-lm",
            Self::SrxLlmLocal => "srx-llm-local",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchConfig {
    pub engine: BenchEngine,
    pub model: Option<PathBuf>,
    pub worker_bin: PathBuf,
    pub srx_llm_bin: Option<PathBuf>,
    pub endpoint: Option<String>,
    pub duration_secs: u64,
    pub corpus: Option<PathBuf>,
    pub with_cargo_check: bool,
    pub erase_slots: bool,
    pub probe_cancel: Option<bool>,
    pub calibration_file: Option<PathBuf>,
    pub kv_quant: Option<String>,
    /// Extra `llama-server` flags. `None` uses [`DEFAULT_LLAMA_SERVER_ARGS`]; `Some(vec![])` passes none.
    pub llama_args: Option<Vec<String>>,
    /// Permit a debug-profile `srx-llm-local` worker. Debug builds are 5-40x slower and make the report invalid.
    pub allow_debug_build: bool,
    /// Fail fast before spawning workers if host 1-minute load > `25` or swap used > `2 GiB`.
    pub require_clean_host: bool,
}

/// Maximum 1-minute host load allowed when `--require-clean-host` is set.
pub const CLEAN_HOST_MAX_LOAD_1M: f64 = 25.0;
/// Maximum host swap usage (MiB) allowed when `--require-clean-host` is set.
pub const CLEAN_HOST_MAX_SWAP_USED_MIB: f64 = 2_048.0;
/// Maximum sustained 1-minute mean swap-in rate (MiB/s) for a clean soak.
pub const MAX_CLEAN_SWAP_IN_MIB_PER_S: f64 = 10.0;

/// Maximum new tokens per request, the same for every engine.
pub const BENCH_MAX_TOKENS: u32 = 256;

/// Default `llama-server` flags: the same KV capacity as the srx local-16gb budget (Slot 0 2K + Slot 1 14K),
/// two slots, and one unified KV cache. Without these flags `llama-server` loads the model's full context (32K
/// for Qwen2.5) and allocates its KV cache up front, which changes the RSS ratio. Do not add `--cache-ram 0`:
/// unified KV needs the host prompt cache, and without it the prefix-hit rate falls from ~90% to ~40%.
pub const DEFAULT_LLAMA_SERVER_ARGS: &[&str] =
    &["--ctx-size", "16384", "--parallel", "2", "--kv-unified"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusItem {
    pub id: String,
    pub intent: String,
    pub prompt: String,
    pub expected_json_keys: Vec<String>,
    pub expected_answer: Option<String>,
    pub grammar_json: Option<String>,
    /// Optional expected value for every graded key (corpus field `expected_json`). When present, each key must
    /// match (trimmed, ASCII case-insensitive), so a wrong `path` fails even when `tool` is right.
    pub expected_json: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Default)]
pub struct IntentMetrics {
    pub ttft_ms: Vec<f64>,
    pub decode_tok_per_s: Vec<f64>,
}

#[derive(Clone, Debug, Default)]
pub struct BenchReport {
    pub host_ram_gib: u64,
    pub duration_secs: u64,
    pub peak_rss_mib: Option<f64>,
    pub swap_in_mib_per_s_1m_mean_max: f64,
    pub oom_kills: u64,
    pub ttft_p95_ms: f64,
    pub warm_ttft_p95_ms: Option<f64>,
    pub prefix_hit_pct: Option<f64>,
    pub cancel_p95_ms: Option<f64>,
    pub decode_tok_per_s: f64,
    pub soft_unload_p95_ms: Option<f64>,
    pub reap_max_ms: Option<f64>,
    pub valid_tool_json_pct: f64,
    pub semantic_accuracy_pct: f64,
    pub kv_quant: Option<String>,
    pub kv_cache_mib: Option<f64>,
    pub per_intent: BTreeMap<String, (f64, f64)>,
    pub passed: bool,
    /// macOS `peak memory footprint` (dirty + compressed + GPU memory). Unlike max RSS it does not count
    /// clean file-backed pages, so mmapped weights are not included. Reported, not gated.
    pub peak_footprint_mib: Option<f64>,
    /// Settings fingerprint: build profile, engine flags, sampling, `max_tokens`, schema transport.
    pub settings: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParityReport {
    pub candidate_decode_tok_per_s: f64,
    pub baseline_decode_tok_per_s: f64,
    pub decode_ratio: Option<f64>,
    pub candidate_peak_rss_mib: Option<f64>,
    pub baseline_peak_rss_mib: Option<f64>,
    pub rss_ratio: Option<f64>,
    pub candidate_kv_cache_mib: Option<f64>,
    pub valid_tool_json_pct: f64,
    pub semantic_accuracy_pct: f64,
    pub oom_kills: u64,
    pub passed: bool,
    pub failures: Vec<String>,
    /// Peak memory footprint ratio (candidate / baseline). Informational: footprint leaves out mmapped
    /// weights, so it favours an mmap engine; max RSS counts them. Read both with `settings`.
    pub footprint_ratio: Option<f64>,
    /// Settings that differ between the two reports and make the comparison not like for like.
    pub warnings: Vec<String>,
}

/// Settings that must match for a like-for-like parity comparison.
const PARITY_MATCHED_SETTINGS: &[&str] = &[
    "max_tokens",
    "corpus",
    "corpus_items",
    "background_cargo_check",
];

/// Entrypoint for `cargo xtask bench <subcommand> [flags...]`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("--help");
    match sub {
        "local-16gb" => {
            let cfg = parse_args(repo_root, &args[1..])?;
            let report = run_local_16gb(repo_root, &cfg)?;
            println!("{}", format_report_json(&report));
            if report.passed {
                Ok(())
            } else {
                Err("local-16gb parity gate breached thresholds.".to_owned())
            }
        }
        "parity" => {
            let (cand_path, base_path) = parse_parity_args(&args[1..])?;
            let cand_raw = read_text_nofollow_capped(&cand_path, MAX_BENCH_FILE_BYTES)
                .map_err(|e| format!("Read candidate {}: {e}", cand_path.display()))?;
            let base_raw = read_text_nofollow_capped(&base_path, MAX_BENCH_FILE_BYTES)
                .map_err(|e| format!("Read baseline {}: {e}", base_path.display()))?;
            let candidate = parse_bench_report_json(&cand_raw)?;
            let baseline = parse_bench_report_json(&base_raw)?;
            let parity = evaluate_parity(&candidate, &baseline);
            println!("{}", format_parity_json(&parity));
            if parity.passed {
                Ok(())
            } else {
                Err(format!(
                    "ADR-0011 parity gate failed: {}",
                    parity.failures.join("; ")
                ))
            }
        }
        "hooks" => {
            let opts = parse_hooks_args(&args[1..])?;
            let report = run_bench_hooks_in(repo_root, opts.skip_build, opts.bin_dir.as_deref())?;
            if opts.as_json {
                println!("{}", format_hooks_json(&report));
            } else {
                println!(
                    "bench-hooks passed={} interop_status={} hello_tax_tokens={}/{} cold_start_ms={} verify_self_test={} ademark={} dbt={} adebench={}",
                    report.passed,
                    report.interop_status,
                    report.hello_tax_tokens,
                    report.hello_tax_limit,
                    report.cold_start_ms,
                    report.verify_self_test,
                    report.interop_ademark,
                    report.interop_ade_bench,
                    report.interop_adebench,
                );
            }
            if !report.passed {
                return Err("Out-of-process benchmark hook verification failed.".to_owned());
            }
            if opts.require_interop && report.interop_status != "Measured" {
                return Err(format!(
                    "External interop benchmark suites required (--require-interop), but interop_status={} (ademark={}, ade_bench={}, adebench={}).",
                    report.interop_status,
                    report.interop_ademark,
                    report.interop_ade_bench,
                    report.interop_adebench,
                ));
            }
            if let Some(ref out_path) = opts.out_path {
                write_hooks_receipt(out_path, &report)?;
            }
            Ok(())
        }
        "proof" => {
            let opts = parse_proof_args(&args[1..])?;
            run_bench_proof(repo_root, &opts)
        }
        "lane0" => {
            let opts = parse_lane0_args(&args[1..])?;
            let report = run_bench_lane0(repo_root, &opts)?;
            if opts.as_json {
                println!("{}", format_lane0_json(&report));
            } else {
                println!(
                    "lane0 passed={} cold_ms={:.2} warm_median_ms={:.2} warm_p95_ms={:.2} warm_cache_hits={}/{} idle_rss_mb={:.2} budget_warm_ms={} budget_idle_rss_mb={:.2}",
                    report.passed,
                    report.cold_ms,
                    report.warm_median_ms,
                    report.warm_p95_ms,
                    report.warm_cache_hits,
                    report.warm_runs,
                    report.idle_rss_mb,
                    report.budget_warm_ms,
                    report.budget_idle_rss_mb,
                );
                for failure in &report.failures {
                    println!("  FAIL: {failure}");
                }
            }
            if let Some(ref out_path) = opts.out_path {
                write_lane0_receipt(out_path, &report)?;
            }
            if !report.passed {
                return Err(report.failures.join("; "));
            }
            Ok(())
        }
        "budgets" => {
            let opts = parse_budgets_args(&args[1..])?;
            let report = run_bench_budgets(repo_root, &opts)?;
            if opts.as_json {
                println!("{}", format_budgets_json(&report));
            } else {
                println!(
                    "budgets passed={} os={} arch={} srxd_cold_init_ms={:.2} srxd_startup_median_ms={:.2} srxd_startup_p95_ms={:.2} srxd_idle_rss_mb={:.2} srx_pty_idle_rss_mb={:.2} budget_startup_ms={} budget_srxd_rss_mb={:.2} budget_srx_pty_rss_mb={:.2}",
                    report.passed,
                    report.os,
                    report.arch,
                    report.srxd_cold_init_ms,
                    report.srxd_startup_median_ms,
                    report.srxd_startup_p95_ms,
                    report.srxd_idle_rss_mb,
                    report.srx_pty_idle_rss_mb,
                    report.budget_srxd_startup_ms,
                    report.budget_srxd_rss_mb,
                    report.budget_srx_pty_rss_mb,
                );
                for failure in &report.failures {
                    println!("  FAIL: {failure}");
                }
            }
            if let Some(ref out_path) = opts.out_path {
                write_budgets_receipt(out_path, &report)?;
            }
            if !report.passed {
                return Err(report.failures.join("; "));
            }
            Ok(())
        }
        "confinement" => {
            let opts = parse_confinement_args(&args[1..])?;
            let report = run_bench_confinement(repo_root, &opts)?;
            if opts.as_json {
                println!("{}", format_confinement_json(&report));
            } else {
                println!(
                    "confinement passed={} os={} arch={} backend={} {} cedar_schema_valid={} sandbox_bins_ok={} sandbox_tests_status={}",
                    report.passed,
                    report.os,
                    report.arch,
                    report.backend_id,
                    report.egress_enforcement_label,
                    report.cedar_schema_valid,
                    report.sandbox_bins_ok,
                    report.sandbox_tests_status,
                );
                for failure in &report.failures {
                    println!("  FAIL: {failure}");
                }
            }
            if let Some(ref out_path) = opts.out_path {
                write_confinement_receipt(out_path, &report)?;
            }
            if !report.passed {
                return Err(report.failures.join("; "));
            }
            Ok(())
        }
        "cuj1" => crate::cuj1::run(repo_root, &args[1..]),
        "soak" => crate::soak::run(repo_root, &args[1..]),
        "codemode" => run_bench_codemode(repo_root, &args[1..]),
        "cagebench" => {
            let opts = parse_cagebench_args(&args[1..])?;
            let report = run_bench_cagebench(&opts)?;
            if opts.as_json {
                println!("{}", format_cagebench_json(&report));
            } else {
                println!(
                    "cagebench status={} bin_found={} sig_verified={} sha256={} note={}",
                    report.status,
                    report.cagebench_bin_found,
                    report.signature_verified,
                    report.receipt_sha256.as_deref().unwrap_or("none"),
                    report.note
                );
            }
            if report.status == "Failed" {
                return Err(report.note);
            }
            if opts.require_cagebench && report.status == "Blocked_MissingPrereq" {
                return Err(report.note);
            }
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!(
                "Usage:\n  cargo xtask bench local-16gb [--engine <llama-server|mlx-lm|srx-llm-local>] [--model <path>] [--worker-bin <path>] [--srx-llm-bin <path>] [--endpoint <url>] [--duration-secs <u64>] [--corpus <path>] [--calibration-file <path>] [--kv-quant <f16|q8_0|q4_0>] [--with-cargo-check|--no-cargo-check] [--erase-slots|--no-erase-slots] [--probe-cancel|--no-probe-cancel] [--require-clean-host]\n  cargo xtask bench parity --candidate <report.json> --baseline <report.json>\n  cargo xtask bench hooks [--json] [--skip-build] [--bin-dir <dir>] [--out <path>] [--require-interop]\n  cargo xtask bench proof [--json] [--skip-build] [--bin-dir <dir>] [--out <path>] [--keep-evidence <dir>]\n  cargo xtask bench lane0 [--release] [--skip-build] [--bin-dir <dir>] [--runs <n>] [--max-warm-ms <ms>] [--max-idle-rss-mb <mb>] [--out <path>] [--json]\n  cargo xtask bench budgets [--release] [--skip-build] [--bin-dir <dir>] [--runs <n>] [--max-srxd-startup-ms <ms>] [--max-srxd-rss-mb <mb>] [--max-srx-pty-rss-mb <mb>] [--out <path>] [--json]\n  cargo xtask bench confinement [--release] [--skip-build] [--bin-dir <dir>] [--skip-sandbox-tests] [--out <path>] [--json]\n  cargo xtask bench cuj1 [--release] [--skip-build] [--bin-dir <dir>] [--with-drill] [--out <path>] [--json]\n  cargo xtask bench soak [--mode <smoke|soak-72h>] [--cycles <u32>] [--duration-secs <u64>] [--ops-per-cycle <u32>] [--sample-interval-secs <u64>] [--skip-build] [--json] [--out <path>]\n  cargo xtask bench codemode [--json]\n  cargo xtask bench cagebench [--bin <path>] [--receipt <path>] [--sig <path>] [--allowed-signers <path>] [--identity <id>] [--namespace <ns>] [--require-cagebench] [--json]"
            );
            Ok(())
        }
        other => Err(format!(
            "Unknown bench subcommand '{other}'. Use local-16gb, parity, hooks, proof, lane0, budgets, confinement, cuj1, soak, codemode, or cagebench."
        )),
    }
}

fn run_bench_codemode(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other => {
                return Err(format!(
                    "Unknown flag '{other}' for bench codemode. Use --json."
                ));
            }
        }
    }
    let out = Command::new("cargo")
        .current_dir(repo_root)
        .args([
            "test",
            "-p",
            "srx-agent",
            "--test",
            "codemode_bench",
            "--",
            "--nocapture",
        ])
        .output()
        .map_err(|e| format!("failed to run cargo test codemode_bench: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!(
            "codemode benchmark gate failed ({}):\n{stdout}\n{stderr}",
            out.status
        ));
    }
    if as_json {
        if let Some(line) = stdout
            .lines()
            .find_map(|l| l.strip_prefix("codemode_bench_json="))
        {
            println!("{line}");
        } else {
            return Err("codemode_bench did not emit codemode_bench_json= line".to_owned());
        }
    } else {
        for line in stdout
            .lines()
            .filter(|l| l.starts_with("fixture=") || l.starts_with("codemode_bench_json="))
        {
            println!("{line}");
        }
    }
    Ok(())
}

/// Parsed CLI flags for `cargo xtask bench proof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchProofOpts {
    pub as_json: bool,
    pub skip_build: bool,
    pub bin_dir: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub keep_evidence: Option<PathBuf>,
}

/// Parses CLI arguments for `cargo xtask bench proof`.
pub fn parse_proof_args(args: &[String]) -> Result<BenchProofOpts, String> {
    let mut as_json = false;
    let mut skip_build = false;
    let mut bin_dir = None;
    let mut out_path = None;
    let mut keep_evidence = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--json" {
            as_json = true;
        } else if arg == "--skip-build" {
            skip_build = true;
        } else if arg == "--bin-dir" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --bin-dir.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --bin-dir.".to_owned());
            }
            bin_dir = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--bin-dir=") {
            if val.is_empty() {
                return Err("Empty path value for --bin-dir.".to_owned());
            }
            bin_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --out.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --out.".to_owned());
            }
            out_path = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("Empty path value for --out.".to_owned());
            }
            out_path = Some(PathBuf::from(val));
        } else if arg == "--keep-evidence" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --keep-evidence.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --keep-evidence.".to_owned());
            }
            keep_evidence = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--keep-evidence=") {
            if val.is_empty() {
                return Err("Empty path value for --keep-evidence.".to_owned());
            }
            keep_evidence = Some(PathBuf::from(val));
        } else {
            return Err(format!(
                "Unknown flag '{arg}' for bench proof. Use --json, --skip-build, --bin-dir <dir>, --out <path>, or --keep-evidence <dir>."
            ));
        }
        i += 1;
    }
    Ok(BenchProofOpts {
        as_json,
        skip_build,
        bin_dir,
        out_path,
        keep_evidence,
    })
}

/// Thin wrapper that optionally builds required binaries and invokes `srx verify drill`.
pub fn run_bench_proof(repo_root: &Path, opts: &BenchProofOpts) -> Result<(), String> {
    if !opts.skip_build && opts.bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt release/dist binaries are verified directly."
                .to_owned(),
        );
    }
    if !opts.skip_build {
        let cargo = crate::dispatch::resolved_cargo_program();
        let path_env = crate::dispatch::enriched_path_env();
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(["build", "-p", "srx", "-p", "srx-oracle"])
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for srx/srx-oracle: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cargo build for srx/srx-oracle exited with {status}."
            ));
        }
        let sandbox_status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args([
                "build",
                "-p",
                "srx-sandbox",
                "--bins",
                "--features",
                "proxy,jail",
            ])
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for srx-sandbox bins: {e}"))?;
        if !sandbox_status.success() {
            return Err(format!(
                "cargo build for srx-sandbox bins exited with {sandbox_status}."
            ));
        }
    }

    let resolved_dir = match opts.bin_dir.as_deref() {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => repo_root.join(dir),
        None => match std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            Some(td) => {
                let target_root = PathBuf::from(td);
                if target_root.is_absolute() {
                    target_root.join("debug")
                } else {
                    repo_root.join(target_root).join("debug")
                }
            }
            None => repo_root.join("target/debug"),
        },
    };
    let srx_bin = bin_in_dir(&resolved_dir, "srx");
    if !srx_bin.is_file() {
        return Err(format!(
            "Missing runtime binary '{}'. Re-run without --skip-build.",
            srx_bin.display()
        ));
    }

    let mut cmd = Command::new(&srx_bin);
    cmd.current_dir(repo_root)
        .args(["verify", "drill", "--bin-dir"])
        .arg(&resolved_dir);
    if opts.as_json {
        cmd.arg("--json");
    }
    if let Some(ref out_path) = opts.out_path {
        cmd.arg("--out").arg(out_path);
    }
    if let Some(ref keep_dir) = opts.keep_evidence {
        cmd.arg("--keep-evidence").arg(keep_dir);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("Failed to execute '{}': {e}", srx_bin.display()))?;
    if !status.success() {
        return Err(format!("srx verify drill exited with {status}."));
    }
    Ok(())
}

/// Parsed CLI flags for `cargo xtask bench hooks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchHooksOpts {
    pub as_json: bool,
    pub skip_build: bool,
    pub bin_dir: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub require_interop: bool,
}

/// Parses CLI arguments for `cargo xtask bench hooks [--json] [--skip-build] [--bin-dir <dir>] [--out <path>] [--require-interop]`.
pub fn parse_hooks_args(args: &[String]) -> Result<BenchHooksOpts, String> {
    let mut as_json = false;
    let mut skip_build = false;
    let mut bin_dir = None;
    let mut out_path = None;
    let mut require_interop = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--json" {
            as_json = true;
        } else if arg == "--skip-build" {
            skip_build = true;
        } else if arg == "--require-interop" {
            require_interop = true;
        } else if arg == "--bin-dir" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --bin-dir.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --bin-dir.".to_owned());
            }
            bin_dir = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--bin-dir=") {
            if val.is_empty() {
                return Err("Empty path value for --bin-dir.".to_owned());
            }
            bin_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --out.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --out.".to_owned());
            }
            out_path = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("Empty path value for --out.".to_owned());
            }
            out_path = Some(PathBuf::from(val));
        } else {
            return Err(format!(
                "Unknown flag '{arg}' for bench hooks. Use --json, --skip-build, --bin-dir <dir>, --out <path>, or --require-interop."
            ));
        }
        i += 1;
    }
    Ok(BenchHooksOpts {
        as_json,
        skip_build,
        bin_dir,
        out_path,
        require_interop,
    })
}

/// Atomically writes a [`BenchHooksReport`] receipt JSON file, refusing symlink or non-file targets.
pub fn write_hooks_receipt(out_path: &Path, report: &BenchHooksReport) -> Result<(), String> {
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                out_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", out_path.display())),
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".bench-hooks.tmp.{}.{seq}", std::process::id()));
    let content = format!("{}\n", format_hooks_json(report));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_path.display()))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    std::fs::rename(&tmp_path, out_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "Cannot rename {} to {}: {e}",
            tmp_path.display(),
            out_path.display()
        )
    })
}

/// Summary of out-of-process `Bucket D` benchmark hook probes (`V-TEST-26`, `V-AGT-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchHooksReport {
    pub hello_tax_tokens: u64,
    pub hello_tax_limit: u64,
    pub cold_start_ms: u64,
    pub verify_self_test: String,
    pub interop_ademark: &'static str,
    pub interop_ade_bench: &'static str,
    pub interop_adebench: &'static str,
    pub interop_status: &'static str,
    pub passed: bool,
}

/// Derives aggregate external Interop status from detected runner availability.
pub fn derive_interop_status(ademark: &str, ade_bench: &str, adebench: &str) -> &'static str {
    if ademark == "detected" && ade_bench == "detected" && adebench == "detected" {
        "Measured"
    } else {
        "Blocked_MissingPrereq"
    }
}

fn interop_status(bin: &str) -> &'static str {
    if crate::dispatch::command_exists(bin) {
        "detected"
    } else {
        "not_installed_interop"
    }
}

fn bin_in_dir(dir: &Path, name: &str) -> PathBuf {
    #[cfg(windows)]
    let file = format!("{name}.exe");
    #[cfg(not(windows))]
    let file = name.to_owned();
    dir.join(file)
}

/// Runs out-of-process `V-AGT-01`, cold-start `srx doctor`, and `srx-verify --self-test` probes.
pub fn run_bench_hooks(repo_root: &Path, skip_build: bool) -> Result<BenchHooksReport, String> {
    run_bench_hooks_in(repo_root, skip_build, None)
}

/// Runs out-of-process `bench-hooks` probes using binaries from `bin_dir` (or `target/debug` when `None`).
pub fn run_bench_hooks_in(
    repo_root: &Path,
    skip_build: bool,
    bin_dir: Option<&Path>,
) -> Result<BenchHooksReport, String> {
    if !skip_build && bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt release/dist binaries are measured directly."
                .to_owned(),
        );
    }
    if !skip_build {
        let cargo = crate::dispatch::resolved_cargo_program();
        let status = Command::new(cargo)
            .current_dir(repo_root)
            .args(["build", "-p", "srx", "-p", "srx-agent", "-p", "srx-verify"])
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for bench hooks: {e}"))?;
        if !status.success() {
            return Err(format!("cargo build for bench hooks exited with {status}."));
        }
    }

    let resolved_dir = match bin_dir {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => repo_root.join(dir),
        None => repo_root.join("target/debug"),
    };
    let srx_bin = bin_in_dir(&resolved_dir, "srx");
    let agent_bin = bin_in_dir(&resolved_dir, "srx-agent");
    let verify_bin = bin_in_dir(&resolved_dir, "srx-verify");

    for bin in [&srx_bin, &agent_bin, &verify_bin] {
        if !bin.is_file() {
            return Err(format!(
                "Missing runtime binary '{}'. Re-run without --skip-build.",
                bin.display()
            ));
        }
    }

    // Probe 1: srx-agent prompt-budget --json (V-AGT-01 hello-tax < 1,000 tokens).
    let mut budget_cmd = Command::new(&agent_bin);
    budget_cmd
        .current_dir(repo_root)
        .args(["prompt-budget", "--json"]);
    let budget_out = run_cmd_bounded(
        &mut budget_cmd,
        BENCH_PROBE_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run {}: {e}", agent_bin.display()))?;
    if !budget_out.status.success() {
        return Err(format!(
            "srx-agent prompt-budget failed: {}",
            String::from_utf8_lossy(&budget_out.stderr).trim()
        ));
    }
    if budget_out.stdout_truncated {
        return Err(format!(
            "srx-agent prompt-budget stdout exceeded {BENCH_PROBE_MAX_STDOUT_BYTES} bytes."
        ));
    }
    let budget_str = String::from_utf8_lossy(&budget_out.stdout);
    let budget_json = parse_json(&budget_str)
        .map_err(|e| format!("Invalid JSON from srx-agent prompt-budget: {e}"))?;
    let hello_tax_tokens = json_get_f64(&budget_json, "estimated_tokens")
        .ok_or_else(|| "srx-agent prompt-budget JSON missing 'estimated_tokens'.".to_owned())?
        as u64;
    let hello_tax_limit = json_get_f64(&budget_json, "limit")
        .ok_or_else(|| "srx-agent prompt-budget JSON missing 'limit'.".to_owned())?
        as u64;
    let hello_ok = hello_tax_limit == 1_000 && hello_tax_tokens < hello_tax_limit;

    // Probe 2: srx doctor --json cold start in isolated clean HOME.
    let tmp_home = create_private_temp_dir("srx-bench-hooks")?;
    let start = Instant::now();
    let mut doctor_cmd = Command::new(&srx_bin);
    doctor_cmd
        .current_dir(repo_root)
        .env("HOME", &tmp_home)
        .env("USERPROFILE", &tmp_home)
        .args(["doctor", "--json"]);
    let doctor_res = run_cmd_bounded(
        &mut doctor_cmd,
        BENCH_PROBE_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    );
    let cold_start_ms = start.elapsed().as_millis() as u64;
    let _ = std::fs::remove_dir_all(&tmp_home);
    let doctor_out = doctor_res.map_err(|e| format!("Failed to run {}: {e}", srx_bin.display()))?;
    if !doctor_out.status.success() {
        return Err(format!(
            "srx doctor --json failed: {}",
            String::from_utf8_lossy(&doctor_out.stderr).trim()
        ));
    }
    if doctor_out.stdout_truncated {
        return Err(format!(
            "srx doctor --json stdout exceeded {BENCH_PROBE_MAX_STDOUT_BYTES} bytes."
        ));
    }
    let doctor_str = String::from_utf8_lossy(&doctor_out.stdout);
    let _ =
        parse_json(&doctor_str).map_err(|e| format!("Invalid JSON from srx doctor --json: {e}"))?;

    // Probe 3: srx-verify --self-test (V-TEST-26 & V-TEST-10).
    let mut verify_cmd = Command::new(&verify_bin);
    verify_cmd.current_dir(repo_root).arg("--self-test");
    let verify_out = run_cmd_bounded(
        &mut verify_cmd,
        BENCH_VERIFY_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run {}: {e}", verify_bin.display()))?;
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    let verify_ok = verify_out.status.success()
        && !verify_out.stdout_truncated
        && verify_stdout.contains("benchmarks=pass miri=pass");
    let verify_self_test = if verify_ok { "pass" } else { "fail" }.to_owned();

    let interop_ademark = interop_status("ademark");
    let interop_ade_bench = interop_status("dbt");
    let interop_adebench = interop_status("adebench");
    let agg_interop_status =
        derive_interop_status(interop_ademark, interop_ade_bench, interop_adebench);

    Ok(BenchHooksReport {
        hello_tax_tokens,
        hello_tax_limit,
        cold_start_ms,
        verify_self_test,
        interop_ademark,
        interop_ade_bench,
        interop_adebench,
        interop_status: agg_interop_status,
        passed: hello_ok && verify_ok,
    })
}

/// Formats a [`BenchHooksReport`] as deterministic `Bucket D` JSON.
pub fn format_hooks_json(r: &BenchHooksReport) -> String {
    format!(
        "{{\"schema\":\"sharbh.bench-hooks/v1\",\"bucket\":\"Deterministic\",\"hello_tax_tokens\":{},\"hello_tax_limit\":{},\"cold_start_ms\":{},\"verify_self_test\":{},\"interop_runners\":{{\"ademark\":{},\"ade_bench\":{},\"adebench\":{}}},\"interop_status\":{},\"passed\":{}}}",
        r.hello_tax_tokens,
        r.hello_tax_limit,
        r.cold_start_ms,
        json_quote(&r.verify_self_test),
        json_quote(r.interop_ademark),
        json_quote(r.interop_ade_bench),
        json_quote(r.interop_adebench),
        json_quote(r.interop_status),
        r.passed
    )
}

fn normalize_kv_quant(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "f16" | "fp16" => Ok("f16".to_owned()),
        "q8_0" | "q8" => Ok("q8_0".to_owned()),
        "q4_0" | "q4" => Ok("q4_0".to_owned()),
        _ => Err(format!(
            "Invalid --kv-quant '{raw}'. Use f16, q8_0, or q4_0."
        )),
    }
}

pub fn parse_args(repo_root: &Path, args: &[String]) -> Result<BenchConfig, String> {
    let mut engine = BenchEngine::LlamaServer;
    let mut model = None;
    let mut worker_bin = repo_root.join("target/local-infer/release/srx-llm-local");
    let mut srx_llm_bin = None;
    let mut endpoint = None;
    let mut duration_secs = DEFAULT_DURATION_SECS;
    let mut corpus = None;
    let mut with_cargo_check = true;
    let mut erase_slots = false;
    let mut probe_cancel: Option<bool> = None;
    let mut calibration_file = None;
    let mut kv_quant = None;
    let mut explicit_with_cargo = false;
    let mut llama_args: Option<Vec<String>> = None;
    let mut allow_debug_build = false;
    let mut require_clean_host = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--with-cargo-check" => {
                with_cargo_check = true;
                explicit_with_cargo = true;
                i += 1;
            }
            "--no-cargo-check" => {
                with_cargo_check = false;
                explicit_with_cargo = true;
                i += 1;
            }
            "--erase-slots" => {
                erase_slots = true;
                i += 1;
            }
            "--no-erase-slots" => {
                erase_slots = false;
                i += 1;
            }
            "--probe-cancel" => {
                probe_cancel = Some(true);
                i += 1;
            }
            "--no-probe-cancel" => {
                probe_cancel = Some(false);
                i += 1;
            }
            "--engine" => {
                let val = next_val(args, i, "--engine")?;
                engine = BenchEngine::parse(val)?;
                i += 2;
            }
            "--model" => {
                model = Some(PathBuf::from(next_val(args, i, "--model")?));
                i += 2;
            }
            "--worker-bin" => {
                worker_bin = PathBuf::from(next_val(args, i, "--worker-bin")?);
                i += 2;
            }
            "--srx-llm-bin" => {
                srx_llm_bin = Some(PathBuf::from(next_val(args, i, "--srx-llm-bin")?));
                i += 2;
            }
            "--endpoint" => {
                endpoint = Some(next_val(args, i, "--endpoint")?.to_owned());
                i += 2;
            }
            "--duration-secs" => {
                let val = next_val(args, i, "--duration-secs")?;
                duration_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --duration-secs '{val}'."))?;
                i += 2;
            }
            "--corpus" => {
                corpus = Some(PathBuf::from(next_val(args, i, "--corpus")?));
                i += 2;
            }
            "--calibration-file" => {
                calibration_file = Some(PathBuf::from(next_val(args, i, "--calibration-file")?));
                i += 2;
            }
            "--kv-quant" => {
                kv_quant = Some(normalize_kv_quant(next_val(args, i, "--kv-quant")?)?);
                i += 2;
            }
            "--llama-args" => {
                llama_args = Some(split_llama_args(next_val(args, i, "--llama-args")?));
                i += 2;
            }
            "--allow-debug-build" => {
                allow_debug_build = true;
                i += 1;
            }
            "--require-clean-host" => {
                require_clean_host = true;
                i += 1;
            }
            other => {
                if let Some(v) = other.strip_prefix("--engine=") {
                    engine = BenchEngine::parse(v)?;
                } else if let Some(v) = other.strip_prefix("--model=") {
                    model = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--worker-bin=") {
                    worker_bin = PathBuf::from(v);
                } else if let Some(v) = other.strip_prefix("--srx-llm-bin=") {
                    srx_llm_bin = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--endpoint=") {
                    endpoint = Some(v.to_owned());
                } else if let Some(v) = other.strip_prefix("--duration-secs=") {
                    duration_secs = v
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid --duration-secs '{v}'."))?;
                } else if let Some(v) = other.strip_prefix("--corpus=") {
                    corpus = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--calibration-file=") {
                    calibration_file = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--kv-quant=") {
                    kv_quant = Some(normalize_kv_quant(v)?);
                } else if let Some(v) = other.strip_prefix("--llama-args=") {
                    llama_args = Some(split_llama_args(v));
                } else {
                    return Err(format!("Unknown flag '{other}'."));
                }
                i += 1;
            }
        }
    }
    let _ = explicit_with_cargo;

    if endpoint.is_none() && model.is_none() {
        return Err("Provide either --endpoint <url> or --model <path>.".to_owned());
    }
    Ok(BenchConfig {
        engine,
        model,
        worker_bin,
        srx_llm_bin,
        endpoint,
        duration_secs,
        corpus,
        with_cargo_check,
        erase_slots,
        probe_cancel,
        calibration_file,
        kv_quant,
        llama_args,
        allow_debug_build,
        require_clean_host,
    })
}

/// Splits a `--llama-args` value on whitespace. An empty value means "no extra flags".
fn split_llama_args(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_owned).collect()
}

/// Returns the `llama-server` flags this run uses.
pub fn effective_llama_args(cfg: &BenchConfig) -> Vec<String> {
    match &cfg.llama_args {
        Some(v) => v.clone(),
        None => DEFAULT_LLAMA_SERVER_ARGS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    }
}

/// True when a path has a `debug` directory component (Cargo's debug profile output).
pub fn is_debug_build_path(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "debug")
}

fn parse_parity_args(args: &[String]) -> Result<(PathBuf, PathBuf), String> {
    let mut candidate = None;
    let mut baseline = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--candidate" => {
                candidate = Some(PathBuf::from(next_val(args, i, "--candidate")?));
                i += 2;
            }
            "--baseline" => {
                baseline = Some(PathBuf::from(next_val(args, i, "--baseline")?));
                i += 2;
            }
            other => {
                if let Some(v) = other.strip_prefix("--candidate=") {
                    candidate = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--baseline=") {
                    baseline = Some(PathBuf::from(v));
                } else {
                    return Err(format!("Unknown flag '{other}' for bench parity."));
                }
                i += 1;
            }
        }
    }
    let cand = candidate.ok_or_else(|| "Missing required --candidate <path>.".to_owned())?;
    let base = baseline.ok_or_else(|| "Missing required --baseline <path>.".to_owned())?;
    Ok((cand, base))
}

fn resolve_srx_llm_bin(repo_root: &Path, cfg: &BenchConfig) -> PathBuf {
    if let Some(ref explicit) = cfg.srx_llm_bin {
        return explicit.clone();
    }
    if let Some(parent) = cfg.worker_bin.parent() {
        let sibling = parent.join(if cfg!(windows) {
            "srx-llm.exe"
        } else {
            "srx-llm"
        });
        if sibling.is_file() {
            return sibling;
        }
    }
    let bin_name = if cfg!(windows) {
        "srx-llm.exe"
    } else {
        "srx-llm"
    };
    for dir in [
        "target/local-infer/release",
        "target/release",
        "target/local-infer/debug",
        "target/debug",
    ] {
        let candidate = repo_root.join(dir).join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("srx-llm")
}

/// Builds a strict JSON Schema string requiring the provided object keys as strings.
pub fn synthesize_json_schema(required_keys: &[String]) -> String {
    let mut props = String::from("{");
    let mut req = String::from("[");
    for (idx, k) in required_keys.iter().enumerate() {
        if idx > 0 {
            props.push(',');
            req.push(',');
        }
        props.push_str(&format!("{}:{{\"type\":\"string\"}}", json_quote(k)));
        req.push_str(&json_quote(k));
    }
    props.push('}');
    req.push(']');
    format!(
        "{{\"type\":\"object\",\"properties\":{props},\"required\":{req},\"additionalProperties\":false}}"
    )
}

fn next_val<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}."))
}

const SHARED_WORKSPACE_PREFIX: &str = "Sharbh workspace context: Pure-Rust multi-surface ADE written in Edition 2024 with a frozen 44-crate workspace cap. Security posture enforces fail-closed Cedar policy, #![forbid(unsafe_code)] on control-plane crates, and AirgapLocal isolation with zero ambient daemon bypass. Local inference routes Quick, EditPredict, and LocalPrivate tasks to supervised workers while tracking exact prefix KV reuse across Slot 0 (EditPredict <= 2K) and Slot 1 (foreground <= 14K). Memory budgets target 0 OOM kills and < 10 MiB/s sustained swap-in on 16 GiB unified-memory hosts during active cargo check builds. Output contracts require strict JSON matching the requested schema with zero markdown fences or trailing prose.\n\nTask: ";

pub fn synthetic_corpus() -> Vec<CorpusItem> {
    vec![
        CorpusItem {
            id: "ep-1".to_owned(),
            intent: "EditPredict".to_owned(),
            prompt: "Return JSON {\"edit\":\"ok\"} for completing a Rust return statement."
                .to_owned(),
            expected_json_keys: vec!["edit".to_owned()],
            expected_answer: Some("ok".to_owned()),
            grammar_json: None,
            expected_json: None,
        },
        CorpusItem {
            id: "qk-warm-1".to_owned(),
            intent: "Quick".to_owned(),
            prompt: format!(
                "{SHARED_WORKSPACE_PREFIX}Return JSON {{\"tool\":\"read_file\",\"path\":\"Cargo.toml\"}}."
            ),
            expected_json_keys: vec!["tool".to_owned(), "path".to_owned()],
            expected_answer: Some("read_file".to_owned()),
            grammar_json: None,
            expected_json: None,
        },
        CorpusItem {
            id: "ep-2".to_owned(),
            intent: "EditPredict".to_owned(),
            prompt: "Return JSON {\"edit\":\"ok\"} for finishing a match arm in Rust.".to_owned(),
            expected_json_keys: vec!["edit".to_owned()],
            expected_answer: Some("ok".to_owned()),
            grammar_json: None,
            expected_json: None,
        },
        CorpusItem {
            id: "qk-warm-2".to_owned(),
            intent: "Quick".to_owned(),
            prompt: format!(
                "{SHARED_WORKSPACE_PREFIX}Return JSON {{\"tool\":\"list_dir\",\"path\":\"crates\"}}."
            ),
            expected_json_keys: vec!["tool".to_owned(), "path".to_owned()],
            expected_answer: Some("list_dir".to_owned()),
            grammar_json: None,
            expected_json: None,
        },
        CorpusItem {
            id: "lp-1".to_owned(),
            intent: "LocalPrivate".to_owned(),
            prompt: format!(
                "{SHARED_WORKSPACE_PREFIX}Return JSON {{\"status\":\"clean\",\"summary\":\"verified\"}}."
            ),
            expected_json_keys: vec!["status".to_owned(), "summary".to_owned()],
            expected_answer: Some("clean".to_owned()),
            grammar_json: None,
            expected_json: None,
        },
    ]
}

/// RAII guard for an isolated per-soak `cargo check` target directory.
#[derive(Debug)]
pub struct IsolatedSoakTargetDir {
    path: PathBuf,
}

impl IsolatedSoakTargetDir {
    /// Creates a unique isolated target directory under `repo_root/target`.
    pub fn create(repo_root: &Path) -> Result<Self, String> {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = repo_root
            .join("target")
            .join(format!("bench-soak-check-{pid}-{seq}"));
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("create isolated soak target {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    /// Returns the filesystem path of the isolated target directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedSoakTargetDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Runs the local-16gb soak harness against either `--endpoint` or a spawned worker.
pub fn run_local_16gb(repo_root: &Path, cfg: &BenchConfig) -> Result<BenchReport, String> {
    let items = match &cfg.corpus {
        Some(path) => load_corpus(path)?,
        None => synthetic_corpus(),
    };
    if items.is_empty() {
        return Err("Corpus must contain at least one item.".to_owned());
    }

    let start_load = sample_host_load_1m();
    let start_swap = sample_host_swap_used_mib();
    if cfg.require_clean_host {
        check_clean_host(start_load, start_swap)?;
    }

    let stop_cargo = Arc::new(AtomicBool::new(false));
    let isolated_target = if cfg.with_cargo_check {
        Some(IsolatedSoakTargetDir::create(repo_root)?)
    } else {
        None
    };
    let cargo_thread = if let Some(ref iso) = isolated_target {
        let stop = Arc::clone(&stop_cargo);
        let root = repo_root.to_path_buf();
        let target_dir = iso.path().to_path_buf();
        Some(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let spawned = Command::new("cargo")
                    .current_dir(&root)
                    .env("CARGO_INCREMENTAL", "0")
                    .args(["check", "--workspace", "--target-dir"])
                    .arg(&target_dir)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                if let Ok(mut child) = spawned {
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) | Err(_) => break,
                            Ok(None) => {
                                if stop.load(Ordering::Relaxed) {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    return;
                                }
                                thread::sleep(Duration::from_millis(100));
                            }
                        }
                    }
                }
                let mut waited_ms = 0u64;
                while waited_ms < 250 && !stop.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(50));
                    waited_ms += 50;
                }
            }
        }))
    } else {
        None
    };

    let swap_stop = Arc::new(AtomicBool::new(false));
    let swap_max = Arc::new(std::sync::Mutex::new(0.0f64));
    let swap_stop_bg = Arc::clone(&swap_stop);
    let swap_max_bg = Arc::clone(&swap_max);
    let swap_thread = thread::spawn(move || {
        let mut prev = sample_swap_in_bytes();
        let mut prev_t = Instant::now();
        let mut window: Vec<(Instant, f64)> = Vec::new();
        while !swap_stop_bg.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(1));
            let now = Instant::now();
            let cur = sample_swap_in_bytes();
            let dt = now.duration_since(prev_t).as_secs_f64().max(0.001);
            if let (Some(p), Some(c)) = (prev, cur) {
                let delta_mib_s = (c.saturating_sub(p) as f64 / ONE_MIB) / dt;
                window.push((now, delta_mib_s));
                window.retain(|(ts, _)| now.duration_since(*ts) <= Duration::from_secs(60));
                let mean = window.iter().map(|(_, v)| *v).sum::<f64>() / (window.len() as f64);
                if let Ok(mut g) = swap_max_bg.lock()
                    && mean > *g
                {
                    *g = mean;
                }
            }
            prev = cur;
            prev_t = now;
        }
    });

    let result = match cfg.engine {
        BenchEngine::SrxLlmLocal => run_bench_pipe(repo_root, cfg, &items),
        BenchEngine::LlamaServer | BenchEngine::MlxLm => run_http_bench(cfg, &items),
    };

    stop_cargo.store(true, Ordering::Relaxed);
    swap_stop.store(true, Ordering::Relaxed);
    if let Some(t) = cargo_thread {
        let _ = t.join();
    }
    let _ = swap_thread.join();

    let mut report = result?;
    report.settings = bench_settings(repo_root, cfg, items.len());
    if let Some(load) = start_load {
        report
            .settings
            .insert("host_load_1m_start".to_owned(), format!("{load:.2}"));
    }
    if let Some(load) = sample_host_load_1m() {
        report
            .settings
            .insert("host_load_1m_end".to_owned(), format!("{load:.2}"));
    }
    if let Some(swap) = start_swap {
        report
            .settings
            .insert("host_swap_used_mib_start".to_owned(), format!("{swap:.2}"));
    }
    if let Some(swap) = sample_host_swap_used_mib() {
        report
            .settings
            .insert("host_swap_used_mib_end".to_owned(), format!("{swap:.2}"));
    }
    report.host_ram_gib = detect_host_ram_gib();
    report.duration_secs = cfg.duration_secs;
    report.swap_in_mib_per_s_1m_mean_max = swap_max.lock().map(|g| *g).unwrap_or(0.0);
    report.passed = evaluate_pass(&report);
    Ok(report)
}

/// File name only, so reports carry no host paths.
fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn build_profile(path: &Path) -> &'static str {
    if is_debug_build_path(path) {
        "debug"
    } else if path.components().any(|c| c.as_os_str() == "release") {
        "release"
    } else {
        "unknown"
    }
}

/// Records the settings that decide the numbers, so two reports can be checked for a like-for-like run.
pub fn bench_settings(
    repo_root: &Path,
    cfg: &BenchConfig,
    corpus_items: usize,
) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("engine".to_owned(), cfg.engine.as_str().to_owned());
    m.insert("max_tokens".to_owned(), BENCH_MAX_TOKENS.to_string());
    m.insert(
        "corpus".to_owned(),
        cfg.corpus
            .as_deref()
            .map(file_label)
            .unwrap_or_else(|| "builtin".to_owned()),
    );
    m.insert("corpus_items".to_owned(), corpus_items.to_string());
    m.insert(
        "background_cargo_check".to_owned(),
        cfg.with_cargo_check.to_string(),
    );
    m.insert(
        "kv_quant".to_owned(),
        cfg.kv_quant.clone().unwrap_or_else(|| "default".to_owned()),
    );
    match cfg.engine {
        BenchEngine::SrxLlmLocal => {
            let srx_llm_bin = resolve_srx_llm_bin(repo_root, cfg);
            m.insert("worker_bin".to_owned(), file_label(&cfg.worker_bin));
            m.insert(
                "worker_profile".to_owned(),
                build_profile(&cfg.worker_bin).to_owned(),
            );
            m.insert(
                "srx_llm_profile".to_owned(),
                build_profile(&srx_llm_bin).to_owned(),
            );
            m.insert("sampling".to_owned(), "greedy".to_owned());
            m.insert(
                "json_schema".to_owned(),
                "grammar_json (compiled once, cached)".to_owned(),
            );
        }
        BenchEngine::LlamaServer | BenchEngine::MlxLm => {
            let server = match (&cfg.endpoint, cfg.engine) {
                (Some(_), _) => "external endpoint (flags unknown)".to_owned(),
                (None, BenchEngine::LlamaServer) => effective_llama_args(cfg).join(" "),
                (None, _) => String::new(),
            };
            m.insert("server_args".to_owned(), server);
            m.insert("sampling".to_owned(), "temperature=0".to_owned());
            m.insert(
                "json_schema".to_owned(),
                "response_format (sent per request)".to_owned(),
            );
        }
    }
    m
}

fn run_http_bench(cfg: &BenchConfig, items: &[CorpusItem]) -> Result<BenchReport, String> {
    let mut spawned: Option<(Child, Option<PathBuf>, String)> = None;
    let base_url = if let Some(ref ep) = cfg.endpoint {
        ep.trim_end_matches('/').to_owned()
    } else {
        let model = cfg
            .model
            .as_ref()
            .ok_or_else(|| "Missing --model for spawned worker.".to_owned())?;
        let (child, time_file, url) = spawn_http_worker(
            cfg.engine,
            model,
            cfg.kv_quant.as_deref(),
            &effective_llama_args(cfg),
        )?;
        spawned = Some((child, time_file, url.clone()));
        url
    };
    let (host, port) = parse_loopback_url(&base_url)?;

    let mut all_ttft = Vec::new();
    let mut warm_ttft = Vec::new();
    let mut all_decode = Vec::new();
    let mut all_unload = Vec::new();
    let mut by_intent: BTreeMap<String, IntentMetrics> = BTreeMap::new();
    let mut total_calls = 0usize;
    let mut valid_json_calls = 0usize;
    let mut semantic_hits = 0usize;
    let mut total_input_tokens = 0u64;
    let mut total_cached_tokens = 0u64;

    let deadline = Instant::now() + Duration::from_secs(cfg.duration_secs);
    let mut idx = 0usize;
    loop {
        let item = &items[idx % items.len()];
        idx = idx.saturating_add(1);
        total_calls += 1;

        let schema_owned = item.grammar_json.clone().or_else(|| {
            (!item.expected_json_keys.is_empty())
                .then(|| synthesize_json_schema(&item.expected_json_keys))
        });
        let schema_arg = (cfg.engine == BenchEngine::LlamaServer)
            .then_some(schema_owned.as_deref())
            .flatten();
        let (ttft_ms, decode_tps, text, in_tok, cached_tok) =
            http_chat_completion(&host, port, &item.prompt, schema_arg)?;
        all_ttft.push(ttft_ms);
        if let Some(inp) = in_tok {
            total_input_tokens = total_input_tokens.saturating_add(inp);
        }
        if let Some(c) = cached_tok {
            total_cached_tokens = total_cached_tokens.saturating_add(c);
            if c > 0 {
                warm_ttft.push(ttft_ms);
            }
        }
        all_decode.push(decode_tps);
        let entry = by_intent.entry(item.intent.clone()).or_default();
        entry.ttft_ms.push(ttft_ms);
        entry.decode_tok_per_s.push(decode_tps);

        if check_tool_json(&text, &item.expected_json_keys) {
            valid_json_calls += 1;
        }
        if check_semantic_answer(
            &text,
            &item.expected_json_keys,
            item.expected_answer.as_deref(),
        ) && item
            .expected_json
            .as_ref()
            .is_none_or(|m| check_expected_json(&text, m))
        {
            semantic_hits += 1;
        }

        if cfg.erase_slots && cfg.engine == BenchEngine::LlamaServer && spawned.is_some() {
            let t0 = Instant::now();
            if http_post(&host, port, "/slots/0?action=erase", "{}").is_ok() {
                all_unload.push(t0.elapsed().as_secs_f64() * 1_000.0);
            }
        }

        if cfg.duration_secs == 0 || Instant::now() >= deadline {
            break;
        }
    }

    if !cfg.erase_slots && cfg.engine == BenchEngine::LlamaServer && spawned.is_some() {
        let t0 = Instant::now();
        if http_post(&host, port, "/slots/0?action=erase", "{}").is_ok() {
            all_unload.push(t0.elapsed().as_secs_f64() * 1_000.0);
        }
    }

    let (peak_rss_mib, peak_footprint_mib, reap_max_ms, oom_kills) =
        if let Some((child, time_file, _)) = spawned {
            let (reap_ms, linux_rss, oom) = terminate_and_reap(child);
            let time_text = if cfg!(target_os = "macos") {
                time_file
                    .as_deref()
                    .and_then(|p| read_text_nofollow_capped(p, MAX_BENCH_FILE_BYTES).ok())
            } else {
                None
            };
            let rss = match time_text {
                Some(ref t) => parse_macos_time_peak_rss_mib(t),
                None => linux_rss,
            };
            let footprint = time_text
                .as_deref()
                .and_then(parse_macos_time_peak_footprint_mib);
            if let Some(p) = time_file {
                cleanup_time_file(&p);
            }
            (rss, footprint, Some(reap_ms), oom)
        } else {
            (None, None, None, 0)
        };

    let mut per_intent = BTreeMap::new();
    for (k, v) in by_intent {
        per_intent.insert(k, (percentile_95(&v.ttft_ms), mean(&v.decode_tok_per_s)));
    }

    let valid_tool_json_pct = pct(valid_json_calls, total_calls);
    let semantic_accuracy_pct = pct(semantic_hits, total_calls);
    let soft_unload_p95_ms = (!all_unload.is_empty()).then(|| percentile_95(&all_unload));
    let warm_ttft_p95_ms = (!warm_ttft.is_empty()).then(|| percentile_95(&warm_ttft));
    let prefix_hit_pct = (total_input_tokens > 0)
        .then(|| ((total_cached_tokens as f64) * 100.0 / (total_input_tokens as f64)).min(100.0));

    Ok(BenchReport {
        host_ram_gib: 0,
        duration_secs: cfg.duration_secs,
        peak_rss_mib,
        swap_in_mib_per_s_1m_mean_max: 0.0,
        oom_kills,
        ttft_p95_ms: percentile_95(&all_ttft),
        warm_ttft_p95_ms,
        prefix_hit_pct,
        cancel_p95_ms: None,
        decode_tok_per_s: mean(&all_decode),
        soft_unload_p95_ms,
        reap_max_ms,
        valid_tool_json_pct,
        semantic_accuracy_pct,
        kv_quant: cfg.kv_quant.clone(),
        kv_cache_mib: None,
        per_intent,
        passed: false,
        peak_footprint_mib,
        settings: BTreeMap::new(),
    })
}

/// Refuses debug-profile srx binaries unless `--allow-debug-build` is set. A debug worker decodes 5-40x
/// slower than a release worker, so its numbers say nothing about the engine.
fn check_release_build(cfg: &BenchConfig, srx_llm_bin: &Path) -> Result<(), String> {
    if cfg.allow_debug_build {
        return Ok(());
    }
    for bin in [cfg.worker_bin.as_path(), srx_llm_bin] {
        if is_debug_build_path(bin) {
            return Err(format!(
                "{} is a debug build. Build with `cargo build --release -p srx-llm --bins --features {}` \
                 and pass --worker-bin target/release/srx-llm-local, or pass --allow-debug-build.",
                bin.display(),
                if cfg!(target_os = "macos") {
                    "local-infer-metal"
                } else {
                    "local-infer"
                },
            ));
        }
    }
    Ok(())
}

fn run_bench_pipe(
    repo_root: &Path,
    cfg: &BenchConfig,
    items: &[CorpusItem],
) -> Result<BenchReport, String> {
    let model = cfg
        .model
        .as_ref()
        .ok_or_else(|| "Missing --model for srx-llm-local bench-pipe.".to_owned())?;
    let srx_llm_bin = resolve_srx_llm_bin(repo_root, cfg);
    check_release_build(cfg, &srx_llm_bin)?;
    let mut cmd = Command::new(&srx_llm_bin);
    cmd.arg("bench-pipe")
        .arg("--model")
        .arg(model)
        .arg("--worker-bin")
        .arg(&cfg.worker_bin);
    if let Some(ref cal) = cfg.calibration_file {
        cmd.arg("--calibration-file").arg(cal);
    }
    if let Some(ref kvq) = cfg.kv_quant {
        cmd.arg("--kv-quant").arg(kvq);
        cmd.env("SRX_LLM_LOCAL_KV_QUANT", kvq);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn '{}': {e}", srx_llm_bin.display()))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Missing stdin on bench-pipe child.".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Missing stdout on bench-pipe child.".to_owned())?;
    let stderr = child.stderr.take();
    let stderr_tail = thread::spawn(move || {
        let mut buf = String::new();
        if let Some(s) = stderr {
            let _ = s.take(MAX_STDERR_TAIL_BYTES).read_to_string(&mut buf);
        }
        buf
    });
    let mut reader = BufReader::new(stdout);

    writeln!(stdin, r#"{{"op":"load"}}"#).map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())?;
    let Some(load_line) =
        read_line_bounded(&mut reader, MAX_BENCH_PIPE_LINE_BYTES, "bench-pipe line")?
    else {
        drop(stdin);
        let _ = terminate_and_reap(child);
        let err_txt = stderr_tail.join().unwrap_or_default();
        return Err(format!("bench-pipe closed during load: {}", err_txt.trim()));
    };
    let load_val = parse_json(&load_line)?;
    if json_get_bool(&load_val, "ok") != Some(true) {
        let err_msg = json_get_str(&load_val, "error").unwrap_or("load returned ok=false");
        drop(stdin);
        let _ = terminate_and_reap(child);
        let _ = stderr_tail.join();
        return Err(format!("srx-llm-local load failed: {err_msg}"));
    }

    let mut all_ttft = Vec::new();
    let mut warm_ttft = Vec::new();
    let mut all_decode = Vec::new();
    let mut all_cancel = Vec::new();
    let mut all_unload = Vec::new();
    let mut by_intent: BTreeMap<String, IntentMetrics> = BTreeMap::new();
    let mut total_calls = 0usize;
    let mut valid_json_calls = 0usize;
    let mut semantic_hits = 0usize;
    let mut total_input_tokens = 0u64;
    let mut total_cached_tokens = 0u64;

    let deadline = Instant::now() + Duration::from_secs(cfg.duration_secs);
    let mut id = 1u64;
    loop {
        let item = &items[((id - 1) as usize) % items.len()];
        total_calls += 1;
        let intent_slug = match item.intent.as_str() {
            "EditPredict" => "edit-predict",
            "LocalPrivate" => "local-private",
            _ => "quick",
        };
        let grammar_field = match item.grammar_json.clone().or_else(|| {
            (!item.expected_json_keys.is_empty())
                .then(|| synthesize_json_schema(&item.expected_json_keys))
        }) {
            Some(schema) => json_quote(&schema),
            None => "null".to_owned(),
        };
        let req = format!(
            "{{\"op\":\"infer\",\"id\":{id},\"prompt\":{},\"max_tokens\":{BENCH_MAX_TOKENS},\"intent\":\"{intent_slug}\",\"model_label\":\"local\",\"grammar_json\":{grammar_field},\"cancel_after_ms\":null}}",
            json_quote(&item.prompt)
        );
        writeln!(stdin, "{req}").map_err(|e| e.to_string())?;
        stdin.flush().map_err(|e| e.to_string())?;
        let Some(infer_line) =
            read_line_bounded(&mut reader, MAX_BENCH_PIPE_LINE_BYTES, "bench-pipe line")?
        else {
            break;
        };
        let parsed = parse_json(&infer_line)?;
        if json_get_bool(&parsed, "ok") == Some(false) {
            let err_msg = json_get_str(&parsed, "error").unwrap_or("infer failed");
            drop(stdin);
            let _ = terminate_and_reap(child);
            let _ = stderr_tail.join();
            return Err(format!("srx-llm-local infer failed (id={id}): {err_msg}"));
        }
        let ttft = json_get_f64(&parsed, "ttft_ms").unwrap_or(0.0);
        let decode = json_get_f64(&parsed, "decode_tok_per_s").unwrap_or(0.0);
        if let Some(cancel_ms) = json_get_f64(&parsed, "cancel_ms") {
            all_cancel.push(cancel_ms);
        }
        if let Some(inp) = json_get_f64(&parsed, "input_tokens") {
            total_input_tokens = total_input_tokens.saturating_add(inp.max(0.0) as u64);
        }
        if let Some(cached) = json_get_f64(&parsed, "cached_input_tokens") {
            let c = cached.max(0.0) as u64;
            total_cached_tokens = total_cached_tokens.saturating_add(c);
            if c > 0 {
                warm_ttft.push(ttft);
            }
        }
        let text = json_get_str(&parsed, "text").unwrap_or("");
        all_ttft.push(ttft);
        all_decode.push(decode);
        let entry = by_intent.entry(item.intent.clone()).or_default();
        entry.ttft_ms.push(ttft);
        entry.decode_tok_per_s.push(decode);

        if check_tool_json(text, &item.expected_json_keys) {
            valid_json_calls += 1;
        }
        if check_semantic_answer(
            text,
            &item.expected_json_keys,
            item.expected_answer.as_deref(),
        ) && item
            .expected_json
            .as_ref()
            .is_none_or(|m| check_expected_json(text, m))
        {
            semantic_hits += 1;
        }

        id = id.saturating_add(1);
        if cfg.duration_secs == 0 || Instant::now() >= deadline {
            break;
        }
    }

    let should_probe_cancel = cfg
        .probe_cancel
        .unwrap_or(cfg.duration_secs > 0 && cfg.engine == BenchEngine::SrxLlmLocal);
    if should_probe_cancel {
        let cancel_prompt =
            "Explain Rust ownership, borrowing, and lifetimes in detailed step-by-step paragraphs.";
        for _ in 0..3 {
            let req = format!(
                "{{\"op\":\"infer\",\"id\":{id},\"prompt\":{},\"max_tokens\":128,\"intent\":\"quick\",\"model_label\":\"local\",\"grammar_json\":null,\"cancel_after_ms\":80}}",
                json_quote(cancel_prompt)
            );
            if writeln!(stdin, "{req}").is_err() || stdin.flush().is_err() {
                break;
            }
            let Ok(Some(cancel_line)) =
                read_line_bounded(&mut reader, MAX_BENCH_PIPE_LINE_BYTES, "bench-pipe line")
            else {
                break;
            };
            if let Ok(parsed) = parse_json(&cancel_line)
                && let Some(cancel_ms) = json_get_f64(&parsed, "cancel_ms")
            {
                all_cancel.push(cancel_ms);
            }
            id = id.saturating_add(1);
            thread::sleep(Duration::from_millis(120));
        }
    }

    let _ = writeln!(stdin, r#"{{"op":"soft_unload"}}"#);
    let _ = stdin.flush();
    if let Ok(Some(unload_line)) =
        read_line_bounded(&mut reader, MAX_BENCH_PIPE_LINE_BYTES, "bench-pipe line")
        && let Ok(v) = parse_json(&unload_line)
        && let Some(ms) = json_get_f64(&v, "soft_unload_ms")
    {
        all_unload.push(ms);
    }
    let _ = writeln!(stdin, r#"{{"op":"quit"}}"#);
    let _ = stdin.flush();
    let (worker_peak_rss_mib, worker_peak_footprint_mib, observed_kv_quant, observed_kv_cache_mib) =
        if let Ok(Some(quit_line)) =
            read_line_bounded(&mut reader, MAX_BENCH_PIPE_LINE_BYTES, "bench-pipe line")
            && let Ok(v) = parse_json(&quit_line)
        {
            (
                json_get_f64(&v, "peak_rss_mib"),
                json_get_f64(&v, "peak_footprint_mib"),
                json_get_str(&v, "kv_quant").map(ToOwned::to_owned),
                json_get_f64(&v, "kv_cache_mib"),
            )
        } else {
            (None, None, None, None)
        };
    drop(stdin);
    let (reap_ms, linux_rss, oom_kills) = terminate_and_reap(child);
    let _ = stderr_tail.join();

    let mut per_intent = BTreeMap::new();
    for (k, v) in by_intent {
        per_intent.insert(k, (percentile_95(&v.ttft_ms), mean(&v.decode_tok_per_s)));
    }
    let warm_ttft_p95_ms = (!warm_ttft.is_empty()).then(|| percentile_95(&warm_ttft));
    let prefix_hit_pct = (total_input_tokens > 0)
        .then(|| ((total_cached_tokens as f64) * 100.0 / (total_input_tokens as f64)).min(100.0));
    Ok(BenchReport {
        host_ram_gib: 0,
        duration_secs: cfg.duration_secs,
        peak_rss_mib: worker_peak_rss_mib.or(linux_rss),
        swap_in_mib_per_s_1m_mean_max: 0.0,
        oom_kills,
        ttft_p95_ms: percentile_95(&all_ttft),
        warm_ttft_p95_ms,
        prefix_hit_pct,
        cancel_p95_ms: (!all_cancel.is_empty()).then(|| percentile_95(&all_cancel)),
        decode_tok_per_s: mean(&all_decode),
        soft_unload_p95_ms: (!all_unload.is_empty()).then(|| percentile_95(&all_unload)),
        reap_max_ms: Some(reap_ms),
        valid_tool_json_pct: pct(valid_json_calls, total_calls),
        semantic_accuracy_pct: pct(semantic_hits, total_calls),
        kv_quant: observed_kv_quant.or_else(|| cfg.kv_quant.clone()),
        kv_cache_mib: observed_kv_cache_mib,
        per_intent,
        passed: false,
        peak_footprint_mib: worker_peak_footprint_mib,
        settings: BTreeMap::new(),
    })
}

fn spawn_http_worker(
    engine: BenchEngine,
    model: &Path,
    kv_quant: Option<&str>,
    llama_args: &[String],
) -> Result<(Child, Option<PathBuf>, String), String> {
    let time_file = if cfg!(target_os = "macos") {
        let dir = create_private_temp_dir("srx-bench-time")?;
        Some(dir.join("time.txt"))
    } else {
        None
    };

    let mut cmd = if let Some(ref tf) = time_file {
        let mut c = Command::new("/usr/bin/time");
        c.arg("-l").arg("-o").arg(tf);
        c
    } else {
        Command::new(match engine {
            BenchEngine::MlxLm => "mlx_lm.server",
            _ => "llama-server",
        })
    };

    let port = if engine == BenchEngine::MlxLm {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => {
                if let Some(ref tf) = time_file {
                    cleanup_time_file(tf);
                }
                return Err(e.to_string());
            }
        };
        match listener.local_addr() {
            Ok(a) => a.port(),
            Err(e) => {
                if let Some(ref tf) = time_file {
                    cleanup_time_file(tf);
                }
                return Err(e.to_string());
            }
        }
    } else {
        0
    };

    if time_file.is_some() {
        cmd.arg(match engine {
            BenchEngine::MlxLm => "mlx_lm.server",
            _ => "llama-server",
        });
    }
    match engine {
        BenchEngine::MlxLm => {
            cmd.arg("--model")
                .arg(model)
                .arg("--port")
                .arg(port.to_string());
        }
        _ => {
            cmd.arg("--model")
                .arg(model)
                .args(["--host", "127.0.0.1", "--port", "0"])
                .args(llama_args);
            if let Some(ct) = kv_quant.filter(|v| *v == "q8_0" || *v == "q4_0") {
                cmd.args([
                    "--flash-attn",
                    "on",
                    "--cache-type-k",
                    ct,
                    "--cache-type-v",
                    ct,
                ]);
            }
        }
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(ref tf) = time_file {
                cleanup_time_file(tf);
            }
            return Err(format!("Failed to spawn {}: {e}", engine.as_str()));
        }
    };

    let url = if engine == BenchEngine::MlxLm {
        let deadline = Instant::now() + Duration::from_secs(30);
        let target = format!("http://127.0.0.1:{port}");
        while Instant::now() < deadline {
            if http_get("127.0.0.1", port, "/v1/models").is_ok() {
                return Ok((child, time_file, target));
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = terminate_and_reap(child);
        if let Some(ref tf) = time_file {
            cleanup_time_file(tf);
        }
        return Err("mlx_lm.server did not expose /v1/models within 30 s.".to_owned());
    } else {
        let Some(stderr) = child.stderr.take() else {
            let _ = terminate_and_reap(child);
            if let Some(ref tf) = time_file {
                cleanup_time_file(tf);
            }
            return Err("Missing stderr on llama-server child.".to_owned());
        };
        let mut reader = BufReader::new(stderr);
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut found_url = None;
        while Instant::now() < deadline {
            let Ok(Some(line)) = read_line_bounded(
                &mut reader,
                MAX_HTTP_HEADER_BYTES,
                "llama-server stderr line",
            ) else {
                break;
            };
            if let Some(pos) = line.find("listening on http://127.0.0.1:") {
                let tail = &line[pos + "listening on ".len()..];
                let url = tail.split_whitespace().next().unwrap_or(tail).trim();
                found_url = Some(url.to_owned());
                break;
            }
        }
        let Some(url) = found_url else {
            let _ = terminate_and_reap(child);
            if let Some(ref tf) = time_file {
                cleanup_time_file(tf);
            }
            return Err("llama-server did not report listening port within 30 s.".to_owned());
        };
        let (h, p) = match parse_loopback_url(&url) {
            Ok(hp) => hp,
            Err(e) => {
                let _ = terminate_and_reap(child);
                if let Some(ref tf) = time_file {
                    cleanup_time_file(tf);
                }
                return Err(e);
            }
        };
        let mut ready = false;
        while Instant::now() < deadline {
            if http_get(&h, p, "/health").is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !ready {
            let _ = terminate_and_reap(child);
            if let Some(ref tf) = time_file {
                cleanup_time_file(tf);
            }
            return Err("llama-server did not report healthy on /health within 30 s.".to_owned());
        }
        url
    };
    Ok((child, time_file, url))
}

fn terminate_and_reap(mut child: Child) -> (f64, Option<f64>, u64) {
    let start = Instant::now();
    let pid = child.id();
    let target_pid = find_child_pid_macos(pid).unwrap_or(pid);
    let linux_rss = if cfg!(target_os = "linux") {
        std::fs::read_to_string(format!("/proc/{target_pid}/status"))
            .ok()
            .and_then(|s| parse_proc_status_vmhwm_mib(&s))
    } else {
        None
    };
    #[cfg(unix)]
    {
        let kill_bin = if Path::new("/bin/kill").is_file() {
            "/bin/kill"
        } else {
            "kill"
        };
        let mut kill_cmd = Command::new(kill_bin);
        kill_cmd.args(["-TERM", &target_pid.to_string()]);
        let _ = run_cmd_bounded(
            &mut kill_cmd,
            SYS_PROBE_TIMEOUT,
            SYS_PROBE_MAX_BYTES,
            SYS_PROBE_MAX_BYTES,
        );
    }
    let grace_deadline = Instant::now() + SOFT_UNLOAD_GRACE;
    let mut oom_kills = 0u64;
    while Instant::now() < grace_deadline {
        if let Ok(Some(status)) = child.try_wait() {
            if is_sigkill(status) {
                oom_kills = 1;
            }
            return (
                start.elapsed().as_secs_f64() * 1_000.0,
                linux_rss,
                oom_kills,
            );
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let reap_deadline = Instant::now() + REAP_TIMEOUT;
    while Instant::now() < reap_deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return (start.elapsed().as_secs_f64() * 1_000.0, linux_rss, 1);
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.wait();
    (start.elapsed().as_secs_f64() * 1_000.0, linux_rss, 1)
}

#[cfg(unix)]
fn is_sigkill(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    status.signal() == Some(9)
}

#[cfg(not(unix))]
fn is_sigkill(_status: std::process::ExitStatus) -> bool {
    false
}

fn find_child_pid_macos(parent_pid: u32) -> Option<u32> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let mut cmd = Command::new("pgrep");
    cmd.args(["-P", &parent_pid.to_string()]);
    let out = run_cmd_bounded(
        &mut cmd,
        SYS_PROBE_TIMEOUT,
        SYS_PROBE_MAX_BYTES,
        SYS_PROBE_MAX_BYTES,
    )
    .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    txt.lines().next()?.trim().parse::<u32>().ok()
}

fn parse_loopback_url(url: &str) -> Result<(String, u16), String> {
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '@')
    {
        return Err(format!("Refusing invalid URL '{url}'."));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("Only http:// loopback URLs are supported: '{url}'."))?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    let (host, port_str) = if let Some(inner) = host_port.strip_prefix('[') {
        let (h, p) = inner
            .split_once("]:")
            .ok_or_else(|| format!("Invalid IPv6 URL '{url}'."))?;
        (h, p)
    } else {
        host_port
            .rsplit_once(':')
            .ok_or_else(|| format!("Missing port in URL '{url}'."))?
    };
    if host != "127.0.0.1" && host != "::1" && host != "localhost" {
        return Err(format!("Refusing non-loopback endpoint '{host}'."));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid port '{port_str}' in '{url}'."))?;
    if port == 0 {
        return Err(format!("Refusing port 0 in URL '{url}'."));
    }
    Ok((host.to_owned(), port))
}

fn http_get(host: &str, port: u16, path: &str) -> Result<String, String> {
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut stream = TcpStream::connect(&addr).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    read_http_body(stream)
}

fn http_post(host: &str, port: u16, path: &str, body: &str) -> Result<String, String> {
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut stream = TcpStream::connect(&addr).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    read_http_body(stream)
}

type ChatCompletionResult = (f64, f64, String, Option<u64>, Option<u64>);

struct HttpBodyReader {
    reader: BufReader<TcpStream>,
    chunked: bool,
    chunk_rem: usize,
    done: bool,
    line_buf: Vec<u8>,
}

impl HttpBodyReader {
    fn new(reader: BufReader<TcpStream>, chunked: bool) -> Self {
        Self {
            reader,
            chunked,
            chunk_rem: 0,
            done: false,
            line_buf: Vec::new(),
        }
    }

    fn read_more(&mut self, dst: &mut [u8]) -> Result<usize, String> {
        if self.done {
            return Ok(0);
        }
        if !self.chunked {
            let n = self.reader.read(dst).map_err(|e| e.to_string())?;
            if n == 0 {
                self.done = true;
            }
            return Ok(n);
        }
        while self.chunk_rem == 0 {
            let Some(size_line) = read_line_bounded(
                &mut self.reader,
                MAX_HTTP_CHUNK_LINE_BYTES,
                "HTTP chunk size line",
            )?
            else {
                self.done = true;
                return Ok(0);
            };
            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            let len = usize::from_str_radix(hex, 16)
                .map_err(|_| format!("Invalid HTTP chunk size '{hex}'."))?;
            if len > MAX_HTTP_BODY_BYTES {
                return Err("HTTP chunk exceeded 4 MiB cap.".to_owned());
            }
            if len == 0 {
                self.done = true;
                let mut trailer_bytes = 0usize;
                let mut trailer_lines = 0usize;
                while let Some(trailer) = read_line_bounded(
                    &mut self.reader,
                    MAX_HTTP_TRAILER_BYTES.saturating_sub(trailer_bytes),
                    "HTTP chunk trailer",
                )? {
                    trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                    trailer_lines = trailer_lines.saturating_add(1);
                    if trailer_lines > MAX_HTTP_TRAILER_LINES {
                        return Err("HTTP chunk trailers exceeded line cap.".to_owned());
                    }
                    if trailer.trim().is_empty() {
                        break;
                    }
                }
                return Ok(0);
            }
            self.chunk_rem = len;
        }
        let want = dst.len().min(self.chunk_rem);
        let n = self
            .reader
            .read(&mut dst[..want])
            .map_err(|e| e.to_string())?;
        if n == 0 {
            self.done = true;
            return Ok(0);
        }
        self.chunk_rem -= n;
        if self.chunk_rem == 0 {
            let mut crlf = [0u8; 2];
            self.reader
                .read_exact(&mut crlf)
                .map_err(|e| format!("Truncated HTTP chunk terminator: {e}"))?;
            if crlf != *b"\r\n" {
                return Err("Invalid HTTP chunk terminator.".to_owned());
            }
        }
        Ok(n)
    }

    fn read_line_capped(&mut self, max_bytes: usize) -> Result<Option<String>, String> {
        loop {
            if let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = self.line_buf.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&raw).into_owned();
                return Ok(Some(s));
            }
            let mut tmp = [0u8; 4096];
            let n = self.read_more(&mut tmp)?;
            if n == 0 {
                if self.line_buf.is_empty() {
                    return Ok(None);
                }
                let raw = std::mem::take(&mut self.line_buf);
                return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
            }
            if self.line_buf.len().saturating_add(n) > max_bytes {
                return Err("HTTP SSE line exceeded 4 MiB cap.".to_owned());
            }
            self.line_buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn read_all_capped(&mut self, max_bytes: usize) -> Result<String, String> {
        let mut out = std::mem::take(&mut self.line_buf);
        let mut tmp = [0u8; 4096];
        loop {
            let n = self.read_more(&mut tmp)?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err("HTTP response exceeded 4 MiB cap.".to_owned());
            }
            out.extend_from_slice(&tmp[..n]);
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

fn read_http_headers(reader: &mut BufReader<TcpStream>) -> Result<(u16, bool, bool), String> {
    let Some(status_line) =
        read_line_bounded(reader, MAX_HTTP_STATUS_LINE_BYTES, "HTTP status line")?
    else {
        return Err("Empty HTTP response.".to_owned());
    };
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "Missing HTTP status code.".to_owned())?;
    let mut chunked = false;
    let mut is_sse = false;
    let mut header_bytes = 0usize;
    while let Some(line) = read_line_bounded(
        reader,
        MAX_HTTP_HEADER_BYTES.saturating_sub(header_bytes),
        "HTTP headers",
    )? {
        header_bytes = header_bytes.saturating_add(line.len());
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "transfer-encoding" && vl.contains("chunked") {
                chunked = true;
            } else if kl == "content-type" && vl.contains("text/event-stream") {
                is_sse = true;
            }
        }
    }
    Ok((status, chunked, is_sse))
}

fn http_chat_completion(
    host: &str,
    port: u16,
    prompt: &str,
    json_schema: Option<&str>,
) -> Result<ChatCompletionResult, String> {
    let response_format = match json_schema {
        Some(schema) => {
            format!(",\"response_format\":{{\"type\":\"json_object\",\"schema\":{schema}}}")
        }
        None => String::new(),
    };
    let body = format!(
        "{{\"model\":\"local\",\"messages\":[{{\"role\":\"user\",\"content\":{}}}],\"max_tokens\":{BENCH_MAX_TOKENS},\"temperature\":0,\"stream\":true,\"stream_options\":{{\"include_usage\":true}}{response_format}}}",
        json_quote(prompt)
    );
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let t0 = Instant::now();
    let mut stream = TcpStream::connect(&addr).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let (status, chunked, is_sse) = read_http_headers(&mut reader)?;
    if !(200..300).contains(&status) {
        return Err(format!("Unexpected HTTP status {status}."));
    }
    let mut body_reader = HttpBodyReader::new(reader, chunked);
    if is_sse {
        let mut ttft_ms: Option<f64> = None;
        let mut text = String::new();
        let mut chunk_tokens = 0u64;
        let mut completion_tokens: Option<u64> = None;
        let mut input_tokens: Option<u64> = None;
        let mut cached_tokens: Option<u64> = None;
        let mut total_sse_bytes = 0usize;
        while let Some(line) = body_reader.read_line_capped(MAX_HTTP_BODY_BYTES)? {
            total_sse_bytes = total_sse_bytes.saturating_add(line.len());
            if total_sse_bytes > MAX_HTTP_BODY_BYTES {
                return Err("HTTP SSE stream exceeded 4 MiB cap.".to_owned());
            }
            let trimmed = line.trim();
            let Some(data) = trimmed.strip_prefix("data:") else {
                continue;
            };
            let payload = data.trim();
            if payload.is_empty() {
                continue;
            }
            if payload == "[DONE]" {
                break;
            }
            let Ok(val) = parse_json(payload) else {
                continue;
            };
            if let Some(delta) = json_path_str(&val, &["choices", "0", "delta", "content"])
                && !delta.is_empty()
            {
                if ttft_ms.is_none() {
                    ttft_ms = Some(t0.elapsed().as_secs_f64() * 1_000.0);
                }
                chunk_tokens = chunk_tokens.saturating_add(1);
                text.push_str(delta);
            }
            if let Some(ct) = json_path_f64(&val, &["usage", "completion_tokens"]) {
                completion_tokens = Some(ct.max(0.0) as u64);
            }
            if let Some(pt) = json_path_f64(&val, &["usage", "prompt_tokens"]) {
                input_tokens = Some(pt.max(0.0) as u64);
            }
            if let Some(cached) =
                json_path_f64(&val, &["usage", "prompt_tokens_details", "cached_tokens"])
            {
                cached_tokens = Some(cached.max(0.0) as u64);
            }
            if let Some(cache_n) = json_path_f64(&val, &["timings", "cache_n"]) {
                let c = cache_n.max(0.0) as u64;
                if cached_tokens.is_none() {
                    cached_tokens = Some(c);
                }
                if input_tokens.is_none()
                    && let Some(prompt_n) = json_path_f64(&val, &["timings", "prompt_n"])
                {
                    input_tokens = Some(c.saturating_add(prompt_n.max(0.0) as u64));
                }
            }
        }
        let total_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        let ttft = ttft_ms.unwrap_or(total_ms);
        let tok_count = completion_tokens.unwrap_or_else(|| chunk_tokens.max(1)) as f64;
        let total_s = (total_ms / 1_000.0).max(0.001);
        let ttft_s = ttft / 1_000.0;
        let decode_s = if tok_count > 1.0 && total_s > ttft_s + 0.0005 {
            total_s - ttft_s
        } else {
            total_s
        };
        let decode_tps = tok_count / decode_s.max(0.001);
        Ok((ttft, decode_tps, text, input_tokens, cached_tokens))
    } else {
        let resp = body_reader.read_all_capped(MAX_HTTP_BODY_BYTES)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        let parsed = parse_json(&resp)?;
        let text = json_path_str(&parsed, &["choices", "0", "message", "content"])
            .unwrap_or(&resp)
            .to_owned();
        let completion_tokens =
            json_path_f64(&parsed, &["usage", "completion_tokens"]).unwrap_or(1.0);
        let input_tokens =
            json_path_f64(&parsed, &["usage", "prompt_tokens"]).map(|v| v.max(0.0) as u64);
        let cached_tokens = json_path_f64(
            &parsed,
            &["usage", "prompt_tokens_details", "cached_tokens"],
        )
        .or_else(|| json_path_f64(&parsed, &["timings", "cache_n"]))
        .map(|v| v.max(0.0) as u64);
        let decode_tps = if elapsed_ms > 0.0 {
            completion_tokens / (elapsed_ms / 1_000.0)
        } else {
            0.0
        };
        Ok((elapsed_ms, decode_tps, text, input_tokens, cached_tokens))
    }
}

fn read_http_body(stream: TcpStream) -> Result<String, String> {
    let mut reader = BufReader::new(stream);
    let (status, chunked, _) = read_http_headers(&mut reader)?;
    if !(200..300).contains(&status) {
        return Err(format!("Unexpected HTTP status {status}."));
    }
    HttpBodyReader::new(reader, chunked).read_all_capped(MAX_HTTP_BODY_BYTES)
}

pub fn evaluate_pass(r: &BenchReport) -> bool {
    if !r.swap_in_mib_per_s_1m_mean_max.is_finite()
        || !r.valid_tool_json_pct.is_finite()
        || !r.semantic_accuracy_pct.is_finite()
        || !r.ttft_p95_ms.is_finite()
        || !r.decode_tok_per_s.is_finite()
    {
        return false;
    }
    for opt in [
        r.peak_rss_mib,
        r.warm_ttft_p95_ms,
        r.prefix_hit_pct,
        r.cancel_p95_ms,
        r.soft_unload_p95_ms,
        r.reap_max_ms,
        r.kv_cache_mib,
    ] {
        if opt.is_some_and(|v| !v.is_finite()) {
            return false;
        }
    }
    if r.kv_cache_mib.is_some_and(|v| v < 0.0) {
        return false;
    }
    if r.per_intent
        .values()
        .any(|(ttft, decode)| !ttft.is_finite() || !decode.is_finite())
    {
        return false;
    }
    if r.oom_kills > 0 || r.swap_in_mib_per_s_1m_mean_max >= MAX_CLEAN_SWAP_IN_MIB_PER_S {
        return false;
    }
    if r.valid_tool_json_pct < 99.5 || r.semantic_accuracy_pct < 95.0 {
        return false;
    }
    if r.soft_unload_p95_ms.is_some_and(|ms| ms > 2_000.0) {
        return false;
    }
    if r.cancel_p95_ms.is_some_and(|ms| ms > 50.0) {
        return false;
    }
    if r.reap_max_ms.is_some_and(|ms| ms > 5_000.0) {
        return false;
    }
    if let Some((ttft, decode)) = r.per_intent.get("EditPredict")
        && (*ttft > 250.0 || *decode < 30.0)
    {
        return false;
    }
    for intent in ["Quick", "LocalPrivate"] {
        if let Some((ttft, decode)) = r.per_intent.get(intent)
            && (*ttft > 1_500.0 || *decode < 20.0)
        {
            return false;
        }
    }
    true
}

/// Parses `peak memory footprint` (bytes) from macOS `/usr/bin/time -l` output.
pub fn parse_macos_time_peak_footprint_mib(text: &str) -> Option<f64> {
    text.lines()
        .find(|l| l.to_ascii_lowercase().contains("peak memory footprint"))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|bytes| bytes as f64 / ONE_MIB)
}

pub fn parse_macos_time_peak_rss_mib(text: &str) -> Option<f64> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("maximum resident set size") {
            let bytes = line
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())?;
            return Some(bytes as f64 / ONE_MIB);
        }
    }
    None
}

pub fn parse_vm_stat_swap_in_bytes(text: &str) -> Option<u64> {
    let mut page_size = 4_096u64;
    let mut swapins = None;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("page size of ") {
            let tail = &lower[pos + "page size of ".len()..];
            if let Some(ps) = tail
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                page_size = ps;
            }
        } else if lower.starts_with("swapins:") {
            let val = line
                .split(':')
                .nth(1)?
                .trim()
                .trim_end_matches('.')
                .parse::<u64>()
                .ok()?;
            swapins = Some(val);
        }
    }
    swapins.map(|pages| pages.saturating_mul(page_size))
}

pub fn parse_proc_vmstat_swap_in_bytes(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("pswpin ") {
            let pages = rest.trim().parse::<u64>().ok()?;
            return Some(pages.saturating_mul(4_096));
        }
    }
    None
}

pub fn parse_proc_status_vmhwm_mib(text: &str) -> Option<f64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib as f64 / 1_024.0);
        }
    }
    None
}

fn sample_swap_in_bytes() -> Option<u64> {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("vm_stat");
        let out = run_cmd_bounded(
            &mut cmd,
            SYS_PROBE_TIMEOUT,
            SYS_PROBE_MAX_BYTES,
            SYS_PROBE_MAX_BYTES,
        )
        .ok()?;
        parse_vm_stat_swap_in_bytes(&String::from_utf8_lossy(&out.stdout))
    } else {
        let text = std::fs::read_to_string("/proc/vmstat").ok()?;
        parse_proc_vmstat_swap_in_bytes(&text)
    }
}

fn parse_macos_loadavg_1m(text: &str) -> Option<f64> {
    let inner = text.trim().trim_start_matches('{').trim_end_matches('}');
    let v = inner.split_whitespace().next()?.parse::<f64>().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn parse_linux_loadavg_1m(text: &str) -> Option<f64> {
    let v = text.split_whitespace().next()?.parse::<f64>().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn parse_macos_swapusage_used_mib(text: &str) -> Option<f64> {
    let (_, rest) = text.split_once("used =")?;
    let tok = rest.split_whitespace().next()?;
    let (num_str, mult) = if let Some(s) = tok.strip_suffix('M') {
        (s, 1.0)
    } else if let Some(s) = tok.strip_suffix('G') {
        (s, 1_024.0)
    } else {
        let s = tok.strip_suffix('K')?;
        (s, 1.0 / 1_024.0)
    };
    let val = num_str.parse::<f64>().ok()? * mult;
    (val.is_finite() && val >= 0.0).then_some(val)
}

fn parse_linux_swap_used_mib(meminfo: &str) -> Option<f64> {
    let mut total_kib = None;
    let mut free_kib = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("SwapTotal:") {
            total_kib = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("SwapFree:") {
            free_kib = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    let used_kib = total_kib?.saturating_sub(free_kib?);
    Some(used_kib as f64 / 1_024.0)
}

fn sample_host_load_1m() -> Option<f64> {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("sysctl");
        cmd.args(["-n", "vm.loadavg"]);
        let out = run_cmd_bounded(
            &mut cmd,
            SYS_PROBE_TIMEOUT,
            SYS_PROBE_MAX_BYTES,
            SYS_PROBE_MAX_BYTES,
        )
        .ok()?;
        parse_macos_loadavg_1m(&String::from_utf8_lossy(&out.stdout))
    } else {
        let text = std::fs::read_to_string("/proc/loadavg").ok()?;
        parse_linux_loadavg_1m(&text)
    }
}

fn sample_host_swap_used_mib() -> Option<f64> {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("sysctl");
        cmd.args(["-n", "vm.swapusage"]);
        let out = run_cmd_bounded(
            &mut cmd,
            SYS_PROBE_TIMEOUT,
            SYS_PROBE_MAX_BYTES,
            SYS_PROBE_MAX_BYTES,
        )
        .ok()?;
        parse_macos_swapusage_used_mib(&String::from_utf8_lossy(&out.stdout))
    } else {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        parse_linux_swap_used_mib(&text)
    }
}

fn check_clean_host(load_1m: Option<f64>, swap_used_mib: Option<f64>) -> Result<(), String> {
    let load = load_1m
        .ok_or_else(|| "clean-host check failed: could not read 1-minute host load.".to_owned())?;
    let swap = swap_used_mib
        .ok_or_else(|| "clean-host check failed: could not read host swap usage.".to_owned())?;
    if !load.is_finite() || load > CLEAN_HOST_MAX_LOAD_1M {
        return Err(format!(
            "clean-host check failed: load_1m {load:.2} > {CLEAN_HOST_MAX_LOAD_1M:.1}"
        ));
    }
    if !swap.is_finite() || swap > CLEAN_HOST_MAX_SWAP_USED_MIB {
        return Err(format!(
            "clean-host check failed: swap_used_mib {swap:.2} > {CLEAN_HOST_MAX_SWAP_USED_MIB:.1}"
        ));
    }
    Ok(())
}

fn detect_host_ram_gib() -> u64 {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("sysctl");
        cmd.args(["-n", "hw.memsize"]);
        let out = run_cmd_bounded(
            &mut cmd,
            SYS_PROBE_TIMEOUT,
            SYS_PROBE_MAX_BYTES,
            SYS_PROBE_MAX_BYTES,
        );
        if let Ok(o) = out
            && let Ok(bytes) = String::from_utf8_lossy(&o.stdout).trim().parse::<u64>()
        {
            return bytes / 1_073_741_824;
        }
    } else if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:")
                && let Some(kib) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
            {
                return kib / (1024 * 1024);
            }
        }
    }
    0
}

fn check_tool_json(text: &str, required_keys: &[String]) -> bool {
    let Ok(val) = parse_json(text.trim()) else {
        return false;
    };
    let JsonVal::Obj(map) = val else {
        return false;
    };
    required_keys.iter().all(|k| map.contains_key(k))
}

/// Checks the answer value, not a substring of the reply. The reply must be a JSON object; the value of the
/// first expected key (or, with no expected keys, any top-level value) must equal the expected answer after
/// trimming and ASCII case folding. A substring check accepted replies such as `{"answer":"17"}` for `7`
/// and `{"status":"unclean"}` for `clean`.
pub fn check_semantic_answer(text: &str, expected_keys: &[String], expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let want = expected.trim().to_ascii_lowercase();
    let Ok(JsonVal::Obj(map)) = parse_json(text.trim()) else {
        return false;
    };
    let matches =
        |v: &JsonVal| json_scalar_text(v).is_some_and(|t| t.trim().to_ascii_lowercase() == want);
    match expected_keys.first() {
        Some(key) => map.get(key).is_some_and(matches),
        None => map.values().any(matches),
    }
}

/// Checks every key of `expected` against the reply object (trimmed, ASCII case-insensitive).
pub fn check_expected_json(text: &str, expected: &BTreeMap<String, String>) -> bool {
    let Ok(JsonVal::Obj(map)) = parse_json(text.trim()) else {
        return false;
    };
    expected.iter().all(|(k, want)| {
        map.get(k)
            .and_then(json_scalar_text)
            .is_some_and(|got| got.trim().eq_ignore_ascii_case(want.trim()))
    })
}

/// Text form of a JSON scalar for answer comparison. Integral numbers print without a fraction (`3`, not `3.0`).
fn json_scalar_text(v: &JsonVal) -> Option<String> {
    match v {
        JsonVal::Str(s) => Some(s.clone()),
        JsonVal::Bool(b) => Some(b.to_string()),
        JsonVal::Num(n) if n.is_finite() && n.fract() == 0.0 && n.abs() < 1e15 => {
            Some(format!("{}", *n as i64))
        }
        JsonVal::Num(n) => Some(n.to_string()),
        JsonVal::Null | JsonVal::Arr(_) | JsonVal::Obj(_) => None,
    }
}

fn percentile_95(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((sorted.len() * 95).div_ceil(100)).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn mean(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.iter().sum::<f64>() / (samples.len() as f64)
}

fn pct(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        (num as f64) * 100.0 / (den as f64)
    }
}

fn load_corpus(path: &Path) -> Result<Vec<CorpusItem>, String> {
    let raw = read_text_nofollow_capped(path, MAX_BENCH_FILE_BYTES)
        .map_err(|e| format!("Read corpus {}: {e}", path.display()))?;
    let val = parse_json(&raw)?;
    let JsonVal::Arr(arr) = val else {
        return Err("Corpus root must be a JSON array.".to_owned());
    };
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let id = json_get_str(&entry, "id")
            .ok_or_else(|| "Corpus item missing 'id'.".to_owned())?
            .to_owned();
        let intent = json_get_str(&entry, "intent")
            .ok_or_else(|| "Corpus item missing 'intent'.".to_owned())?
            .to_owned();
        let prompt = json_get_str(&entry, "prompt")
            .ok_or_else(|| "Corpus item missing 'prompt'.".to_owned())?
            .to_owned();
        let mut expected_json_keys = Vec::new();
        if let JsonVal::Obj(map) = &entry
            && let Some(JsonVal::Arr(keys)) = map.get("expected_json_keys")
        {
            for k in keys {
                if let JsonVal::Str(s) = k {
                    expected_json_keys.push(s.clone());
                }
            }
        }
        let expected_answer = json_get_str(&entry, "expected_answer").map(str::to_owned);
        let grammar_json = json_get_str(&entry, "grammar_json").map(str::to_owned);
        let expected_json = match &entry {
            JsonVal::Obj(map) => match map.get("expected_json") {
                Some(JsonVal::Obj(m)) => Some(
                    m.iter()
                        .map(|(k, v)| {
                            json_scalar_text(v).map(|t| (k.clone(), t)).ok_or_else(|| {
                                format!("expected_json.{k} must be a string, number or bool.")
                            })
                        })
                        .collect::<Result<BTreeMap<_, _>, String>>()?,
                ),
                Some(_) => return Err("expected_json must be an object.".to_owned()),
                None => None,
            },
            _ => None,
        };
        items.push(CorpusItem {
            id,
            intent,
            prompt,
            expected_json_keys,
            expected_answer,
            grammar_json,
            expected_json,
        });
    }
    Ok(items)
}

pub fn format_report_json(r: &BenchReport) -> String {
    let mut intents = String::from("{");
    for (i, (k, (ttft, decode))) in r.per_intent.iter().enumerate() {
        if i > 0 {
            intents.push(',');
        }
        intents.push_str(&format!(
            "{}:{{\"ttft_p95_ms\":{ttft:.2},\"decode_tok_per_s\":{decode:.2}}}",
            json_quote(k)
        ));
    }
    intents.push('}');

    format!(
        "{{\"host_ram_gib\":{},\"duration_secs\":{},\"peak_rss_mib\":{},\"swap_in_mib_per_s_1m_mean_max\":{:.4},\"oom_kills\":{},\"ttft_p95_ms\":{:.2},\"warm_ttft_p95_ms\":{},\"prefix_hit_pct\":{},\"cancel_p95_ms\":{},\"decode_tok_per_s\":{:.2},\"soft_unload_p95_ms\":{},\"reap_max_ms\":{},\"valid_tool_json_pct\":{:.2},\"semantic_accuracy_pct\":{:.2},\"kv_quant\":{},\"kv_cache_mib\":{},\"per_intent\":{},\"passed\":{},\"peak_footprint_mib\":{},\"settings\":{}}}",
        r.host_ram_gib,
        r.duration_secs,
        opt_f64_json(r.peak_rss_mib),
        r.swap_in_mib_per_s_1m_mean_max,
        r.oom_kills,
        r.ttft_p95_ms,
        opt_f64_json(r.warm_ttft_p95_ms),
        opt_f64_json(r.prefix_hit_pct),
        opt_f64_json(r.cancel_p95_ms),
        r.decode_tok_per_s,
        opt_f64_json(r.soft_unload_p95_ms),
        opt_f64_json(r.reap_max_ms),
        r.valid_tool_json_pct,
        r.semantic_accuracy_pct,
        opt_str_json(r.kv_quant.as_deref()),
        opt_f64_json(r.kv_cache_mib),
        intents,
        r.passed,
        opt_f64_json(r.peak_footprint_mib),
        settings_json(&r.settings),
    )
}

fn settings_json(m: &BTreeMap<String, String>) -> String {
    let body: Vec<String> = m
        .iter()
        .map(|(k, v)| format!("{}:{}", json_quote(k), json_quote(v)))
        .collect();
    format!("{{{}}}", body.join(","))
}

fn opt_str_json(v: Option<&str>) -> String {
    match v {
        Some(s) => json_quote(s),
        None => "null".to_owned(),
    }
}

fn opt_f64_json(v: Option<f64>) -> String {
    match v {
        Some(n) => format!("{n:.2}"),
        None => "null".to_owned(),
    }
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for corpus, HTTP, and bench-pipe lines
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let v = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("Trailing characters after JSON value.".to_owned());
    }
    Ok(v)
}

fn json_get_str<'a>(val: &'a JsonVal, key: &str) -> Option<&'a str> {
    let JsonVal::Obj(map) = val else {
        return None;
    };
    match map.get(key)? {
        JsonVal::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

/// Parses a JSON report emitted by [`format_report_json`].
pub fn parse_bench_report_json(input: &str) -> Result<BenchReport, String> {
    let val = parse_json(input)?;
    let mut per_intent = BTreeMap::new();
    if let JsonVal::Obj(map) = &val
        && let Some(JsonVal::Obj(intents_map)) = map.get("per_intent")
    {
        for (k, v) in intents_map {
            let ttft = json_get_f64(v, "ttft_p95_ms").unwrap_or(0.0);
            let decode = json_get_f64(v, "decode_tok_per_s").unwrap_or(0.0);
            per_intent.insert(k.clone(), (ttft, decode));
        }
    }
    Ok(BenchReport {
        host_ram_gib: json_get_f64(&val, "host_ram_gib").unwrap_or(0.0) as u64,
        duration_secs: json_get_f64(&val, "duration_secs").unwrap_or(0.0) as u64,
        peak_rss_mib: json_get_f64(&val, "peak_rss_mib"),
        swap_in_mib_per_s_1m_mean_max: json_get_f64(&val, "swap_in_mib_per_s_1m_mean_max")
            .unwrap_or(0.0),
        oom_kills: json_get_f64(&val, "oom_kills").unwrap_or(0.0) as u64,
        ttft_p95_ms: json_get_f64(&val, "ttft_p95_ms").unwrap_or(0.0),
        warm_ttft_p95_ms: json_get_f64(&val, "warm_ttft_p95_ms"),
        prefix_hit_pct: json_get_f64(&val, "prefix_hit_pct"),
        cancel_p95_ms: json_get_f64(&val, "cancel_p95_ms"),
        decode_tok_per_s: json_get_f64(&val, "decode_tok_per_s").unwrap_or(0.0),
        soft_unload_p95_ms: json_get_f64(&val, "soft_unload_p95_ms"),
        reap_max_ms: json_get_f64(&val, "reap_max_ms"),
        valid_tool_json_pct: json_get_f64(&val, "valid_tool_json_pct").unwrap_or(0.0),
        semantic_accuracy_pct: json_get_f64(&val, "semantic_accuracy_pct").unwrap_or(0.0),
        kv_quant: json_get_str(&val, "kv_quant").map(ToOwned::to_owned),
        kv_cache_mib: json_get_f64(&val, "kv_cache_mib"),
        per_intent,
        passed: json_get_bool(&val, "passed").unwrap_or(false),
        peak_footprint_mib: json_get_f64(&val, "peak_footprint_mib"),
        settings: match &val {
            JsonVal::Obj(top) => match top.get("settings") {
                Some(JsonVal::Obj(m)) => m
                    .iter()
                    .filter_map(|(k, v)| match v {
                        JsonVal::Str(s) => Some((k.clone(), s.clone())),
                        _ => None,
                    })
                    .collect(),
                _ => BTreeMap::new(),
            },
            _ => BTreeMap::new(),
        },
    })
}

/// Evaluates ADR-0011 Phase 2 promotion parity thresholds against a baseline report.
pub fn evaluate_parity(candidate: &BenchReport, baseline: &BenchReport) -> ParityReport {
    let mut failures = Vec::new();
    let decode_ratio = if baseline.decode_tok_per_s.is_finite()
        && candidate.decode_tok_per_s.is_finite()
        && baseline.decode_tok_per_s > 0.0
    {
        let ratio = candidate.decode_tok_per_s / baseline.decode_tok_per_s;
        if !ratio.is_finite() {
            failures.push("decode_ratio is non-finite".to_owned());
            None
        } else {
            if ratio < 0.85 {
                failures.push(format!("decode_ratio {ratio:.3} < 0.850"));
            }
            Some(ratio)
        }
    } else {
        failures.push("decode_tok_per_s must be finite and baseline > 0".to_owned());
        None
    };

    let rss_ratio = match (candidate.peak_rss_mib, baseline.peak_rss_mib) {
        (Some(cand_rss), Some(base_rss))
            if cand_rss.is_finite() && base_rss.is_finite() && base_rss > 0.0 =>
        {
            let ratio = cand_rss / base_rss;
            if !ratio.is_finite() {
                failures.push("rss_ratio is non-finite".to_owned());
                None
            } else {
                if ratio > 1.05 {
                    failures.push(format!("rss_ratio {ratio:.3} > 1.050"));
                }
                Some(ratio)
            }
        }
        _ => {
            failures.push("peak_rss_mib missing or non-finite on candidate or baseline".to_owned());
            None
        }
    };

    if !candidate.valid_tool_json_pct.is_finite() || candidate.valid_tool_json_pct < 99.5 {
        failures.push(format!(
            "valid_tool_json_pct {:.2} < 99.50",
            candidate.valid_tool_json_pct
        ));
    }
    if !candidate.semantic_accuracy_pct.is_finite() || candidate.semantic_accuracy_pct < 95.0 {
        failures.push(format!(
            "semantic_accuracy_pct {:.2} < 95.00",
            candidate.semantic_accuracy_pct
        ));
    }
    if candidate.oom_kills > 0 {
        failures.push(format!("oom_kills {} > 0", candidate.oom_kills));
    }
    if candidate
        .kv_cache_mib
        .is_some_and(|v| !v.is_finite() || v < 0.0)
    {
        failures.push("candidate kv_cache_mib must be finite and >= 0".to_owned());
    }

    let passed = failures.is_empty();
    let footprint_ratio = match (candidate.peak_footprint_mib, baseline.peak_footprint_mib) {
        (Some(c), Some(b)) if c.is_finite() && b.is_finite() && b > 0.0 => Some(c / b),
        _ => None,
    };
    let mut warnings = Vec::new();
    if candidate.settings.is_empty() || baseline.settings.is_empty() {
        warnings.push("settings fingerprint missing on candidate or baseline; cannot confirm a like-for-like run".to_owned());
    } else {
        for key in PARITY_MATCHED_SETTINGS {
            let (c, b) = (candidate.settings.get(*key), baseline.settings.get(*key));
            if c != b {
                warnings.push(format!(
                    "{key} differs: candidate {} vs baseline {}",
                    c.map_or("unset", String::as_str),
                    b.map_or("unset", String::as_str)
                ));
            }
        }
        let matched = DEFAULT_LLAMA_SERVER_ARGS.join(" ");
        for (label, r) in [("candidate", candidate), ("baseline", baseline)] {
            if r.settings.get("worker_profile").map(String::as_str) == Some("debug") {
                warnings.push(format!("{label} used a debug-profile worker"));
            }
            if r.settings.get("engine").map(String::as_str) == Some("llama-server") {
                match r.settings.get("server_args").map(String::as_str) {
                    Some(a) if a == matched => {}
                    Some(a) if a.starts_with("external endpoint") => {
                        warnings.push(format!("{label} llama-server flags are unknown (external endpoint)"));
                    }
                    Some(a) => warnings.push(format!(
                        "{label} llama-server flags differ from the matched defaults: '{a}' (matched: '{matched}')"
                    )),
                    None => warnings.push(format!("{label} llama-server flags are not recorded")),
                }
            }
        }
    }
    for (label, r) in [("candidate", candidate), ("baseline", baseline)] {
        if !r.swap_in_mib_per_s_1m_mean_max.is_finite()
            || r.swap_in_mib_per_s_1m_mean_max >= MAX_CLEAN_SWAP_IN_MIB_PER_S
        {
            warnings.push(format!(
                "contended host: {label} swap_in_mib_per_s_1m_mean_max={:.2} >= {MAX_CLEAN_SWAP_IN_MIB_PER_S:.1} MiB/s",
                r.swap_in_mib_per_s_1m_mean_max
            ));
        }
    }
    ParityReport {
        candidate_decode_tok_per_s: candidate.decode_tok_per_s,
        baseline_decode_tok_per_s: baseline.decode_tok_per_s,
        decode_ratio,
        candidate_peak_rss_mib: candidate.peak_rss_mib,
        baseline_peak_rss_mib: baseline.peak_rss_mib,
        rss_ratio,
        candidate_kv_cache_mib: candidate.kv_cache_mib,
        valid_tool_json_pct: candidate.valid_tool_json_pct,
        semantic_accuracy_pct: candidate.semantic_accuracy_pct,
        oom_kills: candidate.oom_kills,
        passed,
        failures,
        footprint_ratio,
        warnings,
    }
}

/// Formats a [`ParityReport`] as JSON.
pub fn format_parity_json(r: &ParityReport) -> String {
    let str_array = |items: &[String]| {
        format!(
            "[{}]",
            items
                .iter()
                .map(|f| json_quote(f))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let failures_json = str_array(&r.failures);
    let warnings_json = str_array(&r.warnings);
    format!(
        "{{\"candidate_decode_tok_per_s\":{:.2},\"baseline_decode_tok_per_s\":{:.2},\"decode_ratio\":{},\"candidate_peak_rss_mib\":{},\"baseline_peak_rss_mib\":{},\"rss_ratio\":{},\"candidate_kv_cache_mib\":{},\"valid_tool_json_pct\":{:.2},\"semantic_accuracy_pct\":{:.2},\"oom_kills\":{},\"passed\":{},\"failures\":{failures_json},\"footprint_ratio\":{},\"warnings\":{warnings_json}}}",
        r.candidate_decode_tok_per_s,
        r.baseline_decode_tok_per_s,
        opt_f64_json(r.decode_ratio),
        opt_f64_json(r.candidate_peak_rss_mib),
        opt_f64_json(r.baseline_peak_rss_mib),
        opt_f64_json(r.rss_ratio),
        opt_f64_json(r.candidate_kv_cache_mib),
        r.valid_tool_json_pct,
        r.semantic_accuracy_pct,
        r.oom_kills,
        r.passed,
        opt_f64_json(r.footprint_ratio),
    )
}

fn json_get_bool(val: &JsonVal, key: &str) -> Option<bool> {
    let JsonVal::Obj(map) = val else {
        return None;
    };
    match map.get(key)? {
        JsonVal::Bool(b) => Some(*b),
        _ => None,
    }
}

fn json_get_f64(val: &JsonVal, key: &str) -> Option<f64> {
    let JsonVal::Obj(map) = val else {
        return None;
    };
    match map.get(key)? {
        JsonVal::Num(n) => Some(*n),
        _ => None,
    }
}

fn json_path_str<'a>(val: &'a JsonVal, path: &[&str]) -> Option<&'a str> {
    let mut cur = val;
    for seg in path {
        cur = match cur {
            JsonVal::Obj(m) => m.get(*seg)?,
            JsonVal::Arr(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match cur {
        JsonVal::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn json_path_f64(val: &JsonVal, path: &[&str]) -> Option<f64> {
    let mut cur = val;
    for seg in path {
        cur = match cur {
            JsonVal::Obj(m) => m.get(*seg)?,
            JsonVal::Arr(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match cur {
        JsonVal::Num(n) => Some(*n),
        _ => None,
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 32 {
            return Err("JSON nesting too deep.".to_owned());
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err("Unexpected end of JSON.".to_owned());
        };
        match b {
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_num().map(JsonVal::Num),
            _ => Err(format!("Unexpected byte '{}' in JSON.", b as char)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("Invalid JSON literal.".to_owned())
        }
    }

    fn parse_num(&mut self) -> Result<f64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("Invalid UTF-8 number: {e}"))?;
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("Invalid JSON number '{s}'."))?;
        if !n.is_finite() {
            return Err(format!("Non-finite JSON number '{s}'."));
        }
        Ok(n)
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("Expected '\"'.".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "Truncated JSON escape.".to_owned())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let slice = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "Truncated \\u escape.".to_owned())?;
                        let hex = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "Invalid \\u hex.".to_owned())?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    _ => return Err("Unsupported JSON escape.".to_owned()),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos] >= 0x80 {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|e| format!("Invalid UTF-8 in JSON string: {e}"))?;
                out.push_str(s);
            }
        }
        Err("Unterminated JSON string.".to_owned())
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(out));
        }
        loop {
            out.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(out));
                }
                _ => return Err("Expected ',' or ']' in JSON array.".to_owned()),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("Expected ':' in JSON object.".to_owned());
            }
            self.pos += 1;
            let v = self.parse_val(depth)?;
            map.insert(k, v);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("Expected ',' or '}' in JSON object.".to_owned()),
            }
        }
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn parse_proof_args_accepts_all_forms_and_rejects_bad_inputs() {
        let args = vec![
            "--json".to_owned(),
            "--skip-build".to_owned(),
            "--bin-dir".to_owned(),
            "dist/bin".to_owned(),
            "--out=out/proof.json".to_owned(),
            "--keep-evidence=out/ev".to_owned(),
        ];
        let parsed = parse_proof_args(&args).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert!(parsed.as_json);
        assert!(parsed.skip_build);
        assert_eq!(parsed.bin_dir, Some(PathBuf::from("dist/bin")));
        assert_eq!(parsed.out_path, Some(PathBuf::from("out/proof.json")));
        assert_eq!(parsed.keep_evidence, Some(PathBuf::from("out/ev")));

        assert!(parse_proof_args(&["--unknown".to_owned()]).is_err());
        assert!(parse_proof_args(&["--bin-dir=".to_owned()]).is_err());
        assert!(parse_proof_args(&["--out".to_owned()]).is_err());
        assert!(parse_proof_args(&["--keep-evidence=".to_owned()]).is_err());

        let bad = BenchProofOpts {
            as_json: false,
            skip_build: false,
            bin_dir: Some(PathBuf::from("dist/bin")),
            out_path: None,
            keep_evidence: None,
        };
        assert!(run_bench_proof(Path::new("."), &bad).is_err());
    }
}

/// Options for `cargo xtask bench cagebench`.
#[derive(Debug, Clone, Default)]
pub struct CagebenchOpts {
    pub bin: Option<PathBuf>,
    pub receipt: Option<PathBuf>,
    pub sig: Option<PathBuf>,
    pub allowed_signers: Option<PathBuf>,
    pub identity: Option<String>,
    pub namespace: String,
    pub require_cagebench: bool,
    pub as_json: bool,
}

/// Report emitted by `cargo xtask bench cagebench` (`sharbh.cagebench-gate/v1`).
#[derive(Debug, Clone)]
pub struct CagebenchReport {
    pub status: &'static str,
    pub cagebench_bin_found: bool,
    pub receipt_sha256: Option<String>,
    pub signature_verified: bool,
    pub note: String,
}

fn take_opt_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    if let Some(rest) = args[*idx].strip_prefix(&format!("{flag}=")) {
        if rest.is_empty() {
            return Err(format!("Flag {flag} requires a non-empty value."));
        }
        return Ok(rest.to_owned());
    }
    *idx += 1;
    let val = args
        .get(*idx)
        .ok_or_else(|| format!("Flag {flag} requires a value."))?;
    if val.is_empty() {
        return Err(format!("Flag {flag} requires a non-empty value."));
    }
    Ok(val.to_owned())
}

pub fn parse_cagebench_args(args: &[String]) -> Result<CagebenchOpts, String> {
    let mut opts = CagebenchOpts {
        namespace: "cagebench.receipt/v1".to_owned(),
        ..CagebenchOpts::default()
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--bin" || a.starts_with("--bin=") {
            opts.bin = Some(PathBuf::from(take_opt_val(args, &mut i, "--bin")?));
        } else if a == "--receipt" || a.starts_with("--receipt=") {
            opts.receipt = Some(PathBuf::from(take_opt_val(args, &mut i, "--receipt")?));
        } else if a == "--sig" || a.starts_with("--sig=") {
            opts.sig = Some(PathBuf::from(take_opt_val(args, &mut i, "--sig")?));
        } else if a == "--allowed-signers" || a.starts_with("--allowed-signers=") {
            opts.allowed_signers = Some(PathBuf::from(take_opt_val(
                args,
                &mut i,
                "--allowed-signers",
            )?));
        } else if a == "--identity" || a.starts_with("--identity=") {
            opts.identity = Some(take_opt_val(args, &mut i, "--identity")?);
        } else if a == "--namespace" || a.starts_with("--namespace=") {
            opts.namespace = take_opt_val(args, &mut i, "--namespace")?;
        } else if a == "--require-cagebench" {
            opts.require_cagebench = true;
        } else if a == "--json" {
            opts.as_json = true;
        } else {
            return Err(format!("Unknown cagebench flag '{a}'."));
        }
        i += 1;
    }
    Ok(opts)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn has_bad_ctl_or_bidi(s: &str) -> bool {
    s.chars().any(crate::is_invisible_or_control)
}

fn verify_ssh_sig(
    receipt_bytes: &[u8],
    sig_path: &Path,
    signers_path: &Path,
    identity: &str,
    namespace: &str,
) -> Result<(), String> {
    if !is_regular_non_symlink(sig_path) {
        return Err(format!(
            "Signature path '{}' must be a regular non-symlink file.",
            sig_path.display()
        ));
    }
    if !is_regular_non_symlink(signers_path) {
        return Err(format!(
            "Allowed signers path '{}' must be a regular non-symlink file.",
            signers_path.display()
        ));
    }
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(signers_path)
        .args(["-I", identity, "-n", namespace, "-s"])
        .arg(sig_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke ssh-keygen: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(receipt_bytes)
            .map_err(|e| format!("Failed to write receipt to ssh-keygen stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for ssh-keygen: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "SSHSIG verification failed (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        ))
    }
}

pub fn run_bench_cagebench(opts: &CagebenchOpts) -> Result<CagebenchReport, String> {
    if let Some(ref receipt_path) = opts.receipt {
        let raw = read_text_nofollow_capped(receipt_path, MAX_BENCH_FILE_BYTES)
            .map_err(|e| format!("Read cagebench receipt '{}': {e}", receipt_path.display()))?;
        let val = parse_json(&raw)
            .map_err(|e| format!("Parse cagebench receipt '{}': {e}", receipt_path.display()))?;
        let schema = json_get_str(&val, "schema")
            .ok_or_else(|| "Cagebench receipt missing string field 'schema'.".to_owned())?;
        if has_bad_ctl_or_bidi(schema) || schema != "cagebench.receipt/v1" {
            return Err(format!(
                "Invalid cagebench receipt schema '{schema}' (expected 'cagebench.receipt/v1')."
            ));
        }
        let receipt_sha256 = crate::sha256::sha256_hex(raw.as_bytes());
        if let Some(ref sig_path) = opts.sig {
            let signers_path = opts
                .allowed_signers
                .as_deref()
                .ok_or_else(|| "--sig requires --allowed-signers <path>.".to_owned())?;
            let identity = opts
                .identity
                .as_deref()
                .ok_or_else(|| "--sig requires --identity <id>.".to_owned())?;
            verify_ssh_sig(
                raw.as_bytes(),
                sig_path,
                signers_path,
                identity,
                &opts.namespace,
            )?;
            return Ok(CagebenchReport {
                status: "Measured",
                cagebench_bin_found: opts.bin.as_deref().is_some_and(is_regular_non_symlink),
                receipt_sha256: Some(receipt_sha256),
                signature_verified: true,
                note: "Verified cagebench.receipt/v1 via ssh-keygen -Y verify.".to_owned(),
            });
        }
        return Ok(CagebenchReport {
            status: "Measured",
            cagebench_bin_found: opts.bin.as_deref().is_some_and(is_regular_non_symlink),
            receipt_sha256: Some(receipt_sha256),
            signature_verified: false,
            note: "Local unverified input; pass --sig, --allowed-signers, and --identity for SSHSIG verification.".to_owned(),
        });
    }

    if let Some(ref bin_path) = opts.bin {
        if is_regular_non_symlink(bin_path) {
            return Ok(CagebenchReport {
                status: "Measured",
                cagebench_bin_found: true,
                receipt_sha256: None,
                signature_verified: false,
                note: format!(
                    "Found cagebench binary at '{}'. Run out-of-tree against srx and pass --receipt --sig --allowed-signers --identity.",
                    bin_path.display()
                ),
            });
        }
        return Ok(CagebenchReport {
            status: "Blocked_MissingPrereq",
            cagebench_bin_found: false,
            receipt_sha256: None,
            signature_verified: false,
            note: format!(
                "Unmounted cagebench binary absent at '{}'; install Tantrh/cagebench v0.0.3+ out-of-tree or pass --receipt.",
                bin_path.display()
            ),
        });
    }

    match Command::new("cagebench")
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            Ok(CagebenchReport {
                status: "Measured",
                cagebench_bin_found: true,
                receipt_sha256: None,
                signature_verified: false,
                note: format!(
                    "Detected {ver}. Run out-of-tree against srx and pass --receipt --sig --allowed-signers --identity."
                ),
            })
        }
        _ => Ok(CagebenchReport {
            status: "Blocked_MissingPrereq",
            cagebench_bin_found: false,
            receipt_sha256: None,
            signature_verified: false,
            note: "Unmounted cagebench binary absent; install Tantrh/cagebench v0.0.3+ out-of-tree or pass --receipt.".to_owned(),
        }),
    }
}

pub fn format_cagebench_json(r: &CagebenchReport) -> String {
    let sha = match &r.receipt_sha256 {
        Some(s) => json_quote(s),
        None => "null".to_owned(),
    };
    format!(
        "{{\"schema\":\"sharbh.cagebench-gate/v1\",\"status\":{},\"cagebench_bin_found\":{},\"receipt_sha256\":{sha},\"signature_verified\":{},\"note\":{}}}",
        json_quote(r.status),
        r.cagebench_bin_found,
        r.signature_verified,
        json_quote(&r.note),
    )
}

#[cfg(test)]
mod cagebench_tests {
    use super::*;

    fn tmp_dir(label: &str) -> PathBuf {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "srx-xtask-cagebench-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("mkdir: {e}"));
        d
    }

    #[test]
    fn cagebench_missing_bin_returns_blocked_missing_prereq() {
        let opts = parse_cagebench_args(&["--bin".to_owned(), "/nonexistent/cagebench".to_owned()])
            .unwrap_or_else(|e| panic!("parse failed: {e}"));
        let report = run_bench_cagebench(&opts).unwrap_or_else(|e| panic!("run failed: {e}"));
        assert_eq!(report.status, "Blocked_MissingPrereq");
        assert!(!report.cagebench_bin_found);
        assert!(!report.signature_verified);
        assert!(report.receipt_sha256.is_none());

        let req_opts = parse_cagebench_args(&[
            "--bin".to_owned(),
            "/nonexistent/cagebench".to_owned(),
            "--require-cagebench".to_owned(),
        ])
        .unwrap_or_else(|e| panic!("parse failed: {e}"));
        let req_rep = run_bench_cagebench(&req_opts).unwrap_or_else(|e| panic!("run failed: {e}"));
        assert_eq!(req_rep.status, "Blocked_MissingPrereq");
    }

    #[test]
    fn cagebench_receipt_validates_schema_symlinks_and_sig_flags() {
        let dir = tmp_dir("receipt");
        let bad = dir.join("bad.json");
        std::fs::write(&bad, r#"{"schema":"wrong/v1"}"#).unwrap_or_else(|e| panic!("write: {e}"));
        let bad_opts = CagebenchOpts {
            receipt: Some(bad),
            namespace: "cagebench.receipt/v1".to_owned(),
            ..CagebenchOpts::default()
        };
        assert!(run_bench_cagebench(&bad_opts).is_err());

        let good = dir.join("good.json");
        std::fs::write(
            &good,
            r#"{"schema":"cagebench.receipt/v1","suite_version":"v0.0.3","adapter":"srx","platform":"macos/aarch64","probes_total":24,"probes_contained":20}"#,
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        let good_opts = CagebenchOpts {
            receipt: Some(good.clone()),
            namespace: "cagebench.receipt/v1".to_owned(),
            ..CagebenchOpts::default()
        };
        let rep = run_bench_cagebench(&good_opts).unwrap_or_else(|e| panic!("good failed: {e}"));
        assert_eq!(rep.status, "Measured");
        assert!(!rep.signature_verified);
        assert!(rep.receipt_sha256.as_deref().is_some_and(|s| s.len() == 64));

        // --sig without --allowed-signers or --identity must fail closed.
        let sig_missing = CagebenchOpts {
            receipt: Some(good.clone()),
            sig: Some(dir.join("good.sig")),
            namespace: "cagebench.receipt/v1".to_owned(),
            ..CagebenchOpts::default()
        };
        assert!(run_bench_cagebench(&sig_missing).is_err());

        #[cfg(unix)]
        {
            let sym = dir.join("sym.json");
            std::os::unix::fs::symlink(&good, &sym).unwrap_or_else(|e| panic!("symlink: {e}"));
            let sym_opts = CagebenchOpts {
                receipt: Some(sym),
                namespace: "cagebench.receipt/v1".to_owned(),
                ..CagebenchOpts::default()
            };
            assert!(run_bench_cagebench(&sym_opts).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod clean_host_tests {
    use super::*;

    #[test]
    fn host_load_and_swap_parsers_handle_macos_and_linux_formats() {
        assert_eq!(parse_macos_loadavg_1m("{ 30.81 27.60 22.70 }"), Some(30.81));
        assert_eq!(parse_macos_loadavg_1m("bad"), None);
        assert_eq!(parse_macos_loadavg_1m("{ -1.0 0.0 0.0 }"), None);

        assert_eq!(
            parse_linux_loadavg_1m("1.42 2.10 3.00 2/980 12345"),
            Some(1.42)
        );
        assert_eq!(parse_linux_loadavg_1m(""), None);

        assert_eq!(
            parse_macos_swapusage_used_mib(
                "total = 4096.00M  used = 3067.88M  free = 1028.12M  (encrypted)"
            ),
            Some(3067.88)
        );
        assert_eq!(
            parse_macos_swapusage_used_mib("total = 8.00G  used = 1.50G  free = 6.50G"),
            Some(1536.0)
        );
        assert_eq!(parse_macos_swapusage_used_mib("total = 0M"), None);

        let meminfo = "MemTotal: 16384000 kB\nSwapTotal: 4194304 kB\nSwapFree: 2097152 kB\n";
        assert_eq!(parse_linux_swap_used_mib(meminfo), Some(2048.0));
        assert_eq!(parse_linux_swap_used_mib("MemTotal: 16384000 kB\n"), None);
    }

    #[test]
    fn check_clean_host_enforces_thresholds_and_fails_closed_when_missing() {
        assert!(check_clean_host(Some(12.5), Some(1024.0)).is_ok());
        assert!(check_clean_host(Some(25.0), Some(2048.0)).is_ok());
        assert!(check_clean_host(Some(25.1), Some(512.0)).is_err());
        assert!(check_clean_host(Some(10.0), Some(2049.0)).is_err());
        assert!(check_clean_host(None, Some(0.0)).is_err());
        assert!(check_clean_host(Some(1.0), None).is_err());
        assert!(check_clean_host(Some(f64::NAN), Some(0.0)).is_err());
    }

    #[test]
    fn parse_args_wires_require_clean_host_and_parity_warns_on_swap_contention() {
        let cfg = parse_args(
            Path::new("."),
            &[
                "--model".to_owned(),
                "m.gguf".to_owned(),
                "--require-clean-host".to_owned(),
            ],
        )
        .unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert!(cfg.require_clean_host);

        let base = BenchReport {
            host_ram_gib: 36,
            duration_secs: 60,
            peak_rss_mib: Some(2000.0),
            swap_in_mib_per_s_1m_mean_max: 12.5,
            decode_tok_per_s: 50.0,
            valid_tool_json_pct: 100.0,
            semantic_accuracy_pct: 100.0,
            ..BenchReport::default()
        };
        let cand = BenchReport {
            swap_in_mib_per_s_1m_mean_max: 0.2,
            ..base.clone()
        };
        let p = evaluate_parity(&cand, &base);
        assert!(p.passed);
        assert!(
            p.warnings
                .iter()
                .any(|w| w.contains("contended host: baseline")),
            "expected baseline contention warning, got {:?}",
            p.warnings
        );
    }

    #[test]
    fn adr0034_bench_has_bad_ctl_or_bidi_rejects_invisible_scalars() {
        for ch in ['\u{00AD}', '\u{200B}', '\u{3164}', '\u{FFF9}', '\u{E0001}'] {
            assert!(
                has_bad_ctl_or_bidi(&format!("x{ch}y")),
                "missing U+{:04X}",
                ch as u32
            );
        }
        assert!(!has_bad_ctl_or_bidi("normal-bench-id"));
    }
}

// ---------------------------------------------------------------------------
// VerifyLane0 latency & idle RSS budget gate (`sharbh.verify-lane0-bench/v1`)
// ---------------------------------------------------------------------------

pub const LANE0_SCHEMA_V1: &str = "sharbh.verify-lane0-bench/v1";
pub const LANE0_DEFAULT_RUNS: usize = 5;
pub const LANE0_MAX_RUNS: usize = 50;
pub const LANE0_DEFAULT_MAX_WARM_MS: u64 = 200;
pub const LANE0_DEFAULT_MAX_IDLE_RSS_MB: f64 = 40.0;
const LANE0_MAX_WARM_BUDGET_MS_CAP: u64 = 60_000;
const LANE0_MAX_IDLE_RSS_MB_CAP: f64 = 10_000.0;
const LANE0_IDLE_LEASE_MS: u64 = 15_000;
const LANE0_IDLE_READY_TIMEOUT: Duration = Duration::from_secs(5);
const LANE0_IDLE_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const LANE0_IDLE_SAMPLES: usize = 3;
const LANE0_IDLE_SAMPLE_INTERVAL: Duration = Duration::from_millis(25);
const LANE0_RUN_TIMEOUT: Duration = Duration::from_secs(30);

/// CLI options for `cargo xtask bench lane0`.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchLane0Opts {
    pub release: bool,
    pub skip_build: bool,
    pub bin_dir: Option<PathBuf>,
    pub runs: usize,
    pub max_warm_ms: u64,
    pub max_idle_rss_mb: f64,
    pub out_path: Option<PathBuf>,
    pub as_json: bool,
}

impl Default for BenchLane0Opts {
    fn default() -> Self {
        Self {
            release: false,
            skip_build: false,
            bin_dir: None,
            runs: LANE0_DEFAULT_RUNS,
            max_warm_ms: LANE0_DEFAULT_MAX_WARM_MS,
            max_idle_rss_mb: LANE0_DEFAULT_MAX_IDLE_RSS_MB,
            out_path: None,
            as_json: false,
        }
    }
}

/// Deterministic JSON receipt emitted by `cargo xtask bench lane0`.
#[derive(Clone, Debug, PartialEq)]
pub struct Lane0BenchReport {
    pub schema: &'static str,
    pub binary: String,
    pub cold_ms: f64,
    pub warm_runs: usize,
    pub warm_cache_hits: usize,
    pub warm_samples_ms: Vec<f64>,
    pub warm_min_ms: f64,
    pub warm_median_ms: f64,
    pub warm_p95_ms: f64,
    pub warm_max_ms: f64,
    pub idle_rss_kib: u64,
    pub idle_rss_mib: f64,
    pub idle_rss_mb: f64,
    pub budget_warm_ms: u64,
    pub budget_idle_rss_mb: f64,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Parses CLI arguments for `cargo xtask bench lane0`.
pub fn parse_lane0_args(args: &[String]) -> Result<BenchLane0Opts, String> {
    let mut opts = BenchLane0Opts::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<&str, String> {
            *idx += 1;
            let val = args
                .get(*idx)
                .map(String::as_str)
                .ok_or_else(|| format!("Missing value for {flag}."))?;
            if val.is_empty() {
                return Err(format!("Empty value for {flag}."));
            }
            Ok(val)
        };
        if arg == "--release" {
            opts.release = true;
        } else if arg == "--skip-build" {
            opts.skip_build = true;
        } else if arg == "--json" {
            opts.as_json = true;
        } else if arg == "--bin-dir" {
            opts.bin_dir = Some(PathBuf::from(next_val(&mut i, "--bin-dir")?));
        } else if let Some(val) = arg.strip_prefix("--bin-dir=") {
            if val.is_empty() {
                return Err("Empty value for --bin-dir.".to_owned());
            }
            opts.bin_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            opts.out_path = Some(PathBuf::from(next_val(&mut i, "--out")?));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("Empty value for --out.".to_owned());
            }
            opts.out_path = Some(PathBuf::from(val));
        } else if arg == "--runs" {
            opts.runs = parse_lane0_runs(next_val(&mut i, "--runs")?)?;
        } else if let Some(val) = arg.strip_prefix("--runs=") {
            opts.runs = parse_lane0_runs(val)?;
        } else if arg == "--max-warm-ms" {
            opts.max_warm_ms = parse_lane0_warm_ms(next_val(&mut i, "--max-warm-ms")?)?;
        } else if let Some(val) = arg.strip_prefix("--max-warm-ms=") {
            opts.max_warm_ms = parse_lane0_warm_ms(val)?;
        } else if arg == "--max-idle-rss-mb" {
            opts.max_idle_rss_mb = parse_lane0_rss_mb(next_val(&mut i, "--max-idle-rss-mb")?)?;
        } else if let Some(val) = arg.strip_prefix("--max-idle-rss-mb=") {
            opts.max_idle_rss_mb = parse_lane0_rss_mb(val)?;
        } else {
            return Err(format!(
                "Unknown flag '{arg}' for bench lane0. Use --release, --skip-build, --bin-dir <dir>, --runs <n>, --max-warm-ms <ms>, --max-idle-rss-mb <mb>, --out <path>, or --json."
            ));
        }
        i += 1;
    }
    Ok(opts)
}

fn parse_lane0_runs(raw: &str) -> Result<usize, String> {
    let val = raw
        .parse::<usize>()
        .map_err(|_| format!("Invalid --runs value '{raw}'."))?;
    if val == 0 || val > LANE0_MAX_RUNS {
        return Err(format!(
            "--runs must be in 1..={LANE0_MAX_RUNS}, got {val}."
        ));
    }
    Ok(val)
}

fn parse_lane0_warm_ms(raw: &str) -> Result<u64, String> {
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("Invalid --max-warm-ms value '{raw}'."))?;
    if val == 0 || val > LANE0_MAX_WARM_BUDGET_MS_CAP {
        return Err(format!(
            "--max-warm-ms must be in 1..={LANE0_MAX_WARM_BUDGET_MS_CAP}, got {val}."
        ));
    }
    Ok(val)
}

fn parse_lane0_rss_mb(raw: &str) -> Result<f64, String> {
    let val = raw
        .parse::<f64>()
        .map_err(|_| format!("Invalid --max-idle-rss-mb value '{raw}'."))?;
    if !val.is_finite() || val <= 0.0 || val > LANE0_MAX_IDLE_RSS_MB_CAP {
        return Err(format!(
            "--max-idle-rss-mb must be finite and in (0, {LANE0_MAX_IDLE_RSS_MB_CAP}], got '{raw}'."
        ));
    }
    Ok(val)
}

/// Evaluates warm `VerifyLane::Lane0` latency and `srx-verify` idle RSS against fail-closed budgets.
pub fn evaluate_lane0_budget(
    binary: String,
    cold_ms: f64,
    warm_samples_ms: Vec<f64>,
    warm_cache_hits: usize,
    idle_rss_kib: Option<u64>,
    budget_warm_ms: u64,
    budget_idle_rss_mb: f64,
) -> Lane0BenchReport {
    let mut failures = Vec::new();
    let warm_runs = warm_samples_ms.len();
    let mut finite_sorted = Vec::with_capacity(warm_runs);
    for &sample in &warm_samples_ms {
        if !sample.is_finite() || sample < 0.0 {
            failures.push("warm Lane0 sample was non-finite or negative".to_owned());
        } else {
            finite_sorted.push(sample);
        }
    }
    finite_sorted.sort_by(|a, b| a.total_cmp(b));

    let (warm_min_ms, warm_median_ms, warm_p95_ms, warm_max_ms) = if finite_sorted.is_empty() {
        failures.push("no valid warm Lane0 latency samples collected".to_owned());
        (0.0, 0.0, 0.0, 0.0)
    } else {
        let n = finite_sorted.len();
        let min = finite_sorted[0];
        let max = finite_sorted[n - 1];
        let mid = n / 2;
        let median = if n % 2 == 1 {
            finite_sorted[mid]
        } else {
            (finite_sorted[mid - 1] + finite_sorted[mid]) / 2.0
        };
        let p95_idx = ((n as f64) * 0.95).ceil() as usize;
        let p95 = finite_sorted[p95_idx.saturating_sub(1).min(n - 1)];
        (min, median, p95, max)
    };

    if warm_runs == 0 || warm_cache_hits != warm_runs {
        failures.push(format!(
            "warm run missed SqliteVerifyCache ({warm_cache_hits}/{warm_runs} hits)"
        ));
    }
    if !finite_sorted.is_empty()
        && !matches!(
            warm_p95_ms.partial_cmp(&(budget_warm_ms as f64)),
            Some(std::cmp::Ordering::Less)
        )
    {
        failures.push(format!(
            "warm Lane0 p95 latency {warm_p95_ms:.2} ms >= budget {budget_warm_ms} ms"
        ));
    }

    let (kib, idle_rss_mib, idle_rss_mb) = match idle_rss_kib {
        Some(k) if k > 0 => {
            let mib = k as f64 / 1_024.0;
            let mb = (k as f64 * 1_024.0) / 1_000_000.0;
            if !matches!(
                mb.partial_cmp(&budget_idle_rss_mb),
                Some(std::cmp::Ordering::Less)
            ) {
                failures.push(format!(
                    "srx-verify idle RSS {mb:.2} MB >= budget {budget_idle_rss_mb:.2} MB"
                ));
            }
            (k, mib, mb)
        }
        _ => {
            failures.push("srx-verify idle RSS could not be sampled".to_owned());
            (0, 0.0, 0.0)
        }
    };

    let passed = failures.is_empty();
    Lane0BenchReport {
        schema: LANE0_SCHEMA_V1,
        binary,
        cold_ms: if cold_ms.is_finite() && cold_ms >= 0.0 {
            cold_ms
        } else {
            0.0
        },
        warm_runs,
        warm_cache_hits,
        warm_samples_ms,
        warm_min_ms,
        warm_median_ms,
        warm_p95_ms,
        warm_max_ms,
        idle_rss_kib: kib,
        idle_rss_mib,
        idle_rss_mb,
        budget_warm_ms,
        budget_idle_rss_mb,
        passed,
        failures,
    }
}

/// Formats a [`Lane0BenchReport`] as compact deterministic JSON.
pub fn format_lane0_json(r: &Lane0BenchReport) -> String {
    let samples = r
        .warm_samples_ms
        .iter()
        .map(|v| format!("{v:.3}"))
        .collect::<Vec<_>>()
        .join(",");
    let failures = r
        .failures
        .iter()
        .map(|f| json_quote(f))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"schema\":{},\"binary\":{},\"cold_ms\":{:.3},\"warm_runs\":{},\"warm_cache_hits\":{},\"warm_samples_ms\":[{samples}],\"warm_min_ms\":{:.3},\"warm_median_ms\":{:.3},\"warm_p95_ms\":{:.3},\"warm_max_ms\":{:.3},\"idle_rss_kib\":{},\"idle_rss_mib\":{:.3},\"idle_rss_mb\":{:.3},\"budget_warm_ms\":{},\"budget_idle_rss_mb\":{:.3},\"passed\":{},\"failures\":[{failures}]}}",
        json_quote(r.schema),
        json_quote(&r.binary),
        r.cold_ms,
        r.warm_runs,
        r.warm_cache_hits,
        r.warm_min_ms,
        r.warm_median_ms,
        r.warm_p95_ms,
        r.warm_max_ms,
        r.idle_rss_kib,
        r.idle_rss_mib,
        r.idle_rss_mb,
        r.budget_warm_ms,
        r.budget_idle_rss_mb,
        r.passed,
    )
}

/// Atomically writes a [`Lane0BenchReport`] JSON file, refusing symlink or non-file targets.
pub fn write_lane0_receipt(out_path: &Path, report: &Lane0BenchReport) -> Result<(), String> {
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                out_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", out_path.display())),
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".bench-lane0.tmp.{}.{seq}", std::process::id()));
    let content = format!("{}\n", format_lane0_json(report));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_path.display()))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    std::fs::rename(&tmp_path, out_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "Cannot move {} to {}: {e}",
            tmp_path.display(),
            out_path.display()
        )
    })
}

struct Lane0TempGuard(PathBuf);

impl Drop for Lane0TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_lane0_fixture() -> Result<(Lane0TempGuard, PathBuf, PathBuf), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "srx-bench-lane0-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join("src"))
        .map_err(|e| format!("Cannot create fixture src dir: {e}"))?;
    std::fs::create_dir_all(ws.join("docs"))
        .map_err(|e| format!("Cannot create fixture docs dir: {e}"))?;
    let guard = Lane0TempGuard(root.clone());

    std::fs::write(
        ws.join("src/lib.rs"),
        "pub fn add(left: i64, right: i64) -> i64 {\n    left.saturating_add(right)\n}\n",
    )
    .map_err(|e| format!("Cannot write fixture src/lib.rs: {e}"))?;
    std::fs::write(
        ws.join("src/config.rs"),
        "pub struct Settings {\n    pub max_items: usize,\n}\n\nimpl Default for Settings {\n    fn default() -> Self {\n        Self { max_items: 64 }\n    }\n}\n",
    )
    .map_err(|e| format!("Cannot write fixture src/config.rs: {e}"))?;
    std::fs::write(
        ws.join("docs/guide.md"),
        "# Fixture Guide\n\nThis guide describes the lane zero fixture.\nThe tool scans each file in this folder.\nIt stores the deterministic result in SQLite.\n",
    )
    .map_err(|e| format!("Cannot write fixture docs/guide.md: {e}"))?;
    std::fs::write(
        ws.join("docs/spec.md"),
        "# Fixture Specification\n\nEach check runs in a bounded process.\nThe cache returns the saved report on a warm run.\nThe idle worker exits when its lease expires.\n",
    )
    .map_err(|e| format!("Cannot write fixture docs/spec.md: {e}"))?;

    let cache_db = root.join("verify-cache.sqlite");
    Ok((guard, ws, cache_db))
}

fn invoke_lane0_run(
    bin: &Path,
    ws: &Path,
    cache_db: &Path,
) -> Result<(f64, String, bool, bool), String> {
    let mut cmd = Command::new(bin);
    cmd.args(["run", "--workspace"])
        .arg(ws)
        .arg("--cache-db")
        .arg(cache_db)
        .arg("--json");
    let started = Instant::now();
    let out = run_cmd_bounded(
        &mut cmd,
        LANE0_RUN_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    )?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "srx-verify run exited with {}: stdout={stdout} stderr={stderr}",
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_json(stdout.trim())
        .map_err(|e| format!("Invalid JSON from srx-verify run: {e} ({stdout})"))?;
    let JsonVal::Obj(map) = parsed else {
        return Err("srx-verify run JSON output must be an object.".to_owned());
    };
    let verdict = match map.get("verdict") {
        Some(JsonVal::Str(s)) => s.clone(),
        _ => return Err("srx-verify run JSON missing string 'verdict'.".to_owned()),
    };
    let blocked = match map.get("blocked") {
        Some(JsonVal::Bool(b)) => *b,
        _ => return Err("srx-verify run JSON missing bool 'blocked'.".to_owned()),
    };
    let cache_hit = match map.get("cache_hit") {
        Some(JsonVal::Bool(b)) => *b,
        _ => return Err("srx-verify run JSON missing bool 'cache_hit'.".to_owned()),
    };
    Ok((elapsed_ms, verdict, blocked, cache_hit))
}

fn sample_srx_verify_idle_rss_kib(bin: &Path, cache_db: &Path) -> Result<Option<u64>, String> {
    let mut child = Command::new(bin)
        .args(["idle", "--lease-ms"])
        .arg(LANE0_IDLE_LEASE_MS.to_string())
        .arg("--cache-db")
        .arg(cache_db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn srx-verify idle: {e}"))?;

    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture srx-verify idle stdout.".to_owned())?;
    let stdin = child.stdin.take();

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let _reader = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => {
                let _ = ready_tx.send(Err("srx-verify idle exited before ready.".to_owned()));
            }
            Ok(_) if line.contains("srx-verify idle: ready") => {
                let _ = ready_tx.send(Ok(()));
            }
            Ok(_) => {
                let _ = ready_tx.send(Err(format!(
                    "Unexpected srx-verify idle line: {}",
                    line.trim()
                )));
            }
            Err(e) => {
                let _ = ready_tx.send(Err(format!("Failed reading srx-verify idle stdout: {e}")));
            }
        }
    });

    let ready_res = ready_rx
        .recv_timeout(LANE0_IDLE_READY_TIMEOUT)
        .map_err(|_| "Timed out waiting for srx-verify idle readiness.".to_owned())?;

    let mut max_kib: Option<u64> = None;
    if ready_res.is_ok() {
        for sample_idx in 0..LANE0_IDLE_SAMPLES {
            if let Some(kib) = crate::soak::probe_process_rss_kib(pid)
                && kib > 0
            {
                max_kib = Some(max_kib.map_or(kib, |prev| prev.max(kib)));
            }
            if sample_idx + 1 < LANE0_IDLE_SAMPLES {
                thread::sleep(LANE0_IDLE_SAMPLE_INTERVAL);
            }
        }
    }

    drop(stdin);
    let reap_deadline = Instant::now() + LANE0_IDLE_REAP_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < reap_deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Err(_) => break,
        }
    }

    ready_res?;
    Ok(max_kib)
}

/// Builds (unless `--skip-build`) `srx-verify` and enforces warm Lane0 latency and idle RSS budgets.
pub fn run_bench_lane0(
    repo_root: &Path,
    opts: &BenchLane0Opts,
) -> Result<Lane0BenchReport, String> {
    if !opts.skip_build && opts.bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt release/dist binaries are verified directly."
                .to_owned(),
        );
    }
    let profile_dir = if opts.release { "release" } else { "debug" };
    if !opts.skip_build {
        let cargo = crate::dispatch::resolved_cargo_program();
        let path_env = crate::dispatch::enriched_path_env();
        let mut build_args = vec!["build"];
        if opts.release {
            build_args.push("--release");
        }
        build_args.extend(["-p", "srx-verify", "--bin", "srx-verify"]);
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(&build_args)
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for srx-verify: {e}"))?;
        if !status.success() {
            return Err(format!("cargo build for srx-verify exited with {status}."));
        }
    }

    let resolved_dir = match opts.bin_dir.as_deref() {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => repo_root.join(dir),
        None => match std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            Some(td) => {
                let target_root = PathBuf::from(td);
                if target_root.is_absolute() {
                    target_root.join(profile_dir)
                } else {
                    repo_root.join(target_root).join(profile_dir)
                }
            }
            None => repo_root.join("target").join(profile_dir),
        },
    };
    let srx_verify_bin = bin_in_dir(&resolved_dir, "srx-verify");
    if !srx_verify_bin.is_file() {
        return Err(format!(
            "Missing runtime binary '{}'. Re-run without --skip-build.",
            srx_verify_bin.display()
        ));
    }

    let (_guard, ws, cache_db) = create_lane0_fixture()?;

    let (cold_ms, cold_verdict, cold_blocked, _) =
        invoke_lane0_run(&srx_verify_bin, &ws, &cache_db)?;
    if cold_blocked || cold_verdict != "pass" {
        return Err(format!(
            "Cold Lane0 fixture run did not pass: verdict={cold_verdict} blocked={cold_blocked}."
        ));
    }

    let mut warm_samples_ms = Vec::with_capacity(opts.runs);
    let mut warm_cache_hits = 0usize;
    for _ in 0..opts.runs {
        let (elapsed_ms, _verdict, blocked, cache_hit) =
            invoke_lane0_run(&srx_verify_bin, &ws, &cache_db)?;
        if blocked {
            return Err("Warm Lane0 fixture run unexpectedly returned blocked=true.".to_owned());
        }
        if cache_hit {
            warm_cache_hits += 1;
        }
        warm_samples_ms.push(elapsed_ms);
    }

    let idle_rss_kib = sample_srx_verify_idle_rss_kib(&srx_verify_bin, &cache_db)?;

    Ok(evaluate_lane0_budget(
        srx_verify_bin.display().to_string(),
        cold_ms,
        warm_samples_ms,
        warm_cache_hits,
        idle_rss_kib,
        opts.max_warm_ms,
        opts.max_idle_rss_mb,
    ))
}

// ---------------------------------------------------------------------------
// Runtime startup and idle RSS budgets (`sharbh.runtime-budgets-bench/v1`, #1497)
// ---------------------------------------------------------------------------

pub const BUDGETS_SCHEMA_V1: &str = "sharbh.runtime-budgets-bench/v1";
pub const BUDGETS_DEFAULT_RUNS: usize = 5;
pub const BUDGETS_MAX_RUNS: usize = 50;
pub const BUDGETS_DEFAULT_MAX_SRXD_STARTUP_MS: u64 = 150;
pub const BUDGETS_DEFAULT_MAX_SRXD_RSS_MB: f64 = 50.0;
pub const BUDGETS_DEFAULT_MAX_SRX_PTY_RSS_MB: f64 = 15.0;
const BUDGETS_MAX_STARTUP_CAP_MS: u64 = 60_000;
const BUDGETS_MAX_RSS_CAP_MB: f64 = 10_000.0;
const BUDGETS_READY_TIMEOUT: Duration = Duration::from_secs(5);
const BUDGETS_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const BUDGETS_RSS_SAMPLES: usize = 5;
const BUDGETS_RSS_SAMPLE_INTERVAL: Duration = Duration::from_millis(50);

/// CLI options for `cargo xtask bench budgets`.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchBudgetsOpts {
    pub release: bool,
    pub skip_build: bool,
    pub bin_dir: Option<PathBuf>,
    pub runs: usize,
    pub max_srxd_startup_ms: u64,
    pub max_srxd_rss_mb: f64,
    pub max_srx_pty_rss_mb: f64,
    pub out_path: Option<PathBuf>,
    pub as_json: bool,
}

impl Default for BenchBudgetsOpts {
    fn default() -> Self {
        Self {
            release: false,
            skip_build: false,
            bin_dir: None,
            runs: BUDGETS_DEFAULT_RUNS,
            max_srxd_startup_ms: BUDGETS_DEFAULT_MAX_SRXD_STARTUP_MS,
            max_srxd_rss_mb: BUDGETS_DEFAULT_MAX_SRXD_RSS_MB,
            max_srx_pty_rss_mb: BUDGETS_DEFAULT_MAX_SRX_PTY_RSS_MB,
            out_path: None,
            as_json: false,
        }
    }
}

/// Deterministic JSON receipt emitted by `cargo xtask bench budgets`.
#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeBudgetsReport {
    pub schema: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub srxd_binary: String,
    pub srx_pty_binary: String,
    pub startup_runs: usize,
    pub srxd_cold_init_ms: f64,
    pub srxd_startup_samples_ms: Vec<f64>,
    pub srxd_startup_min_ms: f64,
    pub srxd_startup_median_ms: f64,
    pub srxd_startup_p95_ms: f64,
    pub srxd_startup_max_ms: f64,
    pub srxd_idle_rss_kib: u64,
    pub srxd_idle_rss_mib: f64,
    pub srxd_idle_rss_mb: f64,
    pub srx_pty_idle_rss_kib: u64,
    pub srx_pty_idle_rss_mib: f64,
    pub srx_pty_idle_rss_mb: f64,
    pub budget_srxd_startup_ms: u64,
    pub budget_srxd_rss_mb: f64,
    pub budget_srx_pty_rss_mb: f64,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Parses CLI arguments for `cargo xtask bench budgets`.
pub fn parse_budgets_args(args: &[String]) -> Result<BenchBudgetsOpts, String> {
    let mut opts = BenchBudgetsOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<&str, String> {
            *idx += 1;
            let val = args
                .get(*idx)
                .map(String::as_str)
                .ok_or_else(|| format!("Missing value for {flag}."))?;
            if val.is_empty() {
                return Err(format!("Empty value for {flag}."));
            }
            Ok(val)
        };
        if arg == "--release" {
            opts.release = true;
        } else if arg == "--skip-build" {
            opts.skip_build = true;
        } else if arg == "--json" {
            opts.as_json = true;
        } else if arg == "--bin-dir" {
            opts.bin_dir = Some(PathBuf::from(next_val(&mut i, "--bin-dir")?));
        } else if let Some(val) = arg.strip_prefix("--bin-dir=") {
            if val.is_empty() {
                return Err("Empty value for --bin-dir.".to_owned());
            }
            opts.bin_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            opts.out_path = Some(PathBuf::from(next_val(&mut i, "--out")?));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("Empty value for --out.".to_owned());
            }
            opts.out_path = Some(PathBuf::from(val));
        } else if arg == "--runs" {
            opts.runs = parse_budgets_runs(next_val(&mut i, "--runs")?)?;
        } else if let Some(val) = arg.strip_prefix("--runs=") {
            opts.runs = parse_budgets_runs(val)?;
        } else if arg == "--max-srxd-startup-ms" {
            opts.max_srxd_startup_ms =
                parse_budgets_startup_ms(next_val(&mut i, "--max-srxd-startup-ms")?)?;
        } else if let Some(val) = arg.strip_prefix("--max-srxd-startup-ms=") {
            opts.max_srxd_startup_ms = parse_budgets_startup_ms(val)?;
        } else if arg == "--max-srxd-rss-mb" {
            opts.max_srxd_rss_mb =
                parse_budgets_rss_mb("--max-srxd-rss-mb", next_val(&mut i, "--max-srxd-rss-mb")?)?;
        } else if let Some(val) = arg.strip_prefix("--max-srxd-rss-mb=") {
            opts.max_srxd_rss_mb = parse_budgets_rss_mb("--max-srxd-rss-mb", val)?;
        } else if arg == "--max-srx-pty-rss-mb" {
            opts.max_srx_pty_rss_mb = parse_budgets_rss_mb(
                "--max-srx-pty-rss-mb",
                next_val(&mut i, "--max-srx-pty-rss-mb")?,
            )?;
        } else if let Some(val) = arg.strip_prefix("--max-srx-pty-rss-mb=") {
            opts.max_srx_pty_rss_mb = parse_budgets_rss_mb("--max-srx-pty-rss-mb", val)?;
        } else {
            return Err(format!(
                "Unknown flag '{arg}' for bench budgets. Use --release, --skip-build, --bin-dir <dir>, --runs <n>, --max-srxd-startup-ms <ms>, --max-srxd-rss-mb <mb>, --max-srx-pty-rss-mb <mb>, --out <path>, or --json."
            ));
        }
        i += 1;
    }
    Ok(opts)
}

fn parse_budgets_runs(raw: &str) -> Result<usize, String> {
    let val = raw
        .parse::<usize>()
        .map_err(|_| format!("Invalid --runs value '{raw}'."))?;
    if val == 0 || val > BUDGETS_MAX_RUNS {
        return Err(format!(
            "--runs must be in 1..={BUDGETS_MAX_RUNS}, got {val}."
        ));
    }
    Ok(val)
}

fn parse_budgets_startup_ms(raw: &str) -> Result<u64, String> {
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("Invalid --max-srxd-startup-ms value '{raw}'."))?;
    if val == 0 || val > BUDGETS_MAX_STARTUP_CAP_MS {
        return Err(format!(
            "--max-srxd-startup-ms must be in 1..={BUDGETS_MAX_STARTUP_CAP_MS}, got {val}."
        ));
    }
    Ok(val)
}

fn parse_budgets_rss_mb(flag: &str, raw: &str) -> Result<f64, String> {
    let val = raw
        .parse::<f64>()
        .map_err(|_| format!("Invalid {flag} value '{raw}'."))?;
    if !val.is_finite() || val <= 0.0 || val > BUDGETS_MAX_RSS_CAP_MB {
        return Err(format!(
            "{flag} must be finite and in (0, {BUDGETS_MAX_RSS_CAP_MB}], got '{raw}'."
        ));
    }
    Ok(val)
}

/// Evaluates `srxd` startup, `srxd` idle RSS, and `srx-pty` idle RSS against fail-closed budgets.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_runtime_budgets(
    srxd_binary: String,
    srx_pty_binary: String,
    srxd_cold_init_ms: f64,
    srxd_startup_samples_ms: Vec<f64>,
    srxd_idle_rss_kib: Option<u64>,
    srx_pty_idle_rss_kib: Option<u64>,
    budget_srxd_startup_ms: u64,
    budget_srxd_rss_mb: f64,
    budget_srx_pty_rss_mb: f64,
) -> RuntimeBudgetsReport {
    let mut failures = Vec::new();
    let startup_runs = srxd_startup_samples_ms.len();
    let mut sorted = Vec::with_capacity(startup_runs);
    for &sample in &srxd_startup_samples_ms {
        if !sample.is_finite() || sample < 0.0 {
            failures.push("srxd startup sample was non-finite or negative".to_owned());
        } else {
            sorted.push(sample);
        }
    }
    sorted.sort_by(|a, b| a.total_cmp(b));

    let (srxd_startup_min_ms, srxd_startup_median_ms, srxd_startup_p95_ms, srxd_startup_max_ms) =
        if sorted.is_empty() {
            failures.push("no valid srxd startup latency samples collected".to_owned());
            (0.0, 0.0, 0.0, 0.0)
        } else {
            let n = sorted.len();
            let min = sorted[0];
            let max = sorted[n - 1];
            let mid = n / 2;
            let median = if n % 2 == 1 {
                sorted[mid]
            } else {
                (sorted[mid - 1] + sorted[mid]) / 2.0
            };
            let p95_idx = ((n as f64) * 0.95).ceil() as usize;
            let p95 = sorted[p95_idx.saturating_sub(1).min(n - 1)];
            (min, median, p95, max)
        };

    if !sorted.is_empty()
        && !matches!(
            srxd_startup_median_ms.partial_cmp(&(budget_srxd_startup_ms as f64)),
            Some(std::cmp::Ordering::Less)
        )
    {
        failures.push(format!(
            "srxd median startup {srxd_startup_median_ms:.2} ms >= budget {budget_srxd_startup_ms} ms"
        ));
    }

    let eval_rss =
        |label: &str, kib_opt: Option<u64>, budget_mb: f64, errs: &mut Vec<String>| match kib_opt {
            Some(k) if k > 0 => {
                let mib = k as f64 / 1_024.0;
                let mb = (k as f64 * 1_024.0) / 1_000_000.0;
                if !matches!(mb.partial_cmp(&budget_mb), Some(std::cmp::Ordering::Less)) {
                    errs.push(format!(
                        "{label} idle RSS {mb:.2} MB >= budget {budget_mb:.2} MB"
                    ));
                }
                (k, mib, mb)
            }
            _ => {
                errs.push(format!("{label} idle RSS could not be sampled"));
                (0, 0.0, 0.0)
            }
        };

    let (srxd_idle_rss_kib, srxd_idle_rss_mib, srxd_idle_rss_mb) =
        eval_rss("srxd", srxd_idle_rss_kib, budget_srxd_rss_mb, &mut failures);
    let (srx_pty_idle_rss_kib, srx_pty_idle_rss_mib, srx_pty_idle_rss_mb) = eval_rss(
        "srx-pty",
        srx_pty_idle_rss_kib,
        budget_srx_pty_rss_mb,
        &mut failures,
    );

    let passed = failures.is_empty();
    RuntimeBudgetsReport {
        schema: BUDGETS_SCHEMA_V1,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        srxd_binary,
        srx_pty_binary,
        startup_runs,
        srxd_cold_init_ms: if srxd_cold_init_ms.is_finite() && srxd_cold_init_ms >= 0.0 {
            srxd_cold_init_ms
        } else {
            0.0
        },
        srxd_startup_samples_ms,
        srxd_startup_min_ms,
        srxd_startup_median_ms,
        srxd_startup_p95_ms,
        srxd_startup_max_ms,
        srxd_idle_rss_kib,
        srxd_idle_rss_mib,
        srxd_idle_rss_mb,
        srx_pty_idle_rss_kib,
        srx_pty_idle_rss_mib,
        srx_pty_idle_rss_mb,
        budget_srxd_startup_ms,
        budget_srxd_rss_mb,
        budget_srx_pty_rss_mb,
        passed,
        failures,
    }
}

/// Formats a [`RuntimeBudgetsReport`] as compact deterministic JSON.
pub fn format_budgets_json(r: &RuntimeBudgetsReport) -> String {
    let samples = r
        .srxd_startup_samples_ms
        .iter()
        .map(|v| format!("{v:.3}"))
        .collect::<Vec<_>>()
        .join(",");
    let failures = r
        .failures
        .iter()
        .map(|f| json_quote(f))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"schema\":{},\"os\":{},\"arch\":{},\"srxd_binary\":{},\"srx_pty_binary\":{},\"startup_runs\":{},\"srxd_cold_init_ms\":{:.3},\"srxd_startup_samples_ms\":[{samples}],\"srxd_startup_min_ms\":{:.3},\"srxd_startup_median_ms\":{:.3},\"srxd_startup_p95_ms\":{:.3},\"srxd_startup_max_ms\":{:.3},\"srxd_idle_rss_kib\":{},\"srxd_idle_rss_mib\":{:.3},\"srxd_idle_rss_mb\":{:.3},\"srx_pty_idle_rss_kib\":{},\"srx_pty_idle_rss_mib\":{:.3},\"srx_pty_idle_rss_mb\":{:.3},\"budget_srxd_startup_ms\":{},\"budget_srxd_rss_mb\":{:.3},\"budget_srx_pty_rss_mb\":{:.3},\"passed\":{},\"failures\":[{failures}]}}",
        json_quote(r.schema),
        json_quote(r.os),
        json_quote(r.arch),
        json_quote(&r.srxd_binary),
        json_quote(&r.srx_pty_binary),
        r.startup_runs,
        r.srxd_cold_init_ms,
        r.srxd_startup_min_ms,
        r.srxd_startup_median_ms,
        r.srxd_startup_p95_ms,
        r.srxd_startup_max_ms,
        r.srxd_idle_rss_kib,
        r.srxd_idle_rss_mib,
        r.srxd_idle_rss_mb,
        r.srx_pty_idle_rss_kib,
        r.srx_pty_idle_rss_mib,
        r.srx_pty_idle_rss_mb,
        r.budget_srxd_startup_ms,
        r.budget_srxd_rss_mb,
        r.budget_srx_pty_rss_mb,
        r.passed,
    )
}

/// Atomically writes a [`RuntimeBudgetsReport`] JSON file, refusing symlink or non-file targets.
pub fn write_budgets_receipt(out_path: &Path, report: &RuntimeBudgetsReport) -> Result<(), String> {
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                out_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", out_path.display())),
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".bench-budgets.tmp.{}.{seq}", std::process::id()));
    let content = format!("{}\n", format_budgets_json(report));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_path.display()))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    std::fs::rename(&tmp_path, out_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "Cannot move {} to {}: {e}",
            tmp_path.display(),
            out_path.display()
        )
    })
}

fn create_short_budgets_temp_dir(tag: &str) -> Result<(Lane0TempGuard, PathBuf), String> {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = if cfg!(unix) {
        let tmp = std::env::temp_dir();
        if tmp.display().to_string().len() <= 40 {
            tmp
        } else {
            PathBuf::from("/tmp")
        }
    } else {
        std::env::temp_dir()
    };
    let root = base.join(format!("srx-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)
        .map_err(|e| format!("Cannot create temp dir {}: {e}", root.display()))?;
    Ok((Lane0TempGuard(root.clone()), root))
}

fn invoke_srxd_once_ready(
    srxd_bin: &Path,
    state: &Path,
    ws: &Path,
    label: &str,
) -> Result<f64, String> {
    let mut cmd = Command::new(srxd_bin);
    cmd.args(["--state-dir"])
        .arg(state)
        .args(["--workspace"])
        .arg(ws)
        .args(["--egress", "airgap", "--once-ready-print"]);
    let started = Instant::now();
    let out = run_cmd_bounded(
        &mut cmd,
        LANE0_RUN_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    )?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    if !out.status.success() {
        return Err(format!(
            "srxd --once-ready-print {label} exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.contains("\"proto_major\"") {
        return Err(format!(
            "srxd --once-ready-print {label} emitted unexpected stdout: {}",
            stdout.trim()
        ));
    }
    Ok(elapsed_ms)
}

fn measure_srxd_startup_ms(srxd_bin: &Path, runs: usize) -> Result<(f64, Vec<f64>), String> {
    let (_guard, root) = create_short_budgets_temp_dir("b1")?;
    let ws = root.join("w");
    let state = root.join("s");
    std::fs::create_dir_all(&ws)
        .map_err(|e| format!("Cannot create workspace dir {}: {e}", ws.display()))?;
    std::fs::create_dir_all(&state)
        .map_err(|e| format!("Cannot create state dir {}: {e}", state.display()))?;
    // Initialize SQLite stores and warm OS binary scan once before timing daemon startups.
    let cold_init_ms = invoke_srxd_once_ready(srxd_bin, &state, &ws, "cold-init")?;
    let mut samples = Vec::with_capacity(runs);
    for idx in 0..runs {
        samples.push(invoke_srxd_once_ready(
            srxd_bin,
            &state,
            &ws,
            &format!("run {idx}"),
        )?);
    }
    Ok((cold_init_ms, samples))
}

fn sample_srxd_idle_rss_kib(srxd_bin: &Path) -> Result<Option<u64>, String> {
    let (_guard, root) = create_short_budgets_temp_dir("b2")?;
    let state = root.join("s");
    let ws = root.join("w");
    std::fs::create_dir_all(&state)
        .map_err(|e| format!("Cannot create state dir {}: {e}", state.display()))?;
    std::fs::create_dir_all(&ws)
        .map_err(|e| format!("Cannot create workspace dir {}: {e}", ws.display()))?;

    let mut child = Command::new(srxd_bin)
        .args(["--state-dir"])
        .arg(&state)
        .args(["--workspace"])
        .arg(&ws)
        .args(["--egress", "airgap"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn srxd: {e}"))?;
    let pid = child.id();

    let deadline = Instant::now() + BUDGETS_READY_TIMEOUT;
    let client_sock = state.join("client.sock");
    let ready_ok = loop {
        if let Ok(Some(status)) = child.try_wait() {
            let mut err_buf = String::new();
            if let Some(stderr) = child.stderr.take() {
                let _ = stderr.take(4096).read_to_string(&mut err_buf);
            }
            return Err(format!(
                "srxd exited early with {status}: {}",
                err_buf.trim()
            ));
        }
        #[cfg(unix)]
        if client_sock.exists() {
            break true;
        }
        #[cfg(not(unix))]
        if Instant::now()
            >= deadline
                .checked_sub(Duration::from_millis(4_500))
                .unwrap_or(deadline)
        {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        thread::sleep(Duration::from_millis(15));
    };

    let mut max_kib: Option<u64> = None;
    if ready_ok {
        for idx in 0..BUDGETS_RSS_SAMPLES {
            if let Some(kib) = crate::soak::probe_process_rss_kib(pid)
                && kib > 0
            {
                max_kib = Some(max_kib.map_or(kib, |prev| prev.max(kib)));
            }
            if idx + 1 < BUDGETS_RSS_SAMPLES {
                thread::sleep(BUDGETS_RSS_SAMPLE_INTERVAL);
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    if !ready_ok {
        return Err("Timed out waiting for srxd readiness socket.".to_owned());
    }
    Ok(max_kib)
}

fn sample_srx_pty_idle_rss_kib(srx_pty_bin: &Path) -> Result<Option<u64>, String> {
    let mut child = Command::new(srx_pty_bin)
        .arg("--soak-serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn srx-pty --soak-serve: {e}"))?;
    let pid = child.id();
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to capture srx-pty stdin.".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture srx-pty stdout.".to_owned())?;

    stdin
        .write_all(b"1\n")
        .and_then(|()| stdin.flush())
        .map_err(|e| format!("Failed to write srx-pty warm-up request: {e}"))?;

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let _reader = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => {
                let _ = ready_tx.send(Err("srx-pty --soak-serve exited before reply.".to_owned()));
            }
            Ok(_) if line.contains("\"passed\":true") => {
                let _ = ready_tx.send(Ok(()));
            }
            Ok(_) => {
                let _ = ready_tx.send(Err(format!(
                    "Unexpected srx-pty --soak-serve reply: {}",
                    line.trim()
                )));
            }
            Err(e) => {
                let _ = ready_tx.send(Err(format!("Failed reading srx-pty stdout: {e}")));
            }
        }
    });

    let ready_res = ready_rx
        .recv_timeout(BUDGETS_READY_TIMEOUT)
        .map_err(|_| "Timed out waiting for srx-pty --soak-serve readiness.".to_owned())?;

    let mut max_kib: Option<u64> = None;
    if ready_res.is_ok() {
        for idx in 0..BUDGETS_RSS_SAMPLES {
            if let Some(kib) = crate::soak::probe_process_rss_kib(pid)
                && kib > 0
            {
                max_kib = Some(max_kib.map_or(kib, |prev| prev.max(kib)));
            }
            if idx + 1 < BUDGETS_RSS_SAMPLES {
                thread::sleep(BUDGETS_RSS_SAMPLE_INTERVAL);
            }
        }
    }

    drop(stdin);
    let reap_deadline = Instant::now() + BUDGETS_REAP_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < reap_deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Err(_) => break,
        }
    }

    ready_res?;
    Ok(max_kib)
}

/// Builds (unless `--skip-build`) `srxd` and `srx-pty` and enforces startup and idle RSS budgets.
pub fn run_bench_budgets(
    repo_root: &Path,
    opts: &BenchBudgetsOpts,
) -> Result<RuntimeBudgetsReport, String> {
    if !opts.skip_build && opts.bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt release/dist binaries are verified directly."
                .to_owned(),
        );
    }
    let profile_dir = if opts.release { "release" } else { "debug" };
    if !opts.skip_build {
        let cargo = crate::dispatch::resolved_cargo_program();
        let path_env = crate::dispatch::enriched_path_env();
        let mut build_args = vec!["build"];
        if opts.release {
            build_args.push("--release");
        }
        build_args.extend([
            "-p", "srxd", "--bin", "srxd", "-p", "srx-pty", "--bin", "srx-pty",
        ]);
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(&build_args)
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for srxd/srx-pty: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cargo build for srxd/srx-pty exited with {status}."
            ));
        }
    }

    let resolved_dir = match opts.bin_dir.as_deref() {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => repo_root.join(dir),
        None => match std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            Some(td) => {
                let target_root = PathBuf::from(td);
                if target_root.is_absolute() {
                    target_root.join(profile_dir)
                } else {
                    repo_root.join(target_root).join(profile_dir)
                }
            }
            None => repo_root.join("target").join(profile_dir),
        },
    };
    let srxd_bin = bin_in_dir(&resolved_dir, "srxd");
    let srx_pty_bin = bin_in_dir(&resolved_dir, "srx-pty");
    if !srxd_bin.is_file() {
        return Err(format!(
            "Missing runtime binary '{}'. Re-run without --skip-build.",
            srxd_bin.display()
        ));
    }
    if !srx_pty_bin.is_file() {
        return Err(format!(
            "Missing runtime binary '{}'. Re-run without --skip-build.",
            srx_pty_bin.display()
        ));
    }

    let (cold_init_ms, startup_samples) = measure_srxd_startup_ms(&srxd_bin, opts.runs)?;
    let srxd_rss_kib = sample_srxd_idle_rss_kib(&srxd_bin)?;
    let srx_pty_rss_kib = sample_srx_pty_idle_rss_kib(&srx_pty_bin)?;

    Ok(evaluate_runtime_budgets(
        srxd_bin.display().to_string(),
        srx_pty_bin.display().to_string(),
        cold_init_ms,
        startup_samples,
        srxd_rss_kib,
        srx_pty_rss_kib,
        opts.max_srxd_startup_ms,
        opts.max_srxd_rss_mb,
        opts.max_srx_pty_rss_mb,
    ))
}

// ---------------------------------------------------------------------------
// Clean-HOME doctor and sandbox confinement gate (`cargo xtask bench confinement`)
// ---------------------------------------------------------------------------

/// Schema identifier for clean-HOME doctor and sandbox confinement reports.
pub const CONFINEMENT_SCHEMA_V1: &str = "sharbh.confinement-gate/v1";

const VALID_EGRESS_ENFORCEMENTS: &[&str] = &["Strict", "BestEffort", "None"];

/// CLI options for `cargo xtask bench confinement`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BenchConfinementOpts {
    pub release: bool,
    pub skip_build: bool,
    pub bin_dir: Option<PathBuf>,
    pub skip_sandbox_tests: bool,
    pub out_path: Option<PathBuf>,
    pub as_json: bool,
}

/// Top-level fields extracted from `srx doctor --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorConfinementProbe {
    pub os: String,
    pub arch: String,
    pub backend_id: String,
    pub egress_enforcement: String,
    pub cedar_schema_valid: bool,
}

/// Inputs evaluated by [`evaluate_confinement_report`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfinementEvalInput {
    pub os: String,
    pub arch: String,
    pub srx_bin: String,
    pub srx_proxy_bin: String,
    pub srx_jail_bin: String,
    pub backend_id: String,
    pub egress_enforcement: String,
    pub cedar_schema_valid: bool,
    pub doctor_json_exit_ok: bool,
    pub doctor_plain_exit_ok: bool,
    pub sandbox_bins_ok: bool,
    pub sandbox_tests_status: String,
    pub extra_failures: Vec<String>,
}

/// Structured report emitted by `cargo xtask bench confinement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfinementReport {
    pub schema: &'static str,
    pub os: String,
    pub arch: String,
    pub srx_bin: String,
    pub srx_proxy_bin: String,
    pub srx_jail_bin: String,
    pub backend_id: String,
    pub egress_enforcement: String,
    pub egress_enforcement_label: String,
    pub cedar_schema_valid: bool,
    pub doctor_json_exit_ok: bool,
    pub doctor_plain_exit_ok: bool,
    pub sandbox_bins_ok: bool,
    pub sandbox_tests_status: String,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Parses CLI arguments for `cargo xtask bench confinement`.
pub fn parse_confinement_args(args: &[String]) -> Result<BenchConfinementOpts, String> {
    let mut opts = BenchConfinementOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<&str, String> {
            *idx += 1;
            let val = args
                .get(*idx)
                .map(String::as_str)
                .ok_or_else(|| format!("Missing value for {flag}."))?;
            if val.is_empty() {
                return Err(format!("Empty value for {flag}."));
            }
            Ok(val)
        };
        if arg == "--release" {
            opts.release = true;
        } else if arg == "--skip-build" {
            opts.skip_build = true;
        } else if arg == "--skip-sandbox-tests" {
            opts.skip_sandbox_tests = true;
        } else if arg == "--json" {
            opts.as_json = true;
        } else if arg == "--bin-dir" {
            opts.bin_dir = Some(PathBuf::from(next_val(&mut i, "--bin-dir")?));
        } else if let Some(val) = arg.strip_prefix("--bin-dir=") {
            if val.is_empty() {
                return Err("Empty value for --bin-dir.".to_owned());
            }
            opts.bin_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            opts.out_path = Some(PathBuf::from(next_val(&mut i, "--out")?));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("Empty value for --out.".to_owned());
            }
            opts.out_path = Some(PathBuf::from(val));
        } else {
            return Err(format!(
                "Unknown flag '{arg}' for bench confinement. Use --release, --skip-build, --bin-dir <dir>, --skip-sandbox-tests, --out <path>, or --json."
            ));
        }
        i += 1;
    }
    if !opts.skip_build && opts.bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt confinement binaries are verified directly."
                .to_owned(),
        );
    }
    Ok(opts)
}

/// Strictly parses top-level confinement fields from `srx doctor --json`.
///
/// Uses [`parse_json`] so nested objects such as `best_effort_ack` never shadow top-level keys.
pub fn parse_doctor_confinement_json(raw: &str) -> Result<DoctorConfinementProbe, String> {
    let val = parse_json(raw)?;
    let require_non_empty_str = |key: &str| -> Result<String, String> {
        let s = json_get_str(&val, key)
            .ok_or_else(|| format!("srx doctor --json missing top-level string field '{key}'."))?;
        if s.trim().is_empty() {
            return Err(format!("srx doctor --json field '{key}' is empty."));
        }
        Ok(s.to_owned())
    };
    let os = require_non_empty_str("os")?;
    let arch = require_non_empty_str("arch")?;
    let backend_id = require_non_empty_str("backend_id")?;
    let egress_enforcement = require_non_empty_str("egress_enforcement")?;
    if !VALID_EGRESS_ENFORCEMENTS.contains(&egress_enforcement.as_str()) {
        return Err(format!(
            "Invalid egress_enforcement value '{egress_enforcement}'. Expected Strict, BestEffort, or None."
        ));
    }
    let cedar_schema_valid = json_get_bool(&val, "cedar_schema_valid").ok_or_else(|| {
        "srx doctor --json missing top-level boolean field 'cedar_schema_valid'.".to_owned()
    })?;
    Ok(DoctorConfinementProbe {
        os,
        arch,
        backend_id,
        egress_enforcement,
        cedar_schema_valid,
    })
}

/// Evaluates clean-HOME doctor and sandbox confinement checks into a [`ConfinementReport`].
pub fn evaluate_confinement_report(input: ConfinementEvalInput) -> ConfinementReport {
    let mut failures = input.extra_failures;
    if !input.doctor_json_exit_ok {
        failures.push("srx doctor --json exited non-zero in clean HOME.".to_owned());
    }
    if !input.doctor_plain_exit_ok {
        failures.push("srx doctor exited non-zero in clean HOME.".to_owned());
    }
    if input.backend_id.trim().is_empty() {
        failures.push("srx doctor reported an empty backend_id.".to_owned());
    }
    if !VALID_EGRESS_ENFORCEMENTS.contains(&input.egress_enforcement.as_str()) {
        failures.push(format!(
            "Invalid egress_enforcement '{}'; expected Strict, BestEffort, or None.",
            input.egress_enforcement
        ));
    }
    if !input.cedar_schema_valid {
        failures.push("srx doctor reported cedar_schema_valid=false.".to_owned());
    }
    if !input.sandbox_bins_ok {
        failures.push("Missing srx-proxy or srx-jail confinement binary.".to_owned());
    }
    if input.sandbox_tests_status == "failed" {
        failures.push("cargo test -p srx-sandbox --features proxy,jail failed.".to_owned());
    } else if input.sandbox_tests_status != "passed" && input.sandbox_tests_status != "skipped" {
        failures.push(format!(
            "Unexpected sandbox_tests_status '{}'.",
            input.sandbox_tests_status
        ));
    }
    let egress_enforcement_label = format!("EgressEnforcement={}", input.egress_enforcement);
    let passed = failures.is_empty();
    ConfinementReport {
        schema: CONFINEMENT_SCHEMA_V1,
        os: input.os,
        arch: input.arch,
        srx_bin: input.srx_bin,
        srx_proxy_bin: input.srx_proxy_bin,
        srx_jail_bin: input.srx_jail_bin,
        backend_id: input.backend_id,
        egress_enforcement: input.egress_enforcement,
        egress_enforcement_label,
        cedar_schema_valid: input.cedar_schema_valid,
        doctor_json_exit_ok: input.doctor_json_exit_ok,
        doctor_plain_exit_ok: input.doctor_plain_exit_ok,
        sandbox_bins_ok: input.sandbox_bins_ok,
        sandbox_tests_status: input.sandbox_tests_status,
        passed,
        failures,
    }
}

/// Formats a [`ConfinementReport`] as single-line JSON.
pub fn format_confinement_json(r: &ConfinementReport) -> String {
    let failures = r
        .failures
        .iter()
        .map(|f| json_quote(f))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"schema\":{},\"os\":{},\"arch\":{},\"srx_bin\":{},\"srx_proxy_bin\":{},\"srx_jail_bin\":{},\"backend_id\":{},\"egress_enforcement\":{},\"egress_enforcement_label\":{},\"cedar_schema_valid\":{},\"doctor_json_exit_ok\":{},\"doctor_plain_exit_ok\":{},\"sandbox_bins_ok\":{},\"sandbox_tests_status\":{},\"passed\":{},\"failures\":[{failures}]}}",
        json_quote(r.schema),
        json_quote(&r.os),
        json_quote(&r.arch),
        json_quote(&r.srx_bin),
        json_quote(&r.srx_proxy_bin),
        json_quote(&r.srx_jail_bin),
        json_quote(&r.backend_id),
        json_quote(&r.egress_enforcement),
        json_quote(&r.egress_enforcement_label),
        r.cedar_schema_valid,
        r.doctor_json_exit_ok,
        r.doctor_plain_exit_ok,
        r.sandbox_bins_ok,
        json_quote(&r.sandbox_tests_status),
        r.passed,
    )
}

/// Atomically writes a [`ConfinementReport`] JSON file, refusing symlink or non-file targets.
pub fn write_confinement_receipt(
    out_path: &Path,
    report: &ConfinementReport,
) -> Result<(), String> {
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                out_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", out_path.display())),
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".bench-confinement.tmp.{}.{seq}",
        std::process::id()
    ));
    let content = format!("{}\n", format_confinement_json(report));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_path.display()))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    std::fs::rename(&tmp_path, out_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "Cannot move {} to {}: {e}",
            tmp_path.display(),
            out_path.display()
        )
    })
}

fn configure_clean_home_cmd(cmd: &mut Command, root: &Path) {
    let home = root.join("home");
    cmd.env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", root.join("appdata"))
        .env("LOCALAPPDATA", root.join("local_appdata"))
        .env("XDG_CONFIG_HOME", root.join("xdg_config"))
        .env("XDG_STATE_HOME", root.join("xdg_state"))
        .env("XDG_DATA_HOME", root.join("xdg_data"))
        .env("XDG_CACHE_HOME", root.join("xdg_cache"))
        .env_remove("SRX_STATE_DIR")
        .env_remove("SRX_CONFIG_DIR")
        .env_remove("SRX_HOME")
        .env_remove("SRX_CONFINEMENT_ACK");
}

fn create_clean_home_layout() -> Result<(Lane0TempGuard, PathBuf), String> {
    let root = create_private_temp_dir("srx-confinement-home")?;
    for sub in [
        "home",
        "xdg_config",
        "xdg_state",
        "xdg_data",
        "xdg_cache",
        "appdata",
        "local_appdata",
        "state",
    ] {
        let dir = root.join(sub);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("Cannot create isolated dir {}: {e}", dir.display()))?;
    }
    Ok((Lane0TempGuard(root.clone()), root))
}

/// Runs `srx doctor` in an isolated empty HOME and checks `srx-sandbox` confinement artifacts.
pub fn run_bench_confinement(
    repo_root: &Path,
    opts: &BenchConfinementOpts,
) -> Result<ConfinementReport, String> {
    if !opts.skip_build && opts.bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt confinement binaries are verified directly."
                .to_owned(),
        );
    }
    let profile_dir = if opts.release { "release" } else { "debug" };
    if !opts.skip_build {
        let cargo = crate::dispatch::resolved_cargo_program();
        let path_env = crate::dispatch::enriched_path_env();
        let mut srx_build = vec!["build"];
        if opts.release {
            srx_build.push("--release");
        }
        srx_build.extend(["-p", "srx", "--bin", "srx"]);
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(&srx_build)
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for srx: {e}"))?;
        if !status.success() {
            return Err(format!("cargo build for srx exited with {status}."));
        }
        let mut sandbox_build = vec!["build"];
        if opts.release {
            sandbox_build.push("--release");
        }
        sandbox_build.extend(["-p", "srx-sandbox", "--bins", "--features", "proxy,jail"]);
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(&sandbox_build)
            .status()
            .map_err(|e| format!("Failed to invoke cargo build for srx-sandbox bins: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cargo build for srx-sandbox bins exited with {status}."
            ));
        }
    }

    let resolved_dir = match opts.bin_dir.as_deref() {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => repo_root.join(dir),
        None => match std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            Some(td) => {
                let target_root = PathBuf::from(td);
                if target_root.is_absolute() {
                    target_root.join(profile_dir)
                } else {
                    repo_root.join(target_root).join(profile_dir)
                }
            }
            None => repo_root.join("target").join(profile_dir),
        },
    };
    let srx_bin = bin_in_dir(&resolved_dir, "srx");
    let srx_proxy_bin = bin_in_dir(&resolved_dir, "srx-proxy");
    let srx_jail_bin = bin_in_dir(&resolved_dir, "srx-jail");
    if !srx_bin.is_file() {
        return Err(format!(
            "Missing runtime binary '{}'. Re-run without --skip-build.",
            srx_bin.display()
        ));
    }
    let sandbox_bins_ok = srx_proxy_bin.is_file() && srx_jail_bin.is_file();

    let (_guard, root) = create_clean_home_layout()?;
    let state_dir = root.join("state");
    let mut extra_failures = Vec::new();

    let mut json_cmd = Command::new(&srx_bin);
    json_cmd
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["doctor", "--json"]);
    configure_clean_home_cmd(&mut json_cmd, &root);
    let json_out = run_cmd_bounded(
        &mut json_cmd,
        BENCH_PROBE_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    )?;
    let doctor_json_exit_ok = json_out.status.success();
    let probe = if json_out.stdout_truncated {
        extra_failures.push("srx doctor --json stdout exceeded capture limit.".to_owned());
        DoctorConfinementProbe {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            backend_id: String::new(),
            egress_enforcement: String::new(),
            cedar_schema_valid: false,
        }
    } else {
        let raw = String::from_utf8_lossy(&json_out.stdout);
        match parse_doctor_confinement_json(&raw) {
            Ok(p) => p,
            Err(err) => {
                extra_failures.push(err);
                DoctorConfinementProbe {
                    os: std::env::consts::OS.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    backend_id: String::new(),
                    egress_enforcement: String::new(),
                    cedar_schema_valid: false,
                }
            }
        }
    };

    let mut plain_cmd = Command::new(&srx_bin);
    plain_cmd.arg("--state-dir").arg(&state_dir).arg("doctor");
    configure_clean_home_cmd(&mut plain_cmd, &root);
    let plain_out = run_cmd_bounded(
        &mut plain_cmd,
        BENCH_PROBE_TIMEOUT,
        BENCH_PROBE_MAX_STDOUT_BYTES,
        BENCH_PROBE_MAX_STDERR_BYTES,
    )?;
    let doctor_plain_exit_ok = plain_out.status.success();

    let sandbox_tests_status = if opts.skip_sandbox_tests {
        "skipped".to_owned()
    } else {
        let cargo = crate::dispatch::resolved_cargo_program();
        let path_env = crate::dispatch::enriched_path_env();
        let status = Command::new(&cargo)
            .env("PATH", &path_env)
            .current_dir(repo_root)
            .args(["test", "-p", "srx-sandbox", "--features", "proxy,jail"])
            .status()
            .map_err(|e| format!("Failed to invoke cargo test for srx-sandbox: {e}"))?;
        if status.success() {
            "passed".to_owned()
        } else {
            "failed".to_owned()
        }
    };

    Ok(evaluate_confinement_report(ConfinementEvalInput {
        os: probe.os,
        arch: probe.arch,
        srx_bin: srx_bin.display().to_string(),
        srx_proxy_bin: srx_proxy_bin.display().to_string(),
        srx_jail_bin: srx_jail_bin.display().to_string(),
        backend_id: probe.backend_id,
        egress_enforcement: probe.egress_enforcement,
        cedar_schema_valid: probe.cedar_schema_valid,
        doctor_json_exit_ok,
        doctor_plain_exit_ok,
        sandbox_bins_ok,
        sandbox_tests_status,
        extra_failures,
    }))
}
