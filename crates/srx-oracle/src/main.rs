#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-oracle` isolated holdout CLI supporting `hash`, `init-budget`, `eval`, `status`,
//! `receipts`, `ack-receipts`, and `--self-test`.

use sha2::{Digest, Sha256};
use srx_oracle::{
    AuthorView, BoundedCommandProbe, DEFAULT_PROBE_OUTPUT_BYTES, DEFAULT_PROBE_TIMEOUT_MS, EvalUtc,
    HoldoutProbe, LocalOracleBarrier, MAX_PROBE_ARGS, MAX_RECEIPT_QUERY_LIMIT, OracleBarrier,
    OracleStore, ProbeLiveness, decode_author_view_json, walk_tree_custody,
};
use srx_proto::{Sha256Digest, Sha384Digest, Verdict};
use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const DEFAULT_RECEIPTS_LIMIT: usize = 32;
const MAX_CLI_RECEIPTS_LIMIT: usize = 256;

fn print_help() {
    println!("srx-oracle - Blind holdout oracle barrier for Sharbh");
    println!();
    println!("USAGE:");
    println!("  srx-oracle hash --workspace <dir> [--json]");
    println!("  srx-oracle init-budget --db <path> --suite <id> --max-probes <N> [--json]");
    println!("  srx-oracle status --db <path> --suite <id> [--json]");
    println!(
        "  srx-oracle eval --db <path> --workspace <dir> --suite <id> --task <id> --cmd <prog> [--arg <val>]... [--eval-utc <rfc3339>] [--timeout-ms <ms>] [--max-output-bytes <bytes>] [--json]"
    );
    println!("  srx-oracle receipts --db <path> [--suite <id>] [--limit <N>] [--json]");
    println!("  srx-oracle ack-receipts --db <path> --receipt-id <hex32>... [--json]");
    println!("  srx-oracle --self-test");
    println!("  srx-oracle --help");
    println!("  srx-oracle --version");
}

fn next_flag<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn set_once<T>(slot: &mut Option<T>, val: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_hex_16(raw: &str) -> Result<[u8; 16], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 32 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(format!(
            "invalid --receipt-id '{raw}': expected 32 hex characters"
        ));
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| format!("invalid --receipt-id '{raw}': expected 32 hex characters"))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| format!("invalid --receipt-id '{raw}': expected 32 hex characters"))?;
    }
    Ok(out)
}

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

fn sanitize_cli_err(raw: &str) -> String {
    const MAX_ERR_BYTES: usize = 512;
    let mut out = String::with_capacity(raw.len().min(MAX_ERR_BYTES));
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
        if out.len().saturating_add(mapped.len_utf8()) > MAX_ERR_BYTES {
            break;
        }
        out.push(mapped);
    }
    out
}

fn validate_db_path_syntax(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw != raw.trim()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || is_forbidden_cli_invisible(c))
    {
        return Err(
            "srx-oracle.db path must be non-empty, trimmed, and free of traversal or invisibles"
                .to_owned(),
        );
    }
    Ok(())
}

fn ensure_existing_regular_db(path: &Path) -> Result<(), String> {
    validate_db_path_syntax(path)?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("inspect srx-oracle.db '{}' failed: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "srx-oracle.db '{}' must be a regular file, not a symlink",
            path.display()
        ));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        if let Ok(smeta) = std::fs::symlink_metadata(&sidecar)
            && (smeta.file_type().is_symlink() || !smeta.file_type().is_file())
        {
            return Err(format!(
                "srx-oracle.db sidecar '{}' must be a regular non-symlink file",
                sidecar.display()
            ));
        }
    }
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn now_utc_and_ns() -> (String, i64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ns = i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX);
    let secs = dur.as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (
        format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z"),
        ns,
    )
}

fn cmd_hash(args: &[String]) -> Result<ExitCode, String> {
    let mut workspace: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => set_once(
                &mut workspace,
                PathBuf::from(next_flag(args, &mut i, "--workspace")?),
                "--workspace",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown hash option: {other}")),
        }
        i += 1;
    }
    let root = workspace.ok_or_else(|| "missing required --workspace <dir>".to_owned())?;
    let (sha, entries) = walk_tree_custody(&root).map_err(|e| e.to_string())?;
    let hex = to_hex(&sha.0);
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "tree_sha384": hex,
                "file_count": entries.len(),
            })
        );
    } else {
        println!("srx-oracle hash: tree_sha384={hex} files={}", entries.len());
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_init_budget(args: &[String]) -> Result<ExitCode, String> {
    let mut db_path: Option<PathBuf> = None;
    let mut suite: Option<String> = None;
    let mut max_probes: Option<u32> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => set_once(
                &mut db_path,
                PathBuf::from(next_flag(args, &mut i, "--db")?),
                "--db",
            )?,
            "--suite" => set_once(
                &mut suite,
                next_flag(args, &mut i, "--suite")?.to_owned(),
                "--suite",
            )?,
            "--max-probes" => {
                let raw = next_flag(args, &mut i, "--max-probes")?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-probes value: {raw}"))?;
                set_once(&mut max_probes, parsed, "--max-probes")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown init-budget option: {other}")),
        }
        i += 1;
    }
    let db = db_path.ok_or_else(|| "missing required --db <path>".to_owned())?;
    validate_db_path_syntax(&db)?;
    let suite_id = suite.ok_or_else(|| "missing required --suite <id>".to_owned())?;
    let cap = max_probes.ok_or_else(|| "missing required --max-probes <N>".to_owned())?;
    let (_, now_ns) = now_utc_and_ns();
    let store = OracleStore::open(&db, now_ns).map_err(|e| e.to_string())?;
    let campaign_id = *Uuid::now_v7().as_bytes();
    let rule_hash = {
        let mut h = Sha256::new();
        h.update(suite_id.as_bytes());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };
    store
        .register_budget(&suite_id, campaign_id, rule_hash, cap, now_ns)
        .map_err(|e| e.to_string())?;
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "suite_id": suite_id,
                "max_probes": cap,
                "probes_consumed": 0,
                "probes_remaining": cap,
            })
        );
    } else {
        println!("srx-oracle init-budget: suite={suite_id} max_probes={cap}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(args: &[String]) -> Result<ExitCode, String> {
    let mut db_path: Option<PathBuf> = None;
    let mut suite: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => set_once(
                &mut db_path,
                PathBuf::from(next_flag(args, &mut i, "--db")?),
                "--db",
            )?,
            "--suite" => set_once(
                &mut suite,
                next_flag(args, &mut i, "--suite")?.to_owned(),
                "--suite",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown status option: {other}")),
        }
        i += 1;
    }
    let db = db_path.ok_or_else(|| "missing required --db <path>".to_owned())?;
    let suite_id = suite.ok_or_else(|| "missing required --suite <id>".to_owned())?;
    let store = OracleStore::open_read_only(&db).map_err(|e| e.to_string())?;
    let (consumed, remaining) = store.budget_status(&suite_id).map_err(|e| e.to_string())?;
    let pending = store
        .pending_receipts_for_suite(&suite_id, MAX_RECEIPT_QUERY_LIMIT)
        .map_err(|e| e.to_string())?;
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "suite_id": suite_id,
                "probes_consumed": consumed,
                "probes_remaining": remaining,
                "pending_receipts": pending.len(),
            })
        );
    } else {
        println!(
            "srx-oracle status: suite={suite_id} consumed={consumed} remaining={remaining} pending_receipts={}",
            pending.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_eval(args: &[String]) -> Result<ExitCode, String> {
    let mut db_path: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut suite: Option<String> = None;
    let mut task: Option<String> = None;
    let mut cmd_prog: Option<String> = None;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut eval_utc_arg: Option<String> = None;
    let mut timeout_ms_arg: Option<u64> = None;
    let mut max_output_bytes_arg: Option<u64> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => set_once(
                &mut db_path,
                PathBuf::from(next_flag(args, &mut i, "--db")?),
                "--db",
            )?,
            "--workspace" => set_once(
                &mut workspace,
                PathBuf::from(next_flag(args, &mut i, "--workspace")?),
                "--workspace",
            )?,
            "--suite" => set_once(
                &mut suite,
                next_flag(args, &mut i, "--suite")?.to_owned(),
                "--suite",
            )?,
            "--task" => set_once(
                &mut task,
                next_flag(args, &mut i, "--task")?.to_owned(),
                "--task",
            )?,
            "--cmd" => set_once(
                &mut cmd_prog,
                next_flag(args, &mut i, "--cmd")?.to_owned(),
                "--cmd",
            )?,
            "--arg" => {
                if cmd_args.len() >= MAX_PROBE_ARGS {
                    return Err(format!("too many --arg entries (max {MAX_PROBE_ARGS})"));
                }
                cmd_args.push(next_flag(args, &mut i, "--arg")?.to_owned());
            }
            "--eval-utc" => set_once(
                &mut eval_utc_arg,
                next_flag(args, &mut i, "--eval-utc")?.to_owned(),
                "--eval-utc",
            )?,
            "--timeout-ms" => {
                let raw = next_flag(args, &mut i, "--timeout-ms")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-ms value: {raw}"))?;
                set_once(&mut timeout_ms_arg, parsed, "--timeout-ms")?;
            }
            "--max-output-bytes" => {
                let raw = next_flag(args, &mut i, "--max-output-bytes")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-output-bytes value: {raw}"))?;
                set_once(&mut max_output_bytes_arg, parsed, "--max-output-bytes")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown eval option: {other}")),
        }
        i += 1;
    }

    let db = db_path.ok_or_else(|| "missing required --db <path>".to_owned())?;
    let ws = workspace.ok_or_else(|| "missing required --workspace <dir>".to_owned())?;
    let suite_id = suite.ok_or_else(|| "missing required --suite <id>".to_owned())?;
    let task_id = task.ok_or_else(|| "missing required --task <id>".to_owned())?;
    let program = cmd_prog.ok_or_else(|| "missing required --cmd <program>".to_owned())?;
    let timeout_ms = timeout_ms_arg.unwrap_or(DEFAULT_PROBE_TIMEOUT_MS);
    let max_output_bytes = max_output_bytes_arg.unwrap_or(DEFAULT_PROBE_OUTPUT_BYTES);

    let probe = BoundedCommandProbe::new(program, cmd_args)
        .with_timeout_ms(timeout_ms)
        .map_err(|e| e.to_string())?
        .with_max_output_bytes(max_output_bytes)
        .map_err(|e| e.to_string())?;

    ensure_existing_regular_db(&db)?;
    let (default_utc, now_ns) = now_utc_and_ns();
    let eval_utc = eval_utc_arg.unwrap_or(default_utc);
    let (pre_sha, _) = walk_tree_custody(&ws).map_err(|e| e.to_string())?;
    let mut bundle_sha = [0u8; 32];
    bundle_sha.copy_from_slice(&pre_sha.0[..32]);

    let store = Arc::new(OracleStore::open(&db, now_ns).map_err(|e| e.to_string())?);
    let barrier = LocalOracleBarrier::new(ws, store, probe);
    let view = AuthorView {
        run_id: *Uuid::now_v7().as_bytes(),
        task_id,
        candidate_bundle_sha256: Sha256Digest(bundle_sha),
        candidate_tree_sha384: pre_sha,
        eval_utc: EvalUtc(eval_utc),
        requested_suite_id: suite_id,
    };

    let auditor = barrier.evaluate(view).map_err(|e| e.to_string())?;
    let passed = matches!(auditor.envelope.verdict, Verdict::Pass) && auditor.read_only_verified;
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "suite_id": auditor.suite_id,
                "verdict": format!("{:?}", auditor.envelope.verdict),
                "read_only_verified": auditor.read_only_verified,
                "probes_remaining": auditor.probes_remaining,
                "pre_tree_sha384": to_hex(&auditor.pre_tree_sha384.0),
                "post_tree_sha384": to_hex(&auditor.post_tree_sha384.0),
                "duration_ms": auditor.envelope.duration_ms,
                "summary": auditor.envelope.summary,
            })
        );
    } else {
        println!(
            "srx-oracle eval: suite={} verdict={:?} read_only={} remaining={} duration_ms={}",
            auditor.suite_id,
            auditor.envelope.verdict,
            auditor.read_only_verified,
            auditor.probes_remaining,
            auditor.envelope.duration_ms
        );
    }

    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_receipts(args: &[String]) -> Result<ExitCode, String> {
    let mut db_path: Option<PathBuf> = None;
    let mut suite: Option<String> = None;
    let mut limit_arg: Option<usize> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => set_once(
                &mut db_path,
                PathBuf::from(next_flag(args, &mut i, "--db")?),
                "--db",
            )?,
            "--suite" => set_once(
                &mut suite,
                next_flag(args, &mut i, "--suite")?.to_owned(),
                "--suite",
            )?,
            "--limit" => {
                let raw = next_flag(args, &mut i, "--limit")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit value: {raw}"))?;
                if parsed == 0 || parsed > MAX_CLI_RECEIPTS_LIMIT {
                    return Err(format!(
                        "--limit must be between 1 and {MAX_CLI_RECEIPTS_LIMIT}"
                    ));
                }
                set_once(&mut limit_arg, parsed, "--limit")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown receipts option: {other}")),
        }
        i += 1;
    }

    let db = db_path.ok_or_else(|| "missing required --db <path>".to_owned())?;
    let limit = limit_arg.unwrap_or(DEFAULT_RECEIPTS_LIMIT);
    let store = OracleStore::open_read_only(&db).map_err(|e| e.to_string())?;
    let receipts = match suite.as_deref() {
        Some(suite_id) => store
            .pending_receipts_for_suite(suite_id, limit)
            .map_err(|e| e.to_string())?,
        None => store.pending_receipts(limit).map_err(|e| e.to_string())?,
    };

    if as_json {
        let items: Vec<serde_json::Value> = receipts
            .iter()
            .map(|r| {
                serde_json::json!({
                    "receipt_id": to_hex(&r.receipt_id),
                    "run_id": to_hex(&r.run_id),
                    "suite_id": r.suite_id,
                    "verdict": format!("{:?}", r.envelope.verdict),
                    "read_only_verified": r.read_only_verified,
                    "eval_utc": r.eval_utc.0,
                    "pre_tree_sha384": to_hex(&r.pre_tree_sha384.0),
                    "post_tree_sha384": to_hex(&r.post_tree_sha384.0),
                    "probes_consumed_total": r.probes_consumed_total,
                    "probes_remaining": r.probes_remaining,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "count": items.len(),
                "receipts": items,
            })
        );
    } else if receipts.is_empty() {
        println!("srx-oracle receipts: count=0");
    } else {
        for r in &receipts {
            println!(
                "srx-oracle receipt: id={} suite={} verdict={:?} read_only={} eval_utc={} remaining={}",
                to_hex(&r.receipt_id),
                r.suite_id,
                r.envelope.verdict,
                r.read_only_verified,
                r.eval_utc.0,
                r.probes_remaining
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_ack_receipts(args: &[String]) -> Result<ExitCode, String> {
    let mut db_path: Option<PathBuf> = None;
    let mut ids: Vec<[u8; 16]> = Vec::new();
    let mut seen: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => set_once(
                &mut db_path,
                PathBuf::from(next_flag(args, &mut i, "--db")?),
                "--db",
            )?,
            "--receipt-id" => {
                let raw = next_flag(args, &mut i, "--receipt-id")?;
                let parsed = parse_hex_16(raw)?;
                if seen.insert(parsed) {
                    if ids.len() >= MAX_CLI_RECEIPTS_LIMIT {
                        return Err(format!(
                            "cannot acknowledge more than {MAX_CLI_RECEIPTS_LIMIT} receipt IDs"
                        ));
                    }
                    ids.push(parsed);
                }
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown ack-receipts option: {other}")),
        }
        i += 1;
    }

    let db = db_path.ok_or_else(|| "missing required --db <path>".to_owned())?;
    if ids.is_empty() {
        return Err("missing required --receipt-id <hex32>".to_owned());
    }
    ensure_existing_regular_db(&db)?;
    let (_, now_ns) = now_utc_and_ns();
    let store = OracleStore::open(&db, now_ns).map_err(|e| e.to_string())?;
    store.ack_receipts(&ids).map_err(|e| e.to_string())?;

    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "acknowledged": ids.len(),
            })
        );
    } else {
        println!("srx-oracle ack-receipts: acknowledged={}", ids.len());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_self_test() -> Result<String, String> {
    // Verify schema rejects injected holdout fields.
    let bad = br#"{"run_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"holdout_override":true}"#;
    if decode_author_view_json(bad).is_ok() {
        return Err("barrier schema accepted unknown field".to_owned());
    }

    // Verify bounded command probe two-halves liveness check.
    let probe_live = BoundedCommandProbe::new("true".to_owned(), Vec::new())
        .run_liveness()
        .map_err(|e| e.to_string())?;
    if !probe_live.clean_control_ok || !probe_live.planted_positive_ok {
        return Err("bounded command probe liveness check failed".to_owned());
    }

    // Verify in-memory strict SQLite store, budget registration, and liveness upsert.
    let store = OracleStore::open_in_memory(100).map_err(|e| e.to_string())?;
    store
        .register_budget("self-test", [1u8; 16], [2u8; 32], 1, 100)
        .map_err(|e| e.to_string())?;
    store
        .record_liveness(
            &ProbeLiveness {
                detector_id: "oracle-self-test".to_owned(),
                detector_version: env!("CARGO_PKG_VERSION").to_owned(),
                clean_control_ok: true,
                planted_positive_ok: true,
            },
            100,
        )
        .map_err(|e| e.to_string())?;

    // Verify crash recovery transitions reserved -> crashed without refunding budget.
    store
        .insert_raw_reserved_for_test(
            [9u8; 16],
            [8u8; 16],
            "self-test",
            Sha384Digest([0u8; 48]),
            101,
        )
        .map_err(|e| e.to_string())?;
    let recovered = store
        .recover_stale_reserved(102)
        .map_err(|e| e.to_string())?;
    let (consumed, remaining) = store
        .budget_status("self-test")
        .map_err(|e| e.to_string())?;
    if recovered != 1 || consumed != 1 || remaining != 0 {
        return Err(format!(
            "crash recovery check failed: recovered={recovered} consumed={consumed} remaining={remaining}"
        ));
    }
    let pending = store.pending_receipts(10).map_err(|e| e.to_string())?;
    if pending.len() != 1 {
        return Err(format!(
            "expected 1 pending crashed receipt, got {}",
            pending.len()
        ));
    }
    Ok("srx-oracle self-test OK: schema=strict budget=enforced crash_recovery=pass".to_owned())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match arg_refs.as_slice() {
        [] | ["--help" | "-h"] => {
            print_help();
            ExitCode::SUCCESS
        }
        ["--version" | "-V"] => {
            println!("srx-oracle {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["--self-test"] => match run_self_test() {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        ["hash", ..] => match cmd_hash(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        ["init-budget", ..] => match cmd_init_budget(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        ["status", ..] => match cmd_status(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        ["eval", ..] => match cmd_eval(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        ["receipts", ..] => match cmd_receipts(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        ["ack-receipts", ..] => match cmd_ack_receipts(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_cli_err(&e));
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!(
                "ERROR: invalid arguments: {}",
                sanitize_cli_err(&args.join(" "))
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_cli_err_strips_ansi_and_unicode_tags_and_validates_db_paths() {
        assert_eq!(
            sanitize_cli_err("\x1b[31mbad\x1b]0;spoof\x07\u{202E}\u{E0041}\nerr"),
            "bad err"
        );
        assert!(validate_db_path_syntax(Path::new("")).is_err());
        assert!(validate_db_path_syntax(Path::new(" oracle.db")).is_err());
        assert!(validate_db_path_syntax(Path::new("../oracle.db")).is_err());
        assert!(validate_db_path_syntax(Path::new("oracle\u{E0041}.db")).is_err());
        assert!(validate_db_path_syntax(Path::new("oracle\u{200B}.db")).is_err());
        assert!(validate_db_path_syntax(Path::new("/tmp/srx-oracle.db")).is_ok());
    }
}
