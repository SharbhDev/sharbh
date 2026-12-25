#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-verify` disposable worker CLI supporting `--help`, `--version`, and `--self-test`.

use ed25519_dalek::{Signer, SigningKey};
use srx_lint::SteGlossary;
use srx_policy::{
    CEDAR_BASELINE_POLICIES_SRC, CedarPolicyEngine, LinearSecretMatcher, SecretMatcher,
};
use srx_proto::{
    AssuranceRank, Bucket, ChangeId, ContentDigest, Disposition, EvidenceTier, IdempotencyKey, Oid,
    ProtoVersion, RepoHashAlgo, Sha384Digest, TrustRank, UnknownReason, Verdict,
    VerificationEnvelope, VerificationStatus, VerifyLane,
};
use srx_sys::{ConfinedDir, OsFs};
use srx_verify::{
    ALLOWED_UNSAFE_LEAF_CRATES, AdeBenchSample, AdebenchMemorySample, AdemarkBudget, AdemarkSample,
    AdvisoryCache, AdvisoryStore, AiBlameSpan, AssertionBalanceGate, COMPSIG_MLDSA65_ED25519_LABEL,
    CacheKey, CallGraphEvidence, Cvc5BinaryPin, Cvc5RunnerConfig, DEFAULT_CVC5_TIMEOUT_MS,
    DiffScopeCeiling, FailureAttribution, FileAssertionDelta, HunkSnapshot, HybridManifestArtifact,
    HybridReleaseManifest, HybridSignerKey, MAX_SARIF_BYTES, MLDSA65_SIG_BYTES, MLDSA65_VK_BYTES,
    MigrationCheck, MiriBoundarySample, MlDsa65Verifier, MutationReport, NonCargoComponent,
    NonceReplayStore, OID_MLDSA65_ED25519_SHA512, PQC_RELEASE_MANIFEST_SCHEMA_V1,
    PqcConstantTimeSample, QUICK_CHECK_MAX_MS, RawTurnInput, ReachabilityGap, ReachabilityState,
    ReleaseArtifactDigest, ReleaseAttestationPredicate, ReplayTokenRunSample, Rp2350BudgetSample,
    Rp2350Isa, Rp2350PqcRole, SarifAttestationProof, SmtOutcome, SmtPolicyProofSample,
    SmtSolverKind, SqliteNonceReplayStore, SqliteVerifyCache, SteLintBackend, SupplyChainError,
    SuppressionActor, SuppressionEvent, TrustRoot, TrustRootSigner, UnsafeSafetyAuditReport,
    VerifierBackend, VerifyError, VerifyReport, VerifyRequest, VerifyScheduler, VerusOutcome,
    VerusProofSample, audit_spdx_expression, audit_symbol_table, audit_unsafe_leaf_safety_comments,
    canonical_manifest_signing_bytes, check_deferred_ratchet, composite_mldsa65_ed25519_prehash,
    compute_file_assertion_delta, decode_base64_strict, detect_quick_check_plan,
    emit_cedar_invariants_smt2, encode_base64, evaluate_ade_bench, evaluate_adebench_memory,
    evaluate_ademark, evaluate_assertion_balance, evaluate_bug_refutation, evaluate_diff_scope,
    evaluate_lean4_proof_report, evaluate_migration_sql, evaluate_miri_boundary,
    evaluate_mutation_report, evaluate_mutation_report_envelope, evaluate_new_code_gate,
    evaluate_pqc_constant_time, evaluate_replay_token_run, evaluate_rp2350_pqc_budget,
    evaluate_sca_reachability, evaluate_smt_policy_proof, evaluate_suppression_event,
    evaluate_verus_proof, export_offline_proof_bundle, export_release_attestation_bundle_json,
    extract_tree_borrows_advisories, generate_cyclonedx_16_sbom_json,
    generate_workspace_cyclonedx_16_sbom_json, hash_confined_tree_sha384, ingest_incident_alert,
    ingest_sarif_bytes, is_valid_rfc3339_utc, mutation_tree_digest, normalized_code_token_hash,
    parse_cargo_metadata_components, parse_deferred_register, record_replay_tape,
    replay_tape_offline, run_cedar_invariant_witness_checks, run_cvc5_formal_proof,
    scan_disallowed_method_allows, scan_patch_antigaming, scan_secrets_lane0,
    sign_suppression_event, validate_lean4_proof_source, verify_hybrid_release_manifest,
    verify_hybrid_release_manifest_persistent, verify_offline_proof_bundle,
    verify_release_attestation_bundle_json,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CLI_FILES: usize = 256;
const MAX_CLI_FILE_BYTES: u64 = 256 * 1024;
const MAX_SCAN_ALLOW_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CARGO_MUTANTS_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CLI_DEPTH: usize = 8;
const MAX_CLI_VISITED_ENTRIES: usize = 16_384;
const MAX_CLI_SPDX: usize = 512;

fn is_safe_cli_rel_path(raw: &str) -> bool {
    !raw.trim().is_empty()
        && !raw.starts_with('/')
        && !raw.starts_with('\\')
        && !raw.split(['/', '\\']).any(|seg| seg == "..")
        && !raw.chars().any(srx_proto::is_invisible_or_control)
}

fn print_help() {
    println!("srx-verify - Risk-tiered verification worker for Sharbh");
    println!();
    println!("USAGE:");
    println!(
        "  srx-verify run --workspace <dir> [--path <rel>]... [--cache-db <path>] [--deferred <path>] [--max-deferred <N>] [--eval-utc <rfc3339>] [--json]"
    );
    println!("  srx-verify sarif --file <path> --root <dir> [--json]");
    println!("  srx-verify sbom [--spdx <name>=<expr>]... [--symbols <path>] [--json]");
    println!(
        "  srx-verify sbom --metadata <path> --out <sbom.cdx.json> [--version <ver>] [--json]"
    );
    println!(
        "  srx-verify attest --emit-release --version <ver> --sbom <path> --sha256sums <path> --out <bundle.json> (--signing-key-hex-env <VAR> | --ephemeral-test-key) [--sigstore-bundle <path>] [--json]"
    );
    println!(
        "  srx-verify attest --verify-release <bundle.json> --sbom <path> --sha256sums <path> [--json]"
    );
    println!(
        "  srx-verify cedar-proof [--cvc5 <path> --cvc5-sha256 <hex>] [--timeout-ms <ms>] [--policy <path>] [--emit-smt2 <path>] [--json]"
    );
    println!("  srx-verify cache --db <path> [--clear] [--json]");
    println!(
        "  srx-verify miri --crate <name> --exit-code <N> [--stderr <path>] [--tree-stderr <path>] [--duration-ms <ms>] [--eval-utc <rfc3339>] [--cache-db <path>] [--json]"
    );
    println!("  srx-verify miri --audit-safety --workspace <dir> [--json]");
    println!(
        "  srx-verify lane2 --lean4 <path> [--eval-utc <rfc3339>] [--cache-db <path>] [--json]"
    );
    println!("  srx-verify lane2 --verus-json <path> [--cache-db <path>] [--json]");
    println!(
        "  srx-verify lane2 --mutation-json <path> [--eval-utc <rfc3339>] [--cache-db <path>] [--json]"
    );
    println!(
        "  srx-verify lane2 --cargo-mutants-json <path> --change-id <hex32-or-uuid> --tree-oid <hex64> [--eval-utc <rfc3339>] [--cache-db <path>] [--json]"
    );
    println!(
        "  srx-verify assert-delta --before <path> --after <path> [--rel-path <path>] [--json]"
    );
    println!("  srx-verify assert-balance --report-json <path> [--json]");
    println!("  srx-verify bug-refute --base-json <path> --head-json <path> [--json]");
    println!("  srx-verify scan-allow --root <path> [--json]");
    println!(
        "  srx-verify bench (--ademark-json <path> [--budget-json <path>] | --ade-bench-json <path> | --adebench-json <path>) [--cache-db <path>] [--json]"
    );
    println!(
        "  srx-verify pqc (--ct-json <path> | --rp2350-json <path> | --manifest-json <path> --signer-key-json <path> --trust-root-json <path> --release-version <semver> [--min-trust-root-version <u64>] [--eval-now-ns <i64>] [--require-slh-dsa] [--slh-ctx <str>] [--replay-db <path>]) [--cache-db <path>] [--json]"
    );
    println!(
        "  srx-verify pqc --emit-manifest --release-version <semver> --artifacts-dir <dir> --sha256sums <path> --out-manifest <path> --out-signer-key <path> --out-trust-root <path> (--ed25519-seed-env <VAR> --mldsa65-seed-env <VAR> | --ephemeral-test-key) [--key-id <id>] [--context <ctx>] [--nonce <nonce>] [--eval-utc <rfc3339>] [--eval-now-ns <i64>] [--trust-root-version <u64>] [--json]"
    );
    println!(
        "  srx-verify quick-check --workspace <dir> [--diff <path>] [--skip-file <path>] [--json]"
    );
    println!("  srx-verify --self-test");
    println!("  srx-verify --help");
    println!("  srx-verify --version");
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
    // Civil date from days since Unix epoch (Howard Hinnant's algorithm).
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

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn read_capped_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    srx_sys::read_regular_file_capped(path, max_bytes, label).map_err(|e| e.to_string())
}

fn write_confined_atomic_file(out_path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!("{label} target must not be a symlink or non-file"));
    }
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| format!("{label} target must end with a single valid UTF-8 file name"))?;
    let parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let confined =
        ConfinedDir::open(parent).map_err(|e| format!("cannot open {label} directory: {e}"))?;
    srx_sys::NativeFs
        .write_atomic_under(&confined, file_name, bytes)
        .map_err(|e| format!("failed to write {label} file: {e}"))
}

fn discover_cli_files(workspace: &Path) -> Result<Vec<String>, String> {
    let root_meta = fs::symlink_metadata(workspace)
        .map_err(|e| format!("workspace '{}' unavailable: {e}", workspace.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(format!(
            "workspace '{}' must be a real directory (not a symlink)",
            workspace.display()
        ));
    }
    let canon = fs::canonicalize(workspace)
        .map_err(|e| format!("workspace '{}' unavailable: {e}", workspace.display()))?;
    let mut stack = vec![(canon.clone(), 0usize)];
    let mut out = Vec::new();
    let mut visited = 0usize;
    'walk: while let Some((dir, depth)) = stack.pop() {
        if out.len() >= MAX_CLI_FILES {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<_> = rd.filter_map(Result::ok).collect();
        children.sort_by_key(|e| e.file_name());
        for child in children {
            visited = visited.saturating_add(1);
            if visited >= MAX_CLI_VISITED_ENTRIES || out.len() >= MAX_CLI_FILES {
                break 'walk;
            }
            let name = child.file_name().to_string_lossy().into_owned();
            let path = child.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".srx") {
                    continue;
                }
                if depth < MAX_CLI_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.file_type().is_file() && meta.len() <= MAX_CLI_FILE_BYTES {
                let Ok(rel) = path.strip_prefix(&canon) else {
                    continue;
                };
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn run_cli_verify(args: &[String]) -> Result<ExitCode, String> {
    let mut workspace: Option<PathBuf> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut cache_db: Option<PathBuf> = None;
    let mut deferred_path: Option<PathBuf> = None;
    let mut max_deferred: Option<usize> = None;
    let mut eval_utc_arg: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => set_once(
                &mut workspace,
                PathBuf::from(next_flag(args, &mut i, "--workspace")?),
                "--workspace",
            )?,
            "--path" => paths.push(next_flag(args, &mut i, "--path")?.to_owned()),
            "--cache-db" => set_once(
                &mut cache_db,
                PathBuf::from(next_flag(args, &mut i, "--cache-db")?),
                "--cache-db",
            )?,
            "--deferred" => set_once(
                &mut deferred_path,
                PathBuf::from(next_flag(args, &mut i, "--deferred")?),
                "--deferred",
            )?,
            "--max-deferred" => {
                let raw = next_flag(args, &mut i, "--max-deferred")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-deferred value: {raw}"))?;
                set_once(&mut max_deferred, parsed, "--max-deferred")?;
            }
            "--eval-utc" => set_once(
                &mut eval_utc_arg,
                next_flag(args, &mut i, "--eval-utc")?.to_owned(),
                "--eval-utc",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown run option: {other}")),
        }
        i += 1;
    }

    let ws_root = workspace.ok_or_else(|| "missing required --workspace <dir>".to_owned())?;
    let (default_utc, now_ns) = now_utc_and_ns();
    let eval_utc = eval_utc_arg.unwrap_or(default_utc);
    if !is_valid_rfc3339_utc(&eval_utc) {
        return Err("--eval-utc must be a valid RFC 3339 UTC timestamp ending in Z".to_owned());
    }
    let start = Instant::now();

    let selected_paths = if paths.is_empty() {
        discover_cli_files(&ws_root)?
    } else {
        if paths.iter().any(|p| !is_safe_cli_rel_path(p)) {
            return Err(
                "--path values must be non-empty relative paths without traversal or control/bidi/tag characters"
                    .to_owned(),
            );
        }
        paths.sort();
        paths.dedup();
        if paths.len() > MAX_CLI_FILES {
            return Err(format!(
                "explicit --path count {} exceeds maximum of {MAX_CLI_FILES}",
                paths.len()
            ));
        }
        paths
    };
    if selected_paths.is_empty() {
        return Err("no regular files found to verify".to_owned());
    }

    let pre_sha =
        hash_confined_tree_sha384(&ws_root, &selected_paths).map_err(|e| e.to_string())?;
    let cache_key = CacheKey {
        tree_sha384: pre_sha,
        tool_id: "srx-verify-cli".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        rule_pack_sha256: [0u8; 32],
        lane_config_sha256: [0u8; 32],
    };

    let sqlite_cache = match cache_db {
        Some(ref path) => Some(SqliteVerifyCache::open(path).map_err(|e| e.to_string())?),
        None => None,
    };

    let md_paths: Vec<String> = selected_paths
        .iter()
        .filter(|p| p.to_ascii_lowercase().ends_with(".md"))
        .cloned()
        .collect();

    let mut cache_hit = false;
    let mut blocked = false;
    let mut lint_findings_count = 0usize;
    let mut secret_hits: Vec<(String, u32)> = Vec::new();
    let mut deferred_open: Option<usize> = None;
    let mut deferred_blocked = false;
    let mut summary_verdict = "pass".to_owned();

    if let Some(ref cache) = sqlite_cache
        && let Some(cached) = cache.get(&cache_key, now_ns).map_err(|e| e.to_string())?
    {
        cache_hit = true;
        lint_findings_count = cached.findings.len();
        if cached.disposition == Disposition::Block {
            blocked = true;
            summary_verdict = "block".to_owned();
        }
    } else {
        let mut scheduler = VerifyScheduler::new();
        let backend = SteLintBackend::new(SteGlossary::default());
        let liveness = backend.run_liveness().map_err(|e| e.to_string())?;
        if !liveness.clean_twin_passed || !liveness.planted_positive_caught {
            return Err("srx-lint two-halves liveness self-test failed".to_owned());
        }

        let mut last_report: Option<VerifyReport> = None;
        if !md_paths.is_empty() {
            let req = VerifyRequest {
                change_id: ChangeId([0u8; 16]),
                tree_oid: Oid {
                    algo: RepoHashAlgo::Sha256,
                    bytes: [0u8; 32],
                },
                lane: VerifyLane::Lane0,
                worktree_root: ws_root.to_string_lossy().into_owned(),
                changed_paths: md_paths.clone(),
                eval_utc: eval_utc.clone(),
                timeout_ms: 30_000,
                rlimit: None,
            };
            let report = scheduler
                .run_backend(&backend, &req, [0u8; 32], [0u8; 32], now_ns)
                .map_err(|e| e.to_string())?;
            lint_findings_count = report.findings.len();
            if report.disposition == Disposition::Block {
                blocked = true;
                summary_verdict = "block".to_owned();
            }
            last_report = Some(report);
        }

        let confined =
            ConfinedDir::open(&ws_root).map_err(|e| format!("open workspace failed: {e}"))?;
        let fs_ops = srx_sys::NativeFs;
        for rel in &selected_paths {
            let Ok(bytes) =
                srx_sys::OsFs::read_capped_under(&fs_ops, &confined, rel, MAX_CLI_FILE_BYTES)
            else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let outcome = scan_secrets_lane0(rel, text);
            if outcome.disposition == Disposition::Block {
                secret_hits.push((rel.clone(), outcome.redaction_count.max(1)));
            }
        }
        if !secret_hits.is_empty() {
            blocked = true;
            summary_verdict = "block".to_owned();
        }

        if let Some(ref cache) = sqlite_cache
            && secret_hits.is_empty()
            && let Some(ref rep) = last_report
        {
            let mut to_store = rep.clone();
            to_store.cache_key = cache_key.clone();
            let _ = cache.insert(&to_store, now_ns);
        }
    }

    let eff_deferred = deferred_path.or_else(|| {
        let p = ws_root.join("DEFERRED.md");
        fs::symlink_metadata(&p).ok().map(|_| p)
    });
    if let Some(ref def_path) = eff_deferred {
        let bytes = read_capped_file(def_path, MAX_CLI_FILE_BYTES, "DEFERRED.md")?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| format!("DEFERRED.md is not valid UTF-8: {e}"))?;
        let entries = parse_deferred_register(text);
        let baseline = max_deferred.unwrap_or(usize::MAX);
        let (_, disp, open) = check_deferred_ratchet(baseline, &entries, false);
        deferred_open = Some(open);
        if disp == Disposition::Block {
            deferred_blocked = true;
            blocked = true;
            summary_verdict = "block".to_owned();
        }
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    if as_json {
        let hits_json: Vec<serde_json::Value> = secret_hits
            .iter()
            .map(|(p, c)| serde_json::json!({ "path": p, "count": c }))
            .collect();
        let payload = serde_json::json!({
            "verdict": summary_verdict,
            "blocked": blocked,
            "files_scanned": selected_paths.len(),
            "markdown_files": md_paths.len(),
            "tree_sha384": to_hex(&pre_sha.0),
            "cache_hit": cache_hit,
            "lint_findings": lint_findings_count,
            "secret_hits": hits_json,
            "deferred_open": deferred_open,
            "deferred_blocked": deferred_blocked,
            "eval_utc": eval_utc,
            "elapsed_ms": elapsed_ms,
        });
        println!("{payload}");
    } else {
        println!(
            "srx-verify run: verdict={summary_verdict} files={} md={} cache_hit={cache_hit} lint_findings={lint_findings_count} secret_files={} deferred_open={} elapsed_ms={elapsed_ms}",
            selected_paths.len(),
            md_paths.len(),
            secret_hits.len(),
            deferred_open
                .map(|n| n.to_string())
                .unwrap_or_else(|| "n/a".to_owned())
        );
        for (path, count) in &secret_hits {
            println!("  SECRET: {path} ({count} hit(s))");
        }
        if deferred_blocked {
            println!("  DEFERRED: open count exceeded --max-deferred ceiling");
        }
    }

    Ok(if blocked {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn parse_tree_oid_hex(hex: &str) -> Result<Oid, String> {
    let trimmed = hex.trim();
    if trimmed.len() != 40 && trimmed.len() != 64 {
        return Err("tree-oid must be 40 or 64 hex characters".to_owned());
    }
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    let raw = trimmed.as_bytes();
    for pair in raw.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex in tree-oid".to_owned())?;
        let b = u8::from_str_radix(s, 16).map_err(|_| "invalid hex in tree-oid".to_owned())?;
        bytes.push(b);
    }
    let algo = if bytes.len() == 20 {
        RepoHashAlgo::Sha1
    } else {
        RepoHashAlgo::Sha256
    };
    Oid::from_slice(algo, &bytes).ok_or_else(|| "invalid tree-oid bytes".to_owned())
}

fn host_utc_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn run_cli_sarif(args: &[String]) -> Result<ExitCode, String> {
    let mut file_path: Option<PathBuf> = None;
    let mut root_dir: Option<PathBuf> = None;
    let mut att_path: Option<PathBuf> = None;
    let mut trust_root_path: Option<PathBuf> = None;
    let mut tree_oid_hex: Option<String> = None;
    let mut replay_db_path: Option<PathBuf> = None;
    let mut now_ns_arg: Option<i64> = None;
    let mut min_root_ver: u64 = 1;
    let mut min_root_ver_seen = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => set_once(
                &mut file_path,
                PathBuf::from(next_flag(args, &mut i, "--file")?),
                "--file",
            )?,
            "--root" => set_once(
                &mut root_dir,
                PathBuf::from(next_flag(args, &mut i, "--root")?),
                "--root",
            )?,
            "--attestation" => set_once(
                &mut att_path,
                PathBuf::from(next_flag(args, &mut i, "--attestation")?),
                "--attestation",
            )?,
            "--trust-root" => set_once(
                &mut trust_root_path,
                PathBuf::from(next_flag(args, &mut i, "--trust-root")?),
                "--trust-root",
            )?,
            "--tree-oid" => set_once(
                &mut tree_oid_hex,
                next_flag(args, &mut i, "--tree-oid")?.to_owned(),
                "--tree-oid",
            )?,
            "--replay-db" => set_once(
                &mut replay_db_path,
                PathBuf::from(next_flag(args, &mut i, "--replay-db")?),
                "--replay-db",
            )?,
            "--now-ns" => {
                let raw = next_flag(args, &mut i, "--now-ns")?;
                let parsed = raw
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --now-ns value: {raw}"))?;
                set_once(&mut now_ns_arg, parsed, "--now-ns")?;
            }
            "--min-trust-root-version" => {
                if min_root_ver_seen {
                    return Err("duplicate --min-trust-root-version flag".to_owned());
                }
                let raw = next_flag(args, &mut i, "--min-trust-root-version")?;
                min_root_ver = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --min-trust-root-version value: {raw}"))?;
                min_root_ver_seen = true;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown sarif option: {other}")),
        }
        i += 1;
    }

    let file = file_path.ok_or_else(|| "missing required --file <path>".to_owned())?;
    let root = root_dir.ok_or_else(|| "missing required --root <dir>".to_owned())?;
    let confined = ConfinedDir::open(&root).map_err(|e| format!("open root failed: {e}"))?;
    let bytes = read_capped_file(&file, MAX_SARIF_BYTES as u64, &file.display().to_string())?;
    let expected_oid = match tree_oid_hex {
        Some(hex) => parse_tree_oid_hex(&hex)?,
        None if att_path.is_some() => {
            return Err("missing required --tree-oid <hex> for --attestation".to_owned());
        }
        None => Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        },
    };
    let now_ns = now_ns_arg.unwrap_or_else(host_utc_now_ns);
    let report = if let Some(att_file) = att_path {
        let tr_file = trust_root_path
            .ok_or_else(|| "missing required --trust-root <path> for --attestation".to_owned())?;
        let rdb_file = replay_db_path
            .ok_or_else(|| "missing required --replay-db <path> for --attestation".to_owned())?;
        let att_bytes = read_capped_file(
            &att_file,
            MAX_SARIF_BYTES as u64,
            &att_file.display().to_string(),
        )?;
        let proof: SarifAttestationProof = serde_json::from_slice(&att_bytes)
            .map_err(|e| format!("invalid attestation json: {e}"))?;
        let tr_bytes =
            read_capped_file(&tr_file, MAX_CLI_FILE_BYTES, &tr_file.display().to_string())?;
        let trust_root: TrustRoot = serde_json::from_slice(&tr_bytes)
            .map_err(|e| format!("invalid trust-root json: {e}"))?;
        let mut replay_store =
            SqliteNonceReplayStore::open(&rdb_file).map_err(|e| e.to_string())?;
        ingest_sarif_bytes(
            &bytes,
            &confined,
            &expected_oid,
            now_ns,
            Some((&proof, &trust_root, min_root_ver, &mut replay_store)),
        )
        .map_err(|e| e.to_string())?
    } else {
        ingest_sarif_bytes(&bytes, &confined, &expected_oid, now_ns, None)
            .map_err(|e| e.to_string())?
    };

    if as_json {
        let payload = serde_json::json!({
            "findings_count": report.findings.len(),
            "deduplicated_count": report.deduplicated_count,
            "assurance_cap": format!("{:?}", report.assurance_cap),
            "findings": report.findings,
        });
        println!("{payload}");
    } else {
        println!(
            "srx-verify sarif: findings={} deduplicated={} assurance_cap={:?}",
            report.findings.len(),
            report.deduplicated_count,
            report.assurance_cap
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_dsse_self_test() -> Result<(), String> {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes().to_vec();
    let trust_root = TrustRoot {
        version: 1,
        not_before_ns: 0,
        expires_ns: 1_000,
        quorum_m: 1,
        signers: vec![TrustRootSigner {
            key_id: "self-test-k1".to_owned(),
            principal_nfc: "self-test-ci".to_owned(),
            public_key_bytes: pk,
        }],
        revoked_key_ids: BTreeSet::new(),
    };
    let report = VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: [1u8; 16],
            change_id: ChangeId([2u8; 16]),
            tree_oid: Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [3u8; 32],
            },
            pre_tree_sha384: Sha384Digest([0u8; 48]),
            post_tree_sha384: Sha384Digest([0u8; 48]),
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::BoundedProof,
            status: VerificationStatus::Verified,
            verdict: Verdict::Pass,
            verifier_id: "srx-verify".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            eval_utc: "2026-12-21T00:00:00Z".to_owned(),
            duration_ms: 1,
            evidence_digest: ContentDigest([0u8; 32]),
            read_only_verified: true,
            summary: "self-test".to_owned(),
        },
        lane: VerifyLane::Lane0,
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        disposition: Disposition::ShipEligible,
        attribution: FailureAttribution::NotApplicable,
        cache_key: CacheKey {
            tree_sha384: Sha384Digest([0u8; 48]),
            tool_id: "srx-verify".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            rule_pack_sha256: [0u8; 32],
            lane_config_sha256: [0u8; 32],
        },
        recorded_ns: 100,
        replay_tokens: Vec::new(),
        findings: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let artifact_sha256 = [9u8; 32];
    let bundle = export_offline_proof_bundle(
        &report,
        "srx-verify-self-test",
        artifact_sha256,
        "self-test-nonce-1",
        trust_root,
        &[("self-test-k1", &sk)],
    )
    .map_err(|e| format!("dsse export failed: {e}"))?;

    let mut replay = NonceReplayStore::new(16);
    verify_offline_proof_bundle(&bundle, artifact_sha256, 1, 500, true, false, &mut replay)
        .map_err(|e| format!("dsse verify failed: {e}"))?;

    let mut mutated = bundle;
    let mut payload_bytes = decode_base64_strict(&mutated.envelope.payload)
        .map_err(|e| format!("dsse decode failed: {e}"))?;
    payload_bytes.push(b' ');
    mutated.envelope.payload = encode_base64(&payload_bytes);
    if !matches!(
        verify_offline_proof_bundle(&mutated, artifact_sha256, 1, 500, true, false, &mut replay),
        Err(SupplyChainError::SignatureInvalid(_))
    ) {
        return Err("dsse whitespace-mutation check did not fail closed".to_owned());
    }
    Ok(())
}

fn run_appsec_self_test() -> Result<(), String> {
    let cwd = env::current_dir().map_err(|e| format!("current_dir failed: {e}"))?;
    let root = ConfinedDir::open(&cwd).map_err(|e| format!("confined root failed: {e}"))?;
    let sarif = br#"{"version":"2.1.0","runs":[{"results":[
        {"ruleId":"R1","level":"error","message":{"text":"leak ghp_secret123456"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"},"region":{"startLine":1,"endLine":1}}}],"partialFingerprints":{"p":"abc"}},
        {"ruleId":"R1","level":"error","message":{"text":"dup"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"},"region":{"startLine":1,"endLine":1}}}],"partialFingerprints":{"p":"abc"}}
    ]}]}"#;
    let zero_oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [0u8; 32],
    };
    let parsed =
        ingest_sarif_bytes(sarif, &root, &zero_oid, 0, None).map_err(|e| format!("sarif: {e}"))?;
    if parsed.findings.len() != 1
        || parsed.deduplicated_count != 1
        || parsed.assurance_cap != AssuranceRank::UnverifiedCandidate
        || parsed.findings[0].message.contains("ghp_")
    {
        return Err("sarif self-test failed".to_owned());
    }
    let alert = ingest_incident_alert(
        br#"{"alert_id":"a1","source":"webhook","severity":"high","summary":"k=sk-proj-123"}"#,
    )
    .map_err(|e| format!("incident alert: {e}"))?;
    if alert.trust_rank != TrustRank::UntrustedExternal
        || alert.summary_redacted.contains("sk-proj-")
    {
        return Err("incident alert self-test failed".to_owned());
    }

    let reach = evaluate_sca_reachability(&CallGraphEvidence {
        scip_edges_present: false,
        lsp_evicted: false,
        has_macro_or_ffi_call_site: false,
        direct_call_path_found: false,
        package_name: "demo".to_owned(),
        symbol: "fn".to_owned(),
    });
    if reach.state
        != (ReachabilityState::DynamicUnknown {
            gap: ReachabilityGap::IncompleteCallGraph,
        })
        || reach.disposition != Disposition::Hold
    {
        return Err("sca reachability self-test failed".to_owned());
    }

    let store = AdvisoryStore::open_in_memory([1u8; 32], 100, &[])
        .map_err(|e| format!("advisory open: {e}"))?;
    let mut cache = AdvisoryCache::new();
    let stale = store
        .evaluate_packages(&mut cache, Sha384Digest([0u8; 48]), &[], 500, 100)
        .map_err(|e| format!("advisory eval: {e}"))?;
    if stale.disposition != Disposition::Hold
        || stale.detail_code.as_deref() != Some("StaleAdvisoryDb")
    {
        return Err("advisory staleness self-test failed".to_owned());
    }

    let oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [4u8; 32],
    };
    let span = AiBlameSpan {
        path: "src/lib.rs".to_owned(),
        start_line: 1,
        end_line: 1,
        change_id: ChangeId([5u8; 16]),
        normalized_token_hash: normalized_code_token_hash("let x = 1;"),
        assurance_rank: AssuranceRank::UnverifiedCandidate,
    };
    let gate = evaluate_new_code_gate(
        Some(&oid),
        Some(&oid),
        &[span],
        &[HunkSnapshot {
            path: "src/lib.rs".to_owned(),
            start_line: 42,
            end_line: 42,
            source_text: "let   x=1;".to_owned(),
        }],
    );
    if gate.tracked_ai_hunks != 1 {
        return Err("new code quality gate self-test failed".to_owned());
    }

    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let trust_root = TrustRoot {
        version: 1,
        not_before_ns: 0,
        expires_ns: 1_000,
        quorum_m: 1,
        signers: vec![TrustRootSigner {
            key_id: "k1".to_owned(),
            principal_nfc: "alice".to_owned(),
            public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
        }],
        revoked_key_ids: BTreeSet::new(),
    };
    let mut waiver = SuppressionEvent {
        waiver_id: "w1".to_owned(),
        rule_id: "R1".to_owned(),
        path_glob: "src/*.rs".to_owned(),
        target_digest: [0u8; 32],
        repo_hash_algo: RepoHashAlgo::Sha256,
        commit_oid_hex: None,
        actor: SuppressionActor::Agent,
        signer_key_id: "k1".to_owned(),
        expires_ns: 900,
        reason: "self-test".to_owned(),
        signature: [0u8; 64],
    };
    sign_suppression_event(&mut waiver, &sk);
    let cedar = CedarPolicyEngine::new(sk.verifying_key().to_bytes())
        .map_err(|e| format!("cedar init: {e}"))?;
    if evaluate_suppression_event(&waiver, 500, &trust_root, 1, &cedar).suppressed {
        return Err("agent self-suppression must be denied".to_owned());
    }

    let secret = scan_secrets_lane0("src/lib.rs", "tok=ghp_abc123");
    if secret.disposition != Disposition::Block || secret.redacted_preview.contains("ghp_") {
        return Err("secret lane0 self-test failed".to_owned());
    }

    let tape = record_replay_tape(
        "self-test-tape",
        &[RawTurnInput {
            turn_index: 0,
            tree_oid: oid,
            exit_code: 0,
            stdout: "ok CANARY-SELFTEST".to_owned(),
            stderr: String::new(),
            duration_ms: 1,
        }],
        &["CANARY-SELFTEST"],
    )
    .map_err(|e| format!("record tape: {e}"))?;
    let outcome = replay_tape_offline(&tape, true, &["CANARY-SELFTEST"])
        .map_err(|e| format!("replay tape: {e}"))?;
    if outcome.live_upstream_calls != 0 || outcome.canary_matches != 0 {
        return Err("replay tape self-test failed".to_owned());
    }
    Ok(())
}

fn run_sbom_self_test() -> Result<(), String> {
    let comp = NonCargoComponent {
        name: "sqlite-vec".to_owned(),
        version: "0.1.6".to_owned(),
        spdx_license: "MIT".to_owned(),
        artifact_sha256: [7u8; 32],
        origin: "https://github.com/asg017/sqlite-vec".to_owned(),
        forbidden_symbols_checked: true,
    };
    let json = generate_cyclonedx_16_sbom_json(env!("CARGO_PKG_VERSION"), &[comp])
        .map_err(|e| format!("sbom export failed: {e}"))?;
    if !String::from_utf8_lossy(&json).contains(r#""specVersion":"1.6""#) {
        return Err("sbom self-test missing specVersion 1.6".to_owned());
    }
    if !matches!(
        audit_spdx_expression("evil-lib", "GPL-3.0-only"),
        Err(SupplyChainError::ForbiddenLicense(_))
    ) {
        return Err("sbom spdx self-test did not block GPL-3.0-only".to_owned());
    }
    if !matches!(
        audit_symbol_table("00000000 T _espeak_Initialize\n"),
        Err(SupplyChainError::ForbiddenLicense(_))
    ) {
        return Err("sbom symbol audit self-test did not block _espeak_Initialize".to_owned());
    }
    Ok(())
}

fn run_lanes_self_test() -> Result<(), String> {
    let cache =
        SqliteVerifyCache::open_in_memory().map_err(|e| format!("sqlite verify_cache: {e}"))?;
    if cache.count().map_err(|e| e.to_string())? != 0 {
        return Err("sqlite verify_cache not initially empty".to_owned());
    }
    let delta = compute_file_assertion_delta("t.rs", "assert!(a);", "assert!(true);", &[]);
    if delta.blocked_hits.is_empty() {
        return Err("assertion anti-cheat self-test failed".to_owned());
    }
    let (_, mut_disp, mut_rank) = evaluate_mutation_report(&MutationReport {
        change_id: ChangeId([1u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [2u8; 32],
        },
        total_mutants: 2,
        killed_mutants: 1,
        survived_mutants: 1,
        survived_ids: vec!["m1".to_owned()],
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        recorded_ns: 1,
    });
    if mut_disp != Disposition::Hold || mut_rank != AssuranceRank::UnverifiedCandidate {
        return Err("mutation gate self-test failed".to_owned());
    }
    let mig = evaluate_migration_sql(
        &MigrationCheck {
            idempotency_key: IdempotencyKey([1u8; 16]),
            change_id: ChangeId([1u8; 16]),
            base_digest: ContentDigest([0u8; 32]),
            candidate_digest: ContentDigest([1u8; 32]),
            migration_paths: vec!["001.sql".to_owned()],
            allow_destructive_drop: false,
        },
        &[("001.sql".to_owned(), "DROP TABLE users;".to_owned())],
        "2026-12-21T00:00:00Z",
        1,
    );
    if mig.disposition != Disposition::Block {
        return Err("migration gate self-test failed".to_owned());
    }
    let (_, lean_verdict, _, _) =
        validate_lean4_proof_source("Proof.lean", "theorem t : True := by sorry");
    if lean_verdict != Verdict::Fail {
        return Err("lean4 anti-cheat self-test failed".to_owned());
    }
    let entries = parse_deferred_register("| DEF-1 | specs/verify.md |  | open |\n");
    let (_, ratchet_disp, open) = check_deferred_ratchet(0, &entries, false);
    if open != 1 || ratchet_disp != Disposition::Block {
        return Err("deferred ratchet self-test failed".to_owned());
    }
    Ok(())
}

fn run_benchmarks_self_test() -> Result<(), String> {
    let oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [8u8; 32],
    };
    let good_ademark = AdemarkSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 12,
        cold_start_ms: 90,
        srxd_idle_rss_mib: 32,
        tui_idle_rss_mib: Some(18),
        ui_idle_rss_mib: Some(180),
        hello_tax_tokens: 640,
        max_stub_tokens: 80,
        net_tokens_per_task: 2_500,
        typing_lag_p95_ms: 8,
        network_cut_30s_recovered: true,
        bare_cli_baseline_ok: true,
        branding_uses_ademark: false,
        recorded_ns: 1,
    };
    let budget = AdemarkBudget::default();
    let ademark_ok =
        evaluate_ademark(&good_ademark, &budget).map_err(|e| format!("ademark ok: {e}"))?;
    if ademark_ok.disposition != Disposition::ShipEligible
        || ademark_ok.envelope.tier != EvidenceTier::DynamicTest
    {
        return Err("ademark clean sample did not pass at DynamicTest tier".to_owned());
    }
    let mut bad_ademark = good_ademark;
    bad_ademark.hello_tax_tokens = 1_000;
    let ademark_fail =
        evaluate_ademark(&bad_ademark, &budget).map_err(|e| format!("ademark fail: {e}"))?;
    if ademark_fail.disposition != Disposition::Block
        || ademark_fail.envelope.tier != EvidenceTier::DynamicTest
        || !ademark_fail
            .findings
            .iter()
            .all(|f| f.evidence_tier == EvidenceTier::DynamicTest)
    {
        return Err("ademark hello-tax breach did not block at DynamicTest tier".to_owned());
    }

    let good_ade_bench = AdeBenchSample {
        change_id: ChangeId([2u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 25,
        total_tickets: 10,
        passed_tickets: 10,
        failed_dbt_tests: 0,
        min_pass_rate_bps: 9_000,
        short_lived_proxy_creds_only: true,
        dbt_manifest_sha256: [3u8; 32],
        recorded_ns: 2,
    };
    let ab_ok = evaluate_ade_bench(&good_ade_bench).map_err(|e| format!("ade-bench ok: {e}"))?;
    if ab_ok.disposition != Disposition::ShipEligible
        || ab_ok.envelope.tier != EvidenceTier::DynamicTest
    {
        return Err("ade-bench clean sample did not pass at DynamicTest tier".to_owned());
    }
    let mut bad_ade_bench = good_ade_bench;
    bad_ade_bench.short_lived_proxy_creds_only = false;
    let ab_fail = evaluate_ade_bench(&bad_ade_bench).map_err(|e| format!("ade-bench fail: {e}"))?;
    if ab_fail.disposition != Disposition::Block
        || ab_fail.envelope.tier != EvidenceTier::DynamicTest
        || !ab_fail
            .findings
            .iter()
            .all(|f| f.evidence_tier == EvidenceTier::DynamicTest)
    {
        return Err("ade-bench static-creds sample did not block at DynamicTest tier".to_owned());
    }

    let good_mem = AdebenchMemorySample {
        change_id: ChangeId([3u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 15,
        lane: VerifyLane::Lane1,
        door_pts: 24,
        updates_pts: 9,
        time_pts: 9,
        abstention_pts: 10,
        min_total_pts: 50,
        used_llm_judge: false,
        recorded_ns: 3,
    };
    let mem_ok = evaluate_adebench_memory(&good_mem).map_err(|e| format!("adebench ok: {e}"))?;
    if mem_ok.disposition != Disposition::ShipEligible
        || mem_ok.envelope.tier != EvidenceTier::DynamicTest
    {
        return Err("adebench clean sample did not pass at DynamicTest tier".to_owned());
    }
    let mut bad_mem = good_mem;
    bad_mem.used_llm_judge = true;
    let mem_fail = evaluate_adebench_memory(&bad_mem).map_err(|e| format!("adebench fail: {e}"))?;
    if mem_fail.disposition != Disposition::Block
        || mem_fail.envelope.tier != EvidenceTier::DynamicTest
        || !mem_fail
            .findings
            .iter()
            .all(|f| f.evidence_tier == EvidenceTier::DynamicTest)
    {
        return Err("adebench llm-judge sample did not block at DynamicTest tier".to_owned());
    }
    Ok(())
}

fn run_miri_self_test() -> Result<(), String> {
    let oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [9u8; 32],
    };
    let clean = MiriBoundarySample {
        change_id: ChangeId([4u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 30,
        crate_name: "srx-mobile".to_owned(),
        stacked_borrows_exit_code: 0,
        stacked_borrows_stderr: String::new(),
        tree_borrows_advisory_warnings: vec!["advisory: retag".to_owned()],
        recorded_ns: 4,
    };
    let clean_report = evaluate_miri_boundary(&clean).map_err(|e| format!("miri clean: {e}"))?;
    if clean_report.disposition != Disposition::ShipEligible
        || clean_report.envelope.tier != EvidenceTier::BoundedProof
    {
        return Err("miri clean sample did not pass at BoundedProof tier".to_owned());
    }
    let mut ub = clean;
    ub.stacked_borrows_exit_code = 1;
    ub.stacked_borrows_stderr = "error: Undefined Behavior: Stacked Borrows".to_owned();
    let ub_report = evaluate_miri_boundary(&ub).map_err(|e| format!("miri ub: {e}"))?;
    if ub_report.disposition != Disposition::Block
        || ub_report.envelope.status != VerificationStatus::Violated
        || ub_report.envelope.tier != EvidenceTier::BoundedProof
        || !ub_report
            .findings
            .iter()
            .all(|f| f.evidence_tier == EvidenceTier::BoundedProof)
    {
        return Err("miri Stacked Borrows UB did not block at BoundedProof tier".to_owned());
    }
    let mut non_leaf = ub;
    non_leaf.crate_name = "srx-kernel".to_owned();
    if !matches!(
        evaluate_miri_boundary(&non_leaf),
        Err(VerifyError::InvalidInput(_))
    ) {
        return Err("miri non-leaf crate was not rejected".to_owned());
    }
    let clean_audit = audit_unsafe_leaf_safety_comments(
        "srx-proto-sys",
        &[("src/lib.rs", "// SAFETY: valid pointer.\nunsafe { }\n")],
    );
    if !clean_audit.findings.is_empty() || clean_audit.unsafe_sites_checked != 1 {
        return Err("miri safety audit clean sample failed".to_owned());
    }
    let bad_audit =
        audit_unsafe_leaf_safety_comments("srx-proto-sys", &[("src/lib.rs", "unsafe { }\n")]);
    if bad_audit.findings.len() != 1 {
        return Err("miri safety audit missing comment did not fail".to_owned());
    }
    let tb = extract_tree_borrows_advisories("info\nerror: Undefined Behavior: Tree Borrows\n");
    if tb.len() != 1 {
        return Err("miri tree borrows extractor failed".to_owned());
    }
    Ok(())
}

struct SelfTestMlDsa(bool);

impl MlDsa65Verifier for SelfTestMlDsa {
    fn verify_mldsa65(
        &self,
        _vk: &[u8; MLDSA65_VK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA65_SIG_BYTES],
    ) -> bool {
        self.0
    }
}

fn run_pqc_self_test_stub(
    manifest: &mut HybridReleaseManifest,
    signer_key: &HybridSignerKey,
    sk: &SigningKey,
    trust_root: &TrustRoot,
    replay: &mut NonceReplayStore,
) -> Result<(), String> {
    let canonical =
        canonical_manifest_signing_bytes(manifest).map_err(|e| format!("pqc canonical: {e}"))?;
    let m_prime = composite_mldsa65_ed25519_prehash(manifest.context.as_bytes(), &canonical)
        .map_err(|e| format!("pqc prehash: {e}"))?;
    manifest.ed25519_sig_b64 = encode_base64(&sk.sign(&m_prime).to_bytes());
    verify_hybrid_release_manifest(
        manifest,
        signer_key,
        "0.0.1",
        500,
        trust_root,
        1,
        false,
        &SelfTestMlDsa(true),
        None,
        replay,
    )
    .map_err(|e| format!("pqc valid manifest rejected: {e}"))?;

    let mut downgraded = manifest.clone();
    downgraded.min_envelope_version = 1;
    downgraded.nonce = "pqc-self-test-2".to_owned();
    if !matches!(
        verify_hybrid_release_manifest(
            &downgraded,
            signer_key,
            "0.0.1",
            500,
            trust_root,
            1,
            false,
            &SelfTestMlDsa(true),
            None,
            replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ) {
        return Err("pqc G17.5 downgrade check did not fail closed".to_owned());
    }
    Ok(())
}

fn run_pqc_self_test() -> Result<bool, String> {
    let sk = SigningKey::from_bytes(&[17u8; 32]);
    let ed_vk = sk.verifying_key().to_bytes();
    let trust_root = TrustRoot {
        version: 1,
        not_before_ns: 0,
        expires_ns: 1_000,
        quorum_m: 1,
        signers: vec![TrustRootSigner {
            key_id: "pqc-k1".to_owned(),
            principal_nfc: "release-bot".to_owned(),
            public_key_bytes: ed_vk.to_vec(),
        }],
        revoked_key_ids: BTreeSet::new(),
    };
    let mut manifest = HybridReleaseManifest {
        schema_version: PQC_RELEASE_MANIFEST_SCHEMA_V1.to_owned(),
        release_version: "0.0.1".to_owned(),
        composite_oid: OID_MLDSA65_ED25519_SHA512.to_owned(),
        composite_label: COMPSIG_MLDSA65_ED25519_LABEL.to_owned(),
        min_envelope_version: 2,
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        nonce: "pqc-self-test-1".to_owned(),
        context: "srx-release".to_owned(),
        key_id: "pqc-k1".to_owned(),
        artifacts: vec![HybridManifestArtifact {
            rel_path: "bin/srx".to_owned(),
            sha256: [5u8; 32],
            sha384: Sha384Digest([6u8; 48]),
            size_bytes: 1_024,
        }],
        ed25519_sig_b64: String::new(),
        mldsa65_sig_b64: encode_base64(&[0x42u8; MLDSA65_SIG_BYTES]),
        slh_dsa: None,
    };
    let mut signer_key = HybridSignerKey {
        key_id: "pqc-k1".to_owned(),
        ed25519_vk: ed_vk,
        mldsa65_vk: vec![0x24u8; MLDSA65_VK_BYTES],
        slh_dsa_vk: None,
    };
    let mut replay = NonceReplayStore::new(16);

    #[cfg(feature = "pqc-archive")]
    let live_archive = if srx_sandbox_sys::pqc::is_pqc_archive_linked() {
        let abi_ver = srx_sandbox_sys::pqc::pqc_abi_version()
            .map_err(|e| format!("pqc live self-test abi_version: {e}"))?;
        if abi_ver != srx_sandbox_sys::pqc::PQC_ABI_VERSION {
            return Err(format!(
                "pqc live self-test unexpected abi_version {abi_ver} (expected {})",
                srx_sandbox_sys::pqc::PQC_ABI_VERSION
            ));
        }
        let seed32 = [0x29u8; srx_sandbox_sys::pqc::PQC_MLDSA65_KEYGEN_SEED_BYTES];
        let rand32 = [0x37u8; srx_sandbox_sys::pqc::PQC_MLDSA65_SIGN_RAND_BYTES];
        let (mldsa_vk, mldsa_sk) = srx_sandbox_sys::pqc::mldsa65_keypair(&seed32)
            .map_err(|e| format!("pqc live self-test keypair: {e}"))?;
        signer_key.mldsa65_vk = mldsa_vk;

        let sign_live = |m: &mut HybridReleaseManifest| -> Result<Vec<u8>, String> {
            let canonical =
                canonical_manifest_signing_bytes(m).map_err(|e| format!("pqc canonical: {e}"))?;
            let m_prime = composite_mldsa65_ed25519_prehash(m.context.as_bytes(), &canonical)
                .map_err(|e| format!("pqc prehash: {e}"))?;
            let mldsa_sig = srx_sandbox_sys::pqc::mldsa65_sign(
                &mldsa_sk,
                &m_prime,
                m.context.as_bytes(),
                &rand32,
            )
            .map_err(|e| format!("pqc live self-test sign: {e}"))?;
            m.ed25519_sig_b64 = encode_base64(&sk.sign(&m_prime).to_bytes());
            m.mldsa65_sig_b64 = encode_base64(&mldsa_sig);
            Ok(mldsa_sig)
        };

        let _ = sign_live(&mut manifest)?;
        verify_hybrid_release_manifest(
            &manifest,
            &signer_key,
            "0.0.1",
            500,
            &trust_root,
            1,
            false,
            &srx_verify::ArchiveMlDsa65Verifier,
            None,
            &mut replay,
        )
        .map_err(|e| format!("pqc live valid manifest rejected: {e}"))?;

        let mut tampered = manifest.clone();
        tampered.nonce = "pqc-self-test-tamper".to_owned();
        let mut bad_mldsa = sign_live(&mut tampered)?;
        bad_mldsa[0] ^= 0x01;
        tampered.mldsa65_sig_b64 = encode_base64(&bad_mldsa);
        if !matches!(
            verify_hybrid_release_manifest(
                &tampered,
                &signer_key,
                "0.0.1",
                500,
                &trust_root,
                1,
                false,
                &srx_verify::ArchiveMlDsa65Verifier,
                None,
                &mut replay,
            ),
            Err(SupplyChainError::SignatureInvalid(_))
        ) {
            return Err("pqc live ML-DSA-65 tamper check did not fail closed".to_owned());
        }

        let mut downgraded = manifest;
        downgraded.min_envelope_version = 1;
        downgraded.nonce = "pqc-self-test-2".to_owned();
        let _ = sign_live(&mut downgraded)?;
        if !matches!(
            verify_hybrid_release_manifest(
                &downgraded,
                &signer_key,
                "0.0.1",
                500,
                &trust_root,
                1,
                false,
                &srx_verify::ArchiveMlDsa65Verifier,
                None,
                &mut replay,
            ),
            Err(SupplyChainError::SignatureInvalid(_))
        ) {
            return Err("pqc G17.5 live downgrade check did not fail closed".to_owned());
        }
        true
    } else {
        run_pqc_self_test_stub(&mut manifest, &signer_key, &sk, &trust_root, &mut replay)?;
        false
    };

    #[cfg(not(feature = "pqc-archive"))]
    let live_archive = {
        let _ = &mut signer_key;
        run_pqc_self_test_stub(&mut manifest, &signer_key, &sk, &trust_root, &mut replay)?;
        false
    };

    let oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [10u8; 32],
    };
    let ct = evaluate_pqc_constant_time(&PqcConstantTimeSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 10,
        target_arch: "aarch64".to_owned(),
        ctgrind_secret_branches: 0,
        binsec_secret_branches: 0,
        dudect_traces: 1_000_000,
        dudect_abs_t_milli: 1_200,
        dwt_cyccnt_parity_ok: true,
        recorded_ns: 1,
    })
    .map_err(|e| format!("pqc g17.2: {e}"))?;
    if ct.disposition != Disposition::ShipEligible {
        return Err("pqc g17.2 clean sample did not pass".to_owned());
    }

    let waiver = evaluate_rp2350_pqc_budget(&Rp2350BudgetSample {
        change_id: ChangeId([2u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 10,
        isa: Rp2350Isa::Hazard3Rv32imac,
        role: Rp2350PqcRole::FullSigner,
        crypto_arena_sram_bytes: 16 * 1024,
        flash_bytes: 48 * 1024,
        slh_dsa_sign_symbol_count: 0,
        trng_fault_fail_closed: true,
        soak_secs: 3_600,
        isolation_locks_active: true,
        rv32imac_ct_kernel_verified: false,
        latency_ms: 20,
        energy_mj: 5,
        recorded_ns: 2,
    })
    .map_err(|e| format!("pqc g17.4: {e}"))?;
    if waiver.disposition != Disposition::Block {
        return Err("pqc g17.4 RV32IMAC waiver did not block".to_owned());
    }
    Ok(live_archive)
}

fn run_formal_self_test() -> Result<(), String> {
    let oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [11u8; 32],
    };
    let pbt_ok = evaluate_replay_token_run(&ReplayTokenRunSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 5,
        harness_id: "sse-turmoil".to_owned(),
        seed_hex: "deadbeef".to_owned(),
        failure_detected: true,
        replay_token: Some("tpbt1_abc-123".to_owned()),
        replay_reproduced_identically: true,
        fault_summary: "dropped chunk".to_owned(),
        recorded_ns: 1,
    })
    .map_err(|e| format!("formal pbt ok: {e}"))?;
    if pbt_ok.disposition != Disposition::Block
        || pbt_ok.envelope.status != VerificationStatus::CounterexampleFound
    {
        return Err("formal V-TEST-09 valid tpbt1_ check failed".to_owned());
    }
    let pbt_bad = evaluate_replay_token_run(&ReplayTokenRunSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 5,
        harness_id: "sse-turmoil".to_owned(),
        seed_hex: "deadbeef".to_owned(),
        failure_detected: true,
        replay_token: Some("bad_token".to_owned()),
        replay_reproduced_identically: true,
        fault_summary: "bad token".to_owned(),
        recorded_ns: 2,
    })
    .map_err(|e| format!("formal pbt bad: {e}"))?;
    if !matches!(
        pbt_bad.envelope.status,
        VerificationStatus::Unknown {
            reason: UnknownReason::InternalError
        }
    ) {
        return Err("formal V-TEST-09 invalid token check failed".to_owned());
    }

    let smt = evaluate_smt_policy_proof(&SmtPolicyProofSample {
        change_id: ChangeId([2u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 15,
        solver: SmtSolverKind::Cvc5,
        solver_version: "1.3.1".to_owned(),
        rlimit: 50_000,
        policy_id: "cedar-core".to_owned(),
        policy_critical_cedar: true,
        outcome: SmtOutcome::RlimitExceeded,
        recorded_ns: 3,
    })
    .map_err(|e| format!("formal smt: {e}"))?;
    if smt.disposition != Disposition::Block
        || smt.envelope.status
            != (VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            })
    {
        return Err("formal V-TEST-11 rlimit fail-closed check failed".to_owned());
    }

    let verus = evaluate_verus_proof(&VerusProofSample {
        change_id: ChangeId([3u8; 16]),
        tree_oid: oid,
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 40,
        verus_version: "0.2026.12".to_owned(),
        rlimit: 20,
        verified_items: 0,
        failed_items: 0,
        target_path: "crates/srx-proto/src/lib.rs".to_owned(),
        outcome: VerusOutcome::RlimitExceeded,
        recorded_ns: 4,
    })
    .map_err(|e| format!("formal verus: {e}"))?;
    if verus.disposition != Disposition::Hold
        || verus.envelope.status
            != (VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            })
    {
        return Err("formal V-TEST-13 rlimit hold check failed".to_owned());
    }
    Ok(())
}

fn run_cli_sbom(args: &[String]) -> Result<ExitCode, String> {
    const MAX_SYMBOL_FILE_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_METADATA_FILE_BYTES: u64 = 32 * 1024 * 1024;
    let mut spdx_specs: Vec<(String, String)> = Vec::new();
    let mut symbols_path: Option<PathBuf> = None;
    let mut metadata_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut app_version: Option<String> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--spdx" => {
                let raw = next_flag(args, &mut i, "--spdx")?;
                let Some((name, expr)) = raw.split_once('=') else {
                    return Err(format!("--spdx expects <name>=<expr>, got '{raw}'"));
                };
                if name.trim().is_empty() || expr.trim().is_empty() {
                    return Err(format!(
                        "--spdx name and expression must be non-empty: '{raw}'"
                    ));
                }
                if spdx_specs.len() >= MAX_CLI_SPDX {
                    return Err(format!("--spdx count exceeds maximum of {MAX_CLI_SPDX}"));
                }
                spdx_specs.push((name.trim().to_owned(), expr.trim().to_owned()));
            }
            "--symbols" => set_once(
                &mut symbols_path,
                PathBuf::from(next_flag(args, &mut i, "--symbols")?),
                "--symbols",
            )?,
            "--metadata" => set_once(
                &mut metadata_path,
                PathBuf::from(next_flag(args, &mut i, "--metadata")?),
                "--metadata",
            )?,
            "--out" => set_once(
                &mut out_path,
                PathBuf::from(next_flag(args, &mut i, "--out")?),
                "--out",
            )?,
            "--version" => set_once(
                &mut app_version,
                next_flag(args, &mut i, "--version")?.to_owned(),
                "--version",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown sbom flag '{other}'")),
        }
        i += 1;
    }

    if let Some(meta_file) = metadata_path.as_deref() {
        let out_file =
            out_path.ok_or_else(|| "sbom --metadata requires --out <sbom.cdx.json>".to_owned())?;
        let ver = app_version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        let meta_bytes = read_capped_file(
            meta_file,
            MAX_METADATA_FILE_BYTES,
            &meta_file.to_string_lossy(),
        )?;
        let components = parse_cargo_metadata_components(&meta_bytes)
            .map_err(|e| format!("parse cargo metadata failed: {e}"))?;
        let sbom_json = generate_workspace_cyclonedx_16_sbom_json("sharbh", &ver, &components)
            .map_err(|e| format!("workspace CycloneDX 1.6 generation failed: {e}"))?;
        let digest = sha256_hex(sbom_json.as_bytes());
        write_confined_atomic_file(&out_file, sbom_json.as_bytes(), "sbom")?;
        if as_json {
            let payload = serde_json::json!({
                "ok": true,
                "components": components.len(),
                "version": ver,
                "out": out_file.to_string_lossy(),
                "sha256": digest,
            });
            println!("{payload}");
        } else {
            println!(
                "srx-verify sbom OK: components={} version={ver} out={} sha256={digest}",
                components.len(),
                out_file.display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if spdx_specs.is_empty() && symbols_path.is_none() {
        return Err(
            "sbom requires --metadata <path> --out <path>, --spdx <name>=<expr>, or --symbols <path>"
                .to_owned(),
        );
    }

    let mut violations: Vec<String> = Vec::new();
    for (name, expr) in &spdx_specs {
        if let Err(err) = audit_spdx_expression(name, expr) {
            violations.push(err.to_string());
        }
    }

    let mut symbols_checked = 0usize;
    if let Some(path) = symbols_path.as_deref() {
        let label = path.to_string_lossy();
        let bytes = read_capped_file(path, MAX_SYMBOL_FILE_BYTES, &label)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| format!("symbols file '{label}' is not valid UTF-8: {e}"))?;
        symbols_checked = text.lines().filter(|l| !l.trim().is_empty()).count();
        match audit_symbol_table(text) {
            Ok(report) => {
                symbols_checked = report.scanned_lines;
            }
            Err(err) => violations.push(err.to_string()),
        }
    }

    let ok = violations.is_empty();
    if as_json {
        let payload = serde_json::json!({
            "ok": ok,
            "spdx_checked": spdx_specs.len(),
            "symbols_checked": symbols_checked,
            "violations": violations,
        });
        println!("{payload}");
    } else if ok {
        println!(
            "srx-verify sbom OK: spdx_checked={} symbols_checked={symbols_checked}",
            spdx_specs.len()
        );
    } else {
        println!(
            "srx-verify sbom FAIL: spdx_checked={} symbols_checked={symbols_checked} violations={}",
            spdx_specs.len(),
            violations.join("; ")
        );
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_cli_cedar_proof(args: &[String]) -> Result<ExitCode, String> {
    let mut cvc5_path: Option<PathBuf> = None;
    let mut cvc5_sha256: Option<String> = None;
    let mut timeout_ms_arg: Option<u64> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut emit_smt2_path: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cvc5" => set_once(
                &mut cvc5_path,
                PathBuf::from(next_flag(args, &mut i, "--cvc5")?),
                "--cvc5",
            )?,
            "--cvc5-sha256" => set_once(
                &mut cvc5_sha256,
                next_flag(args, &mut i, "--cvc5-sha256")?.to_owned(),
                "--cvc5-sha256",
            )?,
            "--timeout-ms" => {
                let raw = next_flag(args, &mut i, "--timeout-ms")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-ms value: {raw}"))?;
                set_once(&mut timeout_ms_arg, parsed, "--timeout-ms")?;
            }
            "--policy" => set_once(
                &mut policy_path,
                PathBuf::from(next_flag(args, &mut i, "--policy")?),
                "--policy",
            )?,
            "--emit-smt2" => set_once(
                &mut emit_smt2_path,
                PathBuf::from(next_flag(args, &mut i, "--emit-smt2")?),
                "--emit-smt2",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown cedar-proof option: {other}")),
        }
        i += 1;
    }
    let timeout_ms = timeout_ms_arg.unwrap_or(DEFAULT_CVC5_TIMEOUT_MS);

    let pin = match (cvc5_path, cvc5_sha256) {
        (None, None) => None,
        (Some(binary_path), Some(expected_sha256_hex)) => Some(Cvc5BinaryPin {
            binary_path,
            expected_sha256_hex,
        }),
        _ => {
            return Err("specify both --cvc5 <path> and --cvc5-sha256 <hex> together".to_owned());
        }
    };

    let policy_src = match policy_path {
        Some(ref p) => {
            let bytes = read_capped_file(p, MAX_CLI_FILE_BYTES, "policy")?;
            String::from_utf8(bytes).map_err(|_| "policy file must be valid UTF-8".to_owned())?
        }
        None => CEDAR_BASELINE_POLICIES_SRC.to_owned(),
    };

    if let Some(ref out_path) = emit_smt2_path {
        let artifact = emit_cedar_invariants_smt2(&policy_src).map_err(|e| e.to_string())?;
        write_confined_atomic_file(out_path, artifact.script.as_bytes(), "--emit-smt2")?;
    }

    let (eval_utc, now_ns) = now_utc_and_ns();
    let cfg = Cvc5RunnerConfig {
        pin,
        timeout_ms,
        extra_args: vec!["--lang".to_owned(), "smt2".to_owned()],
    };
    let outcome = run_cvc5_formal_proof(
        &cfg,
        &policy_src,
        ChangeId([0u8; 16]),
        Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        },
        Sha384Digest([0u8; 48]),
        &eval_utc,
        now_ns,
    )
    .map_err(|e| e.to_string())?;

    if as_json {
        let json = serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?;
        println!("{json}");
    } else {
        println!(
            "srx-verify cedar-proof: disposition={:?} status={:?} obligations={}/{} witnesses={} solver_used={}",
            outcome.report.disposition,
            outcome.report.envelope.status,
            outcome.obligations_unsat,
            outcome.obligations_checked,
            outcome.witness_checks_passed,
            outcome.solver_used,
        );
    }

    if outcome.report.disposition == Disposition::ShipEligible {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn run_cli_cache(args: &[String]) -> Result<ExitCode, String> {
    let mut db_path: Option<PathBuf> = None;
    let mut do_clear = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => set_once(
                &mut db_path,
                PathBuf::from(next_flag(args, &mut i, "--db")?),
                "--db",
            )?,
            "--clear" => do_clear = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown cache option: {other}")),
        }
        i += 1;
    }

    let db = db_path.ok_or_else(|| "missing required --db <path>".to_owned())?;
    if do_clear {
        srx_sys::open_regular_read_nofollow(&db)
            .map(|_| ())
            .map_err(|e| e.to_string())?;
        let cache = SqliteVerifyCache::open(&db).map_err(|e| e.to_string())?;
        let cleared = cache.clear().map_err(|e| e.to_string())?;
        if as_json {
            println!(
                "{}",
                serde_json::json!({ "cleared": cleared, "entries": 0 })
            );
        } else {
            println!("srx-verify cache: cleared={cleared} entries=0");
        }
    } else {
        let cache = SqliteVerifyCache::open_read_only(&db).map_err(|e| e.to_string())?;
        let stats = cache.stats().map_err(|e| e.to_string())?;
        if as_json {
            let payload = serde_json::json!({
                "entries": stats.entries,
                "capacity": stats.capacity,
                "oldest_created_ns": stats.oldest_created_ns,
                "newest_hit_ns": stats.newest_hit_ns,
            });
            println!("{payload}");
        } else {
            println!(
                "srx-verify cache: entries={} capacity={}",
                stats.entries, stats.capacity
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_cedar_smt_self_test() -> Result<(), String> {
    let art1 = emit_cedar_invariants_smt2(CEDAR_BASELINE_POLICIES_SRC)
        .map_err(|e| format!("cedar_smt emit 1: {e}"))?;
    let art2 = emit_cedar_invariants_smt2(CEDAR_BASELINE_POLICIES_SRC)
        .map_err(|e| format!("cedar_smt emit 2: {e}"))?;
    if art1.smt2_sha256 != art2.smt2_sha256 || !art1.missing_invariants.is_empty() {
        return Err("cedar_smt emission is non-deterministic or incomplete".to_owned());
    }
    let engine = CedarPolicyEngine::new([0u8; 32]).map_err(|e| format!("cedar engine: {e}"))?;
    let witnesses =
        run_cedar_invariant_witness_checks(&engine).map_err(|e| format!("cedar witnesses: {e}"))?;
    let expected_witnesses = srx_verify::BASELINE_FORBID_INVARIANT_IDS.len() + 2;
    if witnesses != expected_witnesses {
        return Err(format!(
            "expected {expected_witnesses} cedar witnesses, got {witnesses}"
        ));
    }
    let outcome = run_cvc5_formal_proof(
        &Cvc5RunnerConfig::default(),
        CEDAR_BASELINE_POLICIES_SRC,
        ChangeId([0u8; 16]),
        Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        },
        Sha384Digest([0u8; 48]),
        "2026-12-21T00:00:00Z",
        1,
    )
    .map_err(|e| format!("cedar_smt hold: {e}"))?;
    if outcome.report.disposition != Disposition::Hold
        || outcome.report.envelope.status
            != (VerificationStatus::Unknown {
                reason: UnknownReason::AvailabilityHold,
            })
    {
        return Err("cedar_smt missing cvc5 did not fail closed to AvailabilityHold".to_owned());
    }
    Ok(())
}

fn run_self_test() -> Result<String, String> {
    let backend = SteLintBackend::new(SteGlossary::default());
    let liveness = backend.run_liveness().map_err(|e| e.to_string())?;
    if !liveness.clean_twin_passed || !liveness.planted_positive_caught {
        return Err("srx-lint two-halves liveness self-test failed".to_owned());
    }

    let ceiling = DiffScopeCeiling {
        max_files: 5,
        max_changed_lines: 100,
        forbidden_globs: vec!["**/*.env".to_owned()],
        protected_paths: vec![".git/config".to_owned()],
    };
    let verdict = evaluate_diff_scope(&ceiling, &["src/lib.rs".to_owned()], 12, 0);
    if verdict.disposition != Disposition::ShipEligible {
        return Err("diff scope self-test failed".to_owned());
    }

    let gate = AssertionBalanceGate {
        rule_pack_sha256: [0u8; 32],
        blocked_patterns: vec!["assert!(true)".to_owned()],
        enforce_per_file_floor: true,
    };
    let (_, disp, findings) = evaluate_assertion_balance(
        &gate,
        &[FileAssertionDelta {
            rel_path: "tests/sample.rs".to_owned(),
            before_assertions: 4,
            after_assertions: 4,
            blocked_hits: Vec::new(),
        }],
    );
    if disp != Disposition::ShipEligible || !findings.is_empty() {
        return Err("assertion balance self-test failed".to_owned());
    }

    run_dsse_self_test()?;
    run_appsec_self_test()?;
    run_sbom_self_test()?;
    run_lanes_self_test()?;
    run_benchmarks_self_test()?;
    run_miri_self_test()?;
    let live_pqc_archive = run_pqc_self_test()?;
    run_formal_self_test()?;
    run_cedar_smt_self_test()?;
    run_lane2_self_test()?;
    let base = "srx-verify self-test OK: liveness=pass diff_scope=pass assertion_balance=pass dsse_intoto=pass appsec=pass sbom_symbols=pass lanes=pass benchmarks=pass miri=pass pqc_manifest=pass formal=pass cedar_smt=pass lane2=pass";
    if live_pqc_archive {
        Ok(format!("{base} pqc_archive=live"))
    } else {
        Ok(base.to_owned())
    }
}

fn run_lane2_self_test() -> Result<(), String> {
    let req = VerifyRequest {
        change_id: ChangeId([0x41; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x42; 32],
        },
        lane: VerifyLane::Lane2,
        worktree_root: ".".to_owned(),
        changed_paths: vec!["src/guard.rs".to_owned()],
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        timeout_ms: 5_000,
        rlimit: None,
    };
    let killed = parse_cargo_mutants_outcomes(
        r#"{"outcomes":[{"summary":"CaughtMutant","scenario":"src/guard.rs:L1:eq_to_ne"}]}"#,
        req.change_id,
        req.tree_oid,
        100,
    )
    .map_err(|e| format!("mutation killed parse failed: {e}"))?;
    let killed_rep =
        evaluate_mutation_report_envelope(&killed, Sha384Digest([0x43; 48]), &req.eval_utc)
            .map_err(|e| format!("mutation killed envelope failed: {e}"))?;
    if killed_rep.disposition != Disposition::ShipEligible {
        return Err("expected ShipEligible for killed mutants".to_owned());
    }
    let survived = parse_cargo_mutants_outcomes(
        r#"{"outcomes":[{"summary":"MissedMutant","scenario":"src/guard.rs:L1:eq_to_ne"}]}"#,
        req.change_id,
        req.tree_oid,
        101,
    )
    .map_err(|e| format!("mutation survived parse failed: {e}"))?;
    let survived_rep =
        evaluate_mutation_report_envelope(&survived, Sha384Digest([0x43; 48]), &req.eval_utc)
            .map_err(|e| format!("mutation survived envelope failed: {e}"))?;
    if survived_rep.disposition != Disposition::Hold
        || survived_rep.assurance_rank != AssuranceRank::UnverifiedCandidate
    {
        return Err("expected Hold/UnverifiedCandidate for surviving mutant".to_owned());
    }
    let lean_ok = evaluate_lean4_proof_report(
        req.change_id,
        req.tree_oid,
        Sha384Digest([0x44; 48]),
        "Proof.lean",
        "theorem ok (a : Nat) : a = a := rfl\n",
        &req.eval_utc,
        10,
    )
    .map_err(|e| format!("lean4 clean failed: {e}"))?;
    if lean_ok.disposition != Disposition::ShipEligible {
        return Err("expected clean Lean 4 theorem to pass".to_owned());
    }
    let lean_bad = evaluate_lean4_proof_report(
        req.change_id,
        req.tree_oid,
        Sha384Digest([0x44; 48]),
        "Bad.lean",
        "theorem bad (a : Nat) : a = a := by sorry\n",
        &req.eval_utc,
        11,
    )
    .map_err(|e| format!("lean4 sorry failed: {e}"))?;
    if lean_bad.disposition != Disposition::Block {
        return Err("expected Lean 4 sorry to be blocked".to_owned());
    }
    Ok(())
}

fn parse_hex_exact<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], String> {
    let cleaned: String = raw.chars().filter(|c| *c != '-').collect();
    if cleaned.len() != N * 2 {
        return Err(format!(
            "{label} must be {} hex chars (got {})",
            N * 2,
            cleaned.len()
        ));
    }
    let mut out = [0u8; N];
    let bytes = cleaned.as_bytes();
    for i in 0..N {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex char in {label}"))?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex char in {label}"))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn parse_cargo_mutants_outcomes(
    raw: &str,
    change_id: ChangeId,
    tree_oid: Oid,
    recorded_ns: i64,
) -> Result<MutationReport, String> {
    let doc: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid cargo-mutants JSON: {e}"))?;
    let outcomes = doc
        .get("outcomes")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "cargo-mutants JSON missing 'outcomes' array".to_owned())?;
    let mut total_mutants = 0u32;
    let mut killed_mutants = 0u32;
    let mut survived_mutants = 0u32;
    let mut survived_ids = Vec::new();
    for (idx, item) in outcomes.iter().enumerate() {
        let summary = item
            .get("summary")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let scenario = item
            .get("scenario")
            .map(|v| {
                if let Some(s) = v.as_str() {
                    s.to_owned()
                } else {
                    v.to_string()
                }
            })
            .unwrap_or_else(|| format!("mutant-{idx}"));
        match summary.as_str() {
            "caughtmutant" | "caught" => {
                total_mutants = total_mutants.saturating_add(1);
                killed_mutants = killed_mutants.saturating_add(1);
            }
            "missedmutant" | "missed" => {
                total_mutants = total_mutants.saturating_add(1);
                survived_mutants = survived_mutants.saturating_add(1);
                survived_ids.push(scenario);
            }
            "timeout" => {
                total_mutants = total_mutants.saturating_add(1);
                survived_mutants = survived_mutants.saturating_add(1);
                survived_ids.push(format!("timeout:{scenario}"));
            }
            "unviable" => {}
            _ => {}
        }
    }
    let assurance_rank = if survived_mutants >= 1 {
        AssuranceRank::UnverifiedCandidate
    } else if total_mutants == 0 {
        AssuranceRank::CoverageGap
    } else {
        AssuranceRank::ScopedExecutedClean
    };
    Ok(MutationReport {
        change_id,
        tree_oid,
        total_mutants,
        killed_mutants,
        survived_mutants,
        survived_ids,
        assurance_rank,
        recorded_ns,
    })
}

fn run_cli_lane2(args: &[String]) -> Result<ExitCode, String> {
    let mut lean4_path: Option<PathBuf> = None;
    let mut verus_path: Option<PathBuf> = None;
    let mut mutation_path: Option<PathBuf> = None;
    let mut cargo_mutants_path: Option<PathBuf> = None;
    let mut change_id_raw: Option<String> = None;
    let mut tree_oid_raw: Option<String> = None;
    let mut eval_utc: Option<String> = None;
    let mut cache_db: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--lean4" => set_once(
                &mut lean4_path,
                PathBuf::from(next_flag(args, &mut i, "--lean4")?),
                "--lean4",
            )?,
            "--verus-json" => set_once(
                &mut verus_path,
                PathBuf::from(next_flag(args, &mut i, "--verus-json")?),
                "--verus-json",
            )?,
            "--mutation-json" => set_once(
                &mut mutation_path,
                PathBuf::from(next_flag(args, &mut i, "--mutation-json")?),
                "--mutation-json",
            )?,
            "--cargo-mutants-json" => set_once(
                &mut cargo_mutants_path,
                PathBuf::from(next_flag(args, &mut i, "--cargo-mutants-json")?),
                "--cargo-mutants-json",
            )?,
            "--change-id" => set_once(
                &mut change_id_raw,
                next_flag(args, &mut i, "--change-id")?.to_owned(),
                "--change-id",
            )?,
            "--tree-oid" => set_once(
                &mut tree_oid_raw,
                next_flag(args, &mut i, "--tree-oid")?.to_owned(),
                "--tree-oid",
            )?,
            "--eval-utc" => set_once(
                &mut eval_utc,
                next_flag(args, &mut i, "--eval-utc")?.to_owned(),
                "--eval-utc",
            )?,
            "--cache-db" => set_once(
                &mut cache_db,
                PathBuf::from(next_flag(args, &mut i, "--cache-db")?),
                "--cache-db",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown lane2 flag: {other}")),
        }
        i += 1;
    }

    let mode_count = usize::from(lean4_path.is_some())
        + usize::from(verus_path.is_some())
        + usize::from(mutation_path.is_some())
        + usize::from(cargo_mutants_path.is_some());
    if mode_count != 1 {
        return Err(
            "lane2 requires exactly one of --lean4, --verus-json, --mutation-json, or --cargo-mutants-json"
                .to_owned(),
        );
    }

    let (_, recorded_ns) = now_utc_and_ns();
    let utc = eval_utc.unwrap_or_else(|| "2026-01-01T00:00:00Z".to_owned());
    let report = if let Some(path) = lean4_path {
        let src = read_regular_text_bounded(&path, "lean4", MAX_CLI_FILE_BYTES)?;
        let rel = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("proof.lean");
        evaluate_lean4_proof_report(
            ChangeId([0u8; 16]),
            Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [0u8; 32],
            },
            Sha384Digest([0u8; 48]),
            rel,
            &src,
            &utc,
            recorded_ns,
        )
        .map_err(|e| format!("lean4 evaluation failed: {e}"))?
    } else if let Some(path) = verus_path {
        let raw = read_regular_text_bounded(&path, "verus-json", MAX_CLI_FILE_BYTES)?;
        let sample: VerusProofSample = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid VerusProofSample JSON: {e}"))?;
        evaluate_verus_proof(&sample).map_err(|e| format!("verus evaluation failed: {e}"))?
    } else if let Some(path) = mutation_path {
        let raw = read_regular_text_bounded(&path, "mutation-json", MAX_CLI_FILE_BYTES)?;
        let mut_report: MutationReport =
            serde_json::from_str(&raw).map_err(|e| format!("invalid MutationReport JSON: {e}"))?;
        evaluate_mutation_report_envelope(&mut_report, mutation_tree_digest(&mut_report), &utc)
            .map_err(|e| format!("mutation evaluation failed: {e}"))?
    } else if let Some(path) = cargo_mutants_path {
        let cid_hex =
            change_id_raw.ok_or_else(|| "--cargo-mutants-json requires --change-id".to_owned())?;
        let oid_hex =
            tree_oid_raw.ok_or_else(|| "--cargo-mutants-json requires --tree-oid".to_owned())?;
        let change_id = ChangeId(parse_hex_exact::<16>(&cid_hex, "--change-id")?);
        let tree_oid = Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: parse_hex_exact::<32>(&oid_hex, "--tree-oid")?,
        };
        let raw =
            read_regular_text_bounded(&path, "cargo-mutants-json", MAX_CARGO_MUTANTS_JSON_BYTES)?;
        let mut_report = parse_cargo_mutants_outcomes(&raw, change_id, tree_oid, recorded_ns)?;
        evaluate_mutation_report_envelope(&mut_report, mutation_tree_digest(&mut_report), &utc)
            .map_err(|e| format!("cargo-mutants evaluation failed: {e}"))?
    } else {
        return Err("missing lane2 mode".to_owned());
    };

    if let Some(db_path) = cache_db {
        let cache =
            SqliteVerifyCache::open(&db_path).map_err(|e| format!("cannot open cache DB: {e}"))?;
        let _ = cache
            .insert(&report, recorded_ns)
            .map_err(|e| format!("cannot insert cache report: {e}"))?;
    }
    if json_out {
        let encoded =
            serde_json::to_string(&report).map_err(|e| format!("serialize lane2 report: {e}"))?;
        println!("{encoded}");
    } else {
        println!(
            "srx-verify lane2: verifier={} verdict={:?} disposition={:?} findings={}",
            report.envelope.verifier_id,
            report.envelope.verdict,
            report.disposition,
            report.findings.len()
        );
    }
    let ok =
        report.disposition == Disposition::ShipEligible && report.envelope.verdict == Verdict::Pass;
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn resolve_quick_check_program(name: &str) -> Result<String, String> {
    let candidate = PathBuf::from(name);
    if candidate.is_absolute() {
        return Ok(candidate.to_string_lossy().into_owned());
    }
    if name.contains('/') || name.contains('\\') {
        return Err("quick-check program path is not absolute".to_owned());
    }
    let path = env::var_os("PATH").unwrap_or_default();
    for dir in env::split_paths(&path) {
        let joined = dir.join(name);
        if joined.is_file() {
            return Ok(joined.to_string_lossy().into_owned());
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Ok(exe.to_string_lossy().into_owned());
            }
        }
    }
    Err(format!("quick-check program '{name}' is missing from PATH"))
}

fn push_existing_dir(out: &mut Vec<String>, path: PathBuf) {
    if path.is_dir()
        && let Ok(canon) = fs::canonicalize(&path)
    {
        let text = canon.to_string_lossy().into_owned();
        if !out.iter().any(|seen| seen == &text) {
            out.push(text);
        }
    }
}

/// Adds the parts of a Cargo home that a build reads. Omits the `credentials.toml` file.
fn push_cargo_home(out: &mut Vec<String>, home: &Path) {
    for dir in ["bin", "registry", "git"] {
        push_existing_dir(out, home.join(dir));
    }
    for file in ["config.toml", "config"] {
        if let Ok(canon) = fs::canonicalize(home.join(file))
            && canon.is_file()
        {
            let text = canon.to_string_lossy().into_owned();
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
}

fn quick_check_clean_env(workspace: &Path) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "CARGO_TARGET_DIR",
    ] {
        if let Ok(val) = env::var(key)
            && !val.is_empty()
        {
            env_map.insert(key.to_owned(), val);
        }
    }
    env_map.insert("CARGO_NET_OFFLINE".to_owned(), "true".to_owned());
    env_map.insert("PWD".to_owned(), workspace.to_string_lossy().into_owned());
    env_map
}

/// Upper bound on bytes kept from each quick-check output pipe. The reader
/// keeps only the last `cap` bytes and drains the rest, so memory stays bounded
/// and the child never blocks on a full pipe.
const QUICK_CHECK_CAPTURE_CAP_BYTES: usize = 64 * 1024;
/// Maximum byte length of the short failure reason shown to the operator.
const QUICK_CHECK_REASON_MAX_BYTES: usize = 512;
/// Number of non-empty output lines kept in the failure reason.
const QUICK_CHECK_REASON_LINES: usize = 8;

/// Result of one confined quick-check run that reached an exit code.
struct QuickCheckRun {
    passed: bool,
    reason: Option<String>,
}

/// Reads a child pipe to its end and keeps only the last `cap` bytes. The
/// reader always consumes output, so the child never blocks on a full pipe and
/// keeps a real exit status. Memory stays bounded for very large output.
fn capture_tail_output(mut reader: impl std::io::Read, cap: usize) -> Vec<u8> {
    let mut tail: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                tail.extend_from_slice(&chunk[..n]);
                if tail.len() > cap.saturating_mul(2) {
                    let drop = tail.len() - cap;
                    tail.drain(..drop);
                }
            }
            Err(_) => break,
        }
    }
    if tail.len() > cap {
        let drop = tail.len() - cap;
        tail.drain(..drop);
    }
    tail
}

/// Removes terminal escape sequences, control characters, and invisible
/// characters from untrusted tool output. Maps line breaks and tabs to single
/// spaces so the reason stays on one line.
fn strip_terminal_escapes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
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
        if matches!(ch, '\n' | '\r' | '\t') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else if !ch.is_control() && !srx_proto::is_invisible_or_control(ch) {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Truncates `text` on a character boundary to at most `max_bytes` bytes and
/// appends an ellipsis marker when it drops content.
fn truncate_reason(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Builds a short, safe failure reason from captured quick-check output. Keeps
/// the lines from the first error, or the last lines without one, removes terminal escapes and invisible characters,
/// then redacts secrets (`K-INV-12`). The reason is advisory and never changes
/// the pass or fail decision.
fn quick_check_failure_reason(stdout: &[u8], stderr: &[u8]) -> String {
    let stdout_text = String::from_utf8_lossy(stdout);
    let stderr_text = String::from_utf8_lossy(stderr);
    // A compiler writes to stderr; a Makefile recipe echoes to stdout. Keep both
    // streams so the useful line survives whichever tool produced it.
    let lines: Vec<String> = stdout_text
        .lines()
        .chain(stderr_text.lines())
        .map(strip_terminal_escapes)
        .filter(|line| !line.is_empty())
        .collect();
    // A compiler names the cause in its first error line. Other tools name it last.
    let start = lines
        .iter()
        .position(|line| line.starts_with("error"))
        .unwrap_or_else(|| lines.len().saturating_sub(QUICK_CHECK_REASON_LINES));
    let end = lines.len().min(start + QUICK_CHECK_REASON_LINES);
    let cleaned = lines[start..end].join(" ");
    if cleaned.is_empty() {
        return "the check failed without output".to_owned();
    }
    let (redacted, _count) = LinearSecretMatcher::default().redact(&cleaned);
    truncate_reason(&redacted, QUICK_CHECK_REASON_MAX_BYTES)
}

/// Maps a confined-run error string to a distinct operator-facing reason. A
/// timeout and a start failure each get their own text. The result is always a
/// rejection; it never relaxes the gate.
fn quick_check_error_reason(err: &str, timeout_ms: u64) -> String {
    if err == "quick-check timed out" {
        format!("timed out after {} s", timeout_ms.div_ceil(1000))
    } else {
        format!("could not start the check: {err}")
    }
}

fn run_confined_quick_check(
    workspace: &Path,
    command: &[String],
    timeout: Duration,
    skip_file: Option<&Path>,
) -> Result<QuickCheckRun, String> {
    let workspace = fs::canonicalize(workspace).map_err(|e| format!("workspace: {e}"))?;
    if !workspace.is_dir() {
        return Err("quick-check workspace is not a directory".to_owned());
    }
    let mut argv = command.to_vec();
    argv[0] = resolve_quick_check_program(&argv[0])?;
    let mut read_only = Vec::new();
    let mut writable = Vec::new();
    if let Ok(home) = env::var("HOME") {
        push_existing_dir(&mut read_only, PathBuf::from(&home).join(".rustup"));
        push_cargo_home(&mut read_only, &PathBuf::from(&home).join(".cargo"));
    }
    if let Ok(rustup) = env::var("RUSTUP_HOME") {
        push_existing_dir(&mut read_only, PathBuf::from(rustup));
    }
    if let Ok(cargo_home) = env::var("CARGO_HOME") {
        push_cargo_home(&mut read_only, Path::new(&cargo_home));
    }
    push_existing_dir(&mut read_only, PathBuf::from("/opt/homebrew"));
    push_existing_dir(&mut read_only, PathBuf::from("/usr/local"));
    // The system TLS library of cargo reads openssl.cnf here when it starts on macOS.
    push_existing_dir(&mut read_only, PathBuf::from("/private/etc/ssl"));
    push_existing_dir(&mut writable, workspace.clone());
    if let Ok(target) = env::var("CARGO_TARGET_DIR") {
        let target_path = PathBuf::from(&target);
        srx_sys::ensure_clean_dir(&target_path, "CARGO_TARGET_DIR")
            .map_err(|e| format!("CARGO_TARGET_DIR: {e}"))?;
        push_existing_dir(&mut writable, target_path);
    }
    if let Ok(tmp) = env::var("TMPDIR") {
        push_existing_dir(&mut writable, PathBuf::from(tmp));
    }
    let plan = srx_sandbox_sys::JailPlan {
        worktree_root: workspace.to_string_lossy().into_owned(),
        read_only_mounts: read_only,
        writable_dirs: writable,
        command: argv,
        clean_env: quick_check_clean_env(&workspace),
        deny_network: true,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: true,
        stdio_piped: true,
        use_seatbelt_if_available: true,
        inherit_handles: Vec::new(),
    };
    let mut child = srx_sandbox_sys::spawn_confined_process(&plan)
        .map_err(|e| format!("spawn confined quick-check: {e}"))?;
    let _ = child.take_stdin();
    let stdout = child.take_stdout();
    let stderr = child.take_stderr();
    let stdout_handle = stdout.map(|out| {
        std::thread::spawn(move || capture_tail_output(out, QUICK_CHECK_CAPTURE_CAP_BYTES))
    });
    let stderr_handle = stderr.map(|err| {
        std::thread::spawn(move || capture_tail_output(err, QUICK_CHECK_CAPTURE_CAP_BYTES))
    });
    let start = Instant::now();
    let code = loop {
        if skip_file.is_some_and(Path::is_file) {
            let _ = srx_sandbox_sys::terminate_process_group(&mut child, Duration::from_millis(50));
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            return Err("quick-check skipped".to_owned());
        }
        match child.try_wait() {
            Ok(Some(code)) => break code,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = srx_sandbox_sys::terminate_process_group(
                        &mut child,
                        Duration::from_millis(50),
                    );
                    return Err("quick-check timed out".to_owned());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("wait quick-check: {e}")),
        }
    };
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if code == 0 {
        Ok(QuickCheckRun {
            passed: true,
            reason: None,
        })
    } else {
        Ok(QuickCheckRun {
            passed: false,
            reason: Some(quick_check_failure_reason(&stdout_bytes, &stderr_bytes)),
        })
    }
}

fn run_cli_quick_check(args: &[String]) -> Result<ExitCode, String> {
    let mut workspace = PathBuf::from(".");
    let mut diff_path: Option<PathBuf> = None;
    let mut skip_file: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => {
                i += 1;
                workspace = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --workspace".to_owned())?,
                );
            }
            "--diff" => {
                i += 1;
                diff_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --diff".to_owned())?,
                ));
            }
            "--skip-file" => {
                i += 1;
                skip_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --skip-file".to_owned())?,
                ));
            }
            "--json" => json = true,
            other => return Err(format!("unknown quick-check flag '{other}'")),
        }
        i += 1;
    }
    if skip_file.as_ref().is_some_and(|path| path.is_file()) {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "passed": true,
                    "skipped": true,
                    "esc_skip_enabled": true,
                })
            );
        } else {
            println!("quick-check skipped");
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(path) = diff_path.as_ref() {
        let diff = srx_sys::read_regular_file_capped(path, 32 * 1024 * 1024, "diff-file")
            .and_then(|b| String::from_utf8(b).map_err(|e| srx_sys::SysError::Io(e.to_string())))
            .map_err(|e| format!("read --diff: {e}"))?;
        let report = scan_patch_antigaming(&diff);
        if report.rejected {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "passed": false,
                        "rejected": true,
                        "findings": report.findings.len(),
                    })
                );
            }
            return Ok(ExitCode::FAILURE);
        }
    }
    let plan = detect_quick_check_plan(&workspace, None);
    if plan.command.is_empty() {
        return Err("quick-check plan has an empty command".to_owned());
    }
    let timeout = Duration::from_millis(plan.timeout_ms.min(QUICK_CHECK_MAX_MS));
    let (passed, reason) =
        match run_confined_quick_check(&workspace, &plan.command, timeout, skip_file.as_deref()) {
            Ok(run) => (run.passed, run.reason),
            Err(err) if err == "quick-check skipped" => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "passed": true,
                            "skipped": true,
                            "esc_skip_enabled": true,
                        })
                    );
                } else {
                    println!("quick-check skipped");
                }
                return Ok(ExitCode::SUCCESS);
            }
            Err(err) => (false, Some(quick_check_error_reason(&err, plan.timeout_ms))),
        };
    if json {
        let mut result = serde_json::json!({
            "passed": passed,
            "skipped": false,
            "tier": format!("{:?}", plan.tier),
            "timeout_ms": plan.timeout_ms,
            "esc_skip_enabled": plan.esc_skip_enabled,
        });
        if let Some(reason) = reason.as_deref() {
            result["reason"] = serde_json::Value::String(reason.to_owned());
        }
        println!("{result}");
    } else if passed {
        println!("quick-check passed");
    } else if let Some(reason) = reason.as_deref() {
        println!("quick-check failed: {reason}");
    } else {
        println!("quick-check failed");
    }
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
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
            println!("srx-verify {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["--self-test"] => match run_self_test() {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["quick-check", ..] => match run_cli_quick_check(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["run", ..] => match run_cli_verify(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["sarif", ..] => match run_cli_sarif(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["sbom", ..] => match run_cli_sbom(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["attest", ..] => match run_cli_attest(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["cedar-proof", ..] => match run_cli_cedar_proof(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["cache", ..] => match run_cli_cache(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["miri", ..] => match run_cli_miri(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["lane2", ..] => match run_cli_lane2(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["assert-delta", ..] => match run_cli_assert_delta(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["assert-balance", ..] => match run_cli_assert_balance(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["bug-refute", ..] => match run_cli_bug_refute(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["scan-allow", ..] => match run_cli_scan_allow(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["bench", ..] => match run_cli_bench(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        ["pqc", ..] => match run_cli_pqc(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("ERROR: invalid arguments: {}", args.join(" "));
            ExitCode::FAILURE
        }
    }
}

fn emit_verify_report(
    label: &str,
    report: &VerifyReport,
    cache_db: Option<PathBuf>,
    json_out: bool,
) -> Result<ExitCode, String> {
    let (_, recorded_ns) = now_utc_and_ns();
    if let Some(db_path) = cache_db {
        let cache =
            SqliteVerifyCache::open(&db_path).map_err(|e| format!("cannot open cache DB: {e}"))?;
        let _ = cache
            .insert(report, recorded_ns)
            .map_err(|e| format!("cannot insert cache report: {e}"))?;
    }
    if json_out {
        let encoded =
            serde_json::to_string(report).map_err(|e| format!("serialize {label} report: {e}"))?;
        println!("{encoded}");
    } else {
        println!(
            "srx-verify {label}: verifier={} verdict={:?} disposition={:?} findings={}",
            report.envelope.verifier_id,
            report.envelope.verdict,
            report.disposition,
            report.findings.len()
        );
    }
    let ok =
        report.disposition == Disposition::ShipEligible && report.envelope.verdict == Verdict::Pass;
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_cli_bench(args: &[String]) -> Result<ExitCode, String> {
    let mut ademark_path: Option<PathBuf> = None;
    let mut budget_path: Option<PathBuf> = None;
    let mut ade_bench_path: Option<PathBuf> = None;
    let mut adebench_path: Option<PathBuf> = None;
    let mut cache_db: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ademark-json" => set_once(
                &mut ademark_path,
                PathBuf::from(next_flag(args, &mut i, "--ademark-json")?),
                "--ademark-json",
            )?,
            "--budget-json" => set_once(
                &mut budget_path,
                PathBuf::from(next_flag(args, &mut i, "--budget-json")?),
                "--budget-json",
            )?,
            "--ade-bench-json" => set_once(
                &mut ade_bench_path,
                PathBuf::from(next_flag(args, &mut i, "--ade-bench-json")?),
                "--ade-bench-json",
            )?,
            "--adebench-json" => set_once(
                &mut adebench_path,
                PathBuf::from(next_flag(args, &mut i, "--adebench-json")?),
                "--adebench-json",
            )?,
            "--cache-db" => set_once(
                &mut cache_db,
                PathBuf::from(next_flag(args, &mut i, "--cache-db")?),
                "--cache-db",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown bench flag: {other}")),
        }
        i += 1;
    }

    let mode_count = usize::from(ademark_path.is_some())
        + usize::from(ade_bench_path.is_some())
        + usize::from(adebench_path.is_some());
    if mode_count != 1 {
        return Err(
            "bench requires exactly one of --ademark-json, --ade-bench-json, or --adebench-json"
                .to_owned(),
        );
    }
    if budget_path.is_some() && ademark_path.is_none() {
        return Err("--budget-json is valid only with --ademark-json".to_owned());
    }

    let report = if let Some(path) = ademark_path {
        let raw = read_regular_text_bounded(&path, "ademark-json", MAX_CLI_FILE_BYTES)?;
        let sample: AdemarkSample =
            serde_json::from_str(&raw).map_err(|e| format!("invalid AdemarkSample JSON: {e}"))?;
        let budget = match budget_path {
            Some(bp) => {
                let b_raw = read_regular_text_bounded(&bp, "budget-json", MAX_CLI_FILE_BYTES)?;
                serde_json::from_str::<AdemarkBudget>(&b_raw)
                    .map_err(|e| format!("invalid AdemarkBudget JSON: {e}"))?
            }
            None => AdemarkBudget::default(),
        };
        evaluate_ademark(&sample, &budget).map_err(|e| format!("ademark evaluation failed: {e}"))?
    } else if let Some(path) = ade_bench_path {
        let raw = read_regular_text_bounded(&path, "ade-bench-json", MAX_CLI_FILE_BYTES)?;
        let sample: AdeBenchSample =
            serde_json::from_str(&raw).map_err(|e| format!("invalid AdeBenchSample JSON: {e}"))?;
        evaluate_ade_bench(&sample).map_err(|e| format!("ade-bench evaluation failed: {e}"))?
    } else if let Some(path) = adebench_path {
        let raw = read_regular_text_bounded(&path, "adebench-json", MAX_CLI_FILE_BYTES)?;
        let sample: AdebenchMemorySample = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid AdebenchMemorySample JSON: {e}"))?;
        evaluate_adebench_memory(&sample).map_err(|e| format!("adebench evaluation failed: {e}"))?
    } else {
        return Err("missing bench mode".to_owned());
    };

    emit_verify_report("bench", &report, cache_db, json_out)
}

#[cfg(not(feature = "pqc-archive"))]
struct FailClosedMlDsa65Verifier;

#[cfg(not(feature = "pqc-archive"))]
impl MlDsa65Verifier for FailClosedMlDsa65Verifier {
    fn verify_mldsa65(
        &self,
        _vk: &[u8; MLDSA65_VK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA65_SIG_BYTES],
    ) -> bool {
        false
    }
}

fn is_unsafe_pqc_cli_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
}

#[cfg(any(feature = "pqc-archive", test))]
struct ScrubArray32([u8; 32]);

#[cfg(any(feature = "pqc-archive", test))]
impl Drop for ScrubArray32 {
    fn drop(&mut self) {
        for b in &mut self.0 {
            *b = core::hint::black_box(0u8);
        }
        core::hint::black_box(&self.0);
    }
}

#[cfg(feature = "pqc-archive")]
struct ScrubVec(Vec<u8>);

#[cfg(feature = "pqc-archive")]
impl Drop for ScrubVec {
    fn drop(&mut self) {
        for b in &mut self.0 {
            *b = core::hint::black_box(0u8);
        }
        core::hint::black_box(&self.0);
    }
}

#[cfg(any(feature = "pqc-archive", test))]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

fn canonical_out_key(path: &Path) -> Result<(PathBuf, String), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.chars().any(is_unsafe_pqc_cli_char) {
        return Err(format!("invalid output path '{raw}'"));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| format!("output path '{raw}' must end with a valid file name"))?
        .to_owned();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    Ok((canon_parent, file_name))
}

fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

#[cfg(feature = "pqc-archive")]
fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    core::hint::black_box(acc) == 0
}

#[cfg(feature = "pqc-archive")]
fn hash_confined_artifact(
    confined: &ConfinedDir,
    rel_path: &str,
    expected_sha256_hex: &str,
) -> Result<HybridManifestArtifact, String> {
    use sha2::{Digest, Sha256, Sha384};
    use std::io::Read;

    const MAX_PQC_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
    let mut file = srx_sys::NativeFs
        .open_read_nofollow_under(confined, rel_path)
        .map_err(|e| format!("cannot open artifact '{rel_path}': {e}"))?;
    let mut sha256_hasher = Sha256::new();
    let mut sha384_hasher = Sha384::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed reading artifact '{rel_path}': {e}"))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes
            .checked_add(n as u64)
            .ok_or_else(|| format!("artifact '{rel_path}' size overflow"))?;
        if total_bytes > MAX_PQC_ARTIFACT_BYTES {
            return Err(format!(
                "artifact '{rel_path}' exceeds {MAX_PQC_ARTIFACT_BYTES} byte cap"
            ));
        }
        sha256_hasher.update(&buf[..n]);
        sha384_hasher.update(&buf[..n]);
    }
    let sha256_digest = sha256_hasher.finalize();
    let sha384_digest = sha384_hasher.finalize();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&sha256_digest);
    let mut sha384 = [0u8; 48];
    sha384.copy_from_slice(&sha384_digest);
    let actual_hex = to_hex(&sha256);
    if actual_hex != expected_sha256_hex {
        return Err(format!(
            "SHA-256 mismatch for artifact '{rel_path}': expected {expected_sha256_hex}, got {actual_hex}"
        ));
    }
    Ok(HybridManifestArtifact {
        rel_path: rel_path.to_owned(),
        sha256,
        sha384: Sha384Digest(sha384),
        size_bytes: total_bytes,
    })
}

fn run_cli_pqc(args: &[String]) -> Result<ExitCode, String> {
    let mut ct_path: Option<PathBuf> = None;
    let mut rp2350_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut emit_manifest = false;
    let mut signer_key_path: Option<PathBuf> = None;
    let mut trust_root_path: Option<PathBuf> = None;
    let mut release_version: Option<String> = None;
    let mut min_trust_root_version: Option<u64> = None;
    let mut eval_now_ns: Option<i64> = None;
    let mut require_slh_dsa = false;
    let mut slh_ctx: Option<String> = None;
    let mut replay_db_path: Option<PathBuf> = None;
    let mut artifacts_dir: Option<PathBuf> = None;
    let mut sha256sums_path: Option<PathBuf> = None;
    let mut out_manifest: Option<PathBuf> = None;
    let mut out_signer_key: Option<PathBuf> = None;
    let mut out_trust_root: Option<PathBuf> = None;
    let mut ed25519_seed_env: Option<String> = None;
    let mut mldsa65_seed_env: Option<String> = None;
    let mut ephemeral_test_key = false;
    let mut key_id_arg: Option<String> = None;
    let mut context_arg: Option<String> = None;
    let mut nonce_arg: Option<String> = None;
    let mut eval_utc_arg: Option<String> = None;
    let mut trust_root_version: Option<u64> = None;
    let mut cache_db: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ct-json" => set_once(
                &mut ct_path,
                PathBuf::from(next_flag(args, &mut i, "--ct-json")?),
                "--ct-json",
            )?,
            "--rp2350-json" => set_once(
                &mut rp2350_path,
                PathBuf::from(next_flag(args, &mut i, "--rp2350-json")?),
                "--rp2350-json",
            )?,
            "--manifest-json" => set_once(
                &mut manifest_path,
                PathBuf::from(next_flag(args, &mut i, "--manifest-json")?),
                "--manifest-json",
            )?,
            "--emit-manifest" => {
                if emit_manifest {
                    return Err("duplicate flag --emit-manifest".to_owned());
                }
                emit_manifest = true;
            }
            "--signer-key-json" => set_once(
                &mut signer_key_path,
                PathBuf::from(next_flag(args, &mut i, "--signer-key-json")?),
                "--signer-key-json",
            )?,
            "--trust-root-json" => set_once(
                &mut trust_root_path,
                PathBuf::from(next_flag(args, &mut i, "--trust-root-json")?),
                "--trust-root-json",
            )?,
            "--release-version" => set_once(
                &mut release_version,
                next_flag(args, &mut i, "--release-version")?.to_owned(),
                "--release-version",
            )?,
            "--min-trust-root-version" => {
                let raw = next_flag(args, &mut i, "--min-trust-root-version")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --min-trust-root-version '{raw}': {e}"))?;
                if parsed == 0 {
                    return Err("--min-trust-root-version must be >= 1".to_owned());
                }
                set_once(
                    &mut min_trust_root_version,
                    parsed,
                    "--min-trust-root-version",
                )?;
            }
            "--eval-now-ns" => {
                let raw = next_flag(args, &mut i, "--eval-now-ns")?;
                let parsed = raw
                    .parse::<i64>()
                    .map_err(|e| format!("invalid --eval-now-ns '{raw}': {e}"))?;
                if parsed < 0 {
                    return Err("--eval-now-ns must be non-negative".to_owned());
                }
                set_once(&mut eval_now_ns, parsed, "--eval-now-ns")?;
            }
            "--require-slh-dsa" => require_slh_dsa = true,
            "--slh-ctx" => set_once(
                &mut slh_ctx,
                next_flag(args, &mut i, "--slh-ctx")?.to_owned(),
                "--slh-ctx",
            )?,
            "--replay-db" => set_once(
                &mut replay_db_path,
                PathBuf::from(next_flag(args, &mut i, "--replay-db")?),
                "--replay-db",
            )?,
            "--artifacts-dir" => set_once(
                &mut artifacts_dir,
                PathBuf::from(next_flag(args, &mut i, "--artifacts-dir")?),
                "--artifacts-dir",
            )?,
            "--sha256sums" => set_once(
                &mut sha256sums_path,
                PathBuf::from(next_flag(args, &mut i, "--sha256sums")?),
                "--sha256sums",
            )?,
            "--out-manifest" => set_once(
                &mut out_manifest,
                PathBuf::from(next_flag(args, &mut i, "--out-manifest")?),
                "--out-manifest",
            )?,
            "--out-signer-key" => set_once(
                &mut out_signer_key,
                PathBuf::from(next_flag(args, &mut i, "--out-signer-key")?),
                "--out-signer-key",
            )?,
            "--out-trust-root" => set_once(
                &mut out_trust_root,
                PathBuf::from(next_flag(args, &mut i, "--out-trust-root")?),
                "--out-trust-root",
            )?,
            "--ed25519-seed-env" => set_once(
                &mut ed25519_seed_env,
                next_flag(args, &mut i, "--ed25519-seed-env")?.to_owned(),
                "--ed25519-seed-env",
            )?,
            "--mldsa65-seed-env" => set_once(
                &mut mldsa65_seed_env,
                next_flag(args, &mut i, "--mldsa65-seed-env")?.to_owned(),
                "--mldsa65-seed-env",
            )?,
            "--ephemeral-test-key" => {
                if ephemeral_test_key {
                    return Err("duplicate flag --ephemeral-test-key".to_owned());
                }
                ephemeral_test_key = true;
            }
            "--key-id" => set_once(
                &mut key_id_arg,
                next_flag(args, &mut i, "--key-id")?.to_owned(),
                "--key-id",
            )?,
            "--context" => set_once(
                &mut context_arg,
                next_flag(args, &mut i, "--context")?.to_owned(),
                "--context",
            )?,
            "--nonce" => set_once(
                &mut nonce_arg,
                next_flag(args, &mut i, "--nonce")?.to_owned(),
                "--nonce",
            )?,
            "--eval-utc" => set_once(
                &mut eval_utc_arg,
                next_flag(args, &mut i, "--eval-utc")?.to_owned(),
                "--eval-utc",
            )?,
            "--trust-root-version" => {
                let raw = next_flag(args, &mut i, "--trust-root-version")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --trust-root-version '{raw}': {e}"))?;
                if parsed == 0 {
                    return Err("--trust-root-version must be >= 1".to_owned());
                }
                set_once(&mut trust_root_version, parsed, "--trust-root-version")?;
            }
            "--cache-db" => set_once(
                &mut cache_db,
                PathBuf::from(next_flag(args, &mut i, "--cache-db")?),
                "--cache-db",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown pqc flag: {other}")),
        }
        i += 1;
    }

    let mode_count = usize::from(ct_path.is_some())
        + usize::from(rp2350_path.is_some())
        + usize::from(manifest_path.is_some())
        + usize::from(emit_manifest);
    if mode_count != 1 {
        return Err(
            "pqc requires exactly one of --ct-json, --rp2350-json, --manifest-json, or --emit-manifest"
                .to_owned(),
        );
    }

    let has_verify_only_opts = signer_key_path.is_some()
        || trust_root_path.is_some()
        || min_trust_root_version.is_some()
        || require_slh_dsa
        || slh_ctx.is_some()
        || replay_db_path.is_some();
    if manifest_path.is_none() && has_verify_only_opts {
        return Err("manifest verification flags require --manifest-json".to_owned());
    }
    let has_emit_only_opts = artifacts_dir.is_some()
        || sha256sums_path.is_some()
        || out_manifest.is_some()
        || out_signer_key.is_some()
        || out_trust_root.is_some()
        || ed25519_seed_env.is_some()
        || mldsa65_seed_env.is_some()
        || ephemeral_test_key
        || key_id_arg.is_some()
        || context_arg.is_some()
        || nonce_arg.is_some()
        || eval_utc_arg.is_some()
        || trust_root_version.is_some();
    if !emit_manifest && has_emit_only_opts {
        return Err("manifest emission flags require --emit-manifest".to_owned());
    }
    let has_shared_manifest_opts = release_version.is_some() || eval_now_ns.is_some();
    if manifest_path.is_none() && !emit_manifest && has_shared_manifest_opts {
        return Err(
            "--release-version and --eval-now-ns require --manifest-json or --emit-manifest"
                .to_owned(),
        );
    }
    if (manifest_path.is_some() || emit_manifest) && cache_db.is_some() {
        return Err("--cache-db is only valid with --ct-json or --rp2350-json".to_owned());
    }

    if emit_manifest {
        let expected_ver = release_version
            .ok_or_else(|| "--emit-manifest requires --release-version".to_owned())?;
        if expected_ver.is_empty()
            || expected_ver.len() > 128
            || expected_ver
                .chars()
                .any(|c| c.is_whitespace() || is_unsafe_pqc_cli_char(c))
        {
            return Err("invalid --release-version value".to_owned());
        }
        let art_dir =
            artifacts_dir.ok_or_else(|| "--emit-manifest requires --artifacts-dir".to_owned())?;
        let sums_file =
            sha256sums_path.ok_or_else(|| "--emit-manifest requires --sha256sums".to_owned())?;
        let manifest_out =
            out_manifest.ok_or_else(|| "--emit-manifest requires --out-manifest".to_owned())?;
        let signer_out =
            out_signer_key.ok_or_else(|| "--emit-manifest requires --out-signer-key".to_owned())?;
        let trust_out =
            out_trust_root.ok_or_else(|| "--emit-manifest requires --out-trust-root".to_owned())?;
        for (label, path) in [("--artifacts-dir", &art_dir), ("--sha256sums", &sums_file)] {
            let text = path.to_string_lossy();
            if text.is_empty() || text.chars().any(is_unsafe_pqc_cli_char) {
                return Err(format!("invalid {label} path"));
            }
        }
        let m_key = canonical_out_key(&manifest_out)?;
        let s_key = canonical_out_key(&signer_out)?;
        let t_key = canonical_out_key(&trust_out)?;
        if m_key == s_key || m_key == t_key || s_key == t_key {
            return Err(
                "--out-manifest, --out-signer-key, and --out-trust-root must be distinct paths"
                    .to_owned(),
            );
        }

        let using_env = match (
            ed25519_seed_env.as_deref(),
            mldsa65_seed_env.as_deref(),
            ephemeral_test_key,
        ) {
            (Some(ed_var), Some(ml_var), false) => {
                if !is_valid_env_var_name(ed_var) {
                    return Err(format!(
                        "invalid --ed25519-seed-env variable name '{ed_var}'"
                    ));
                }
                if !is_valid_env_var_name(ml_var) {
                    return Err(format!(
                        "invalid --mldsa65-seed-env variable name '{ml_var}'"
                    ));
                }
                if ed_var == ml_var {
                    return Err(
                        "--ed25519-seed-env and --mldsa65-seed-env must name distinct environment variables"
                            .to_owned(),
                    );
                }
                true
            }
            (None, None, true) => false,
            _ => {
                return Err(
                    "--emit-manifest requires either both --ed25519-seed-env and --mldsa65-seed-env, or --ephemeral-test-key"
                        .to_owned(),
                );
            }
        };

        let (default_utc, default_ns) = now_utc_and_ns();
        let eval_utc = eval_utc_arg.unwrap_or(default_utc);
        if !is_valid_rfc3339_utc(&eval_utc) {
            return Err("--eval-utc must be a valid RFC 3339 UTC timestamp ending in Z".to_owned());
        }
        let now_ns = eval_now_ns.unwrap_or(default_ns);
        let key_id = key_id_arg.unwrap_or_else(|| {
            if using_env {
                "sharbh-release-pqc-k1".to_owned()
            } else {
                "sharbh-ephemeral-pqc-k1".to_owned()
            }
        });
        if key_id.is_empty()
            || key_id.len() > 256
            || key_id != key_id.trim()
            || key_id.chars().any(is_unsafe_pqc_cli_char)
        {
            return Err("invalid --key-id value".to_owned());
        }
        let context = context_arg.unwrap_or_else(|| "srx-release".to_owned());
        if context.len() > 255 || context.chars().any(is_unsafe_pqc_cli_char) {
            return Err("invalid --context value".to_owned());
        }
        let nonce =
            nonce_arg.unwrap_or_else(|| format!("pqc-rel-{now_ns}-{}", uuid::Uuid::now_v7()));
        if nonce.is_empty()
            || nonce.len() > 256
            || nonce
                .chars()
                .any(|c| c.is_whitespace() || is_unsafe_pqc_cli_char(c))
        {
            return Err("invalid --nonce value".to_owned());
        }
        let root_version = trust_root_version.unwrap_or(1);

        #[cfg(not(feature = "pqc-archive"))]
        {
            let _ = (
                &expected_ver,
                &art_dir,
                &sums_file,
                &manifest_out,
                &signer_out,
                &trust_out,
                using_env,
                &eval_utc,
                now_ns,
                &key_id,
                &context,
                &nonce,
                root_version,
                json_out,
            );
            return Err(
                "--emit-manifest requires srx-verify built with --features pqc-archive and linked libsrx_pqc_sys.a"
                    .to_owned(),
            );
        }

        #[cfg(feature = "pqc-archive")]
        {
            if !srx_sandbox_sys::pqc::is_pqc_archive_linked() {
                return Err(
                    "--emit-manifest requires srx-verify built with --features pqc-archive and linked libsrx_pqc_sys.a"
                        .to_owned(),
                );
            }
            let (ed_seed, mldsa_seed, principal) = if using_env {
                let ed_var = ed25519_seed_env
                    .as_deref()
                    .ok_or_else(|| "missing --ed25519-seed-env".to_owned())?;
                let ml_var = mldsa65_seed_env
                    .as_deref()
                    .ok_or_else(|| "missing --mldsa65-seed-env".to_owned())?;
                let ed_raw = ScrubVec(
                    env::var(ed_var)
                        .map_err(|_| format!("signing seed env var '{ed_var}' is not set"))?
                        .into_bytes(),
                );
                let ml_raw = ScrubVec(
                    env::var(ml_var)
                        .map_err(|_| format!("signing seed env var '{ml_var}' is not set"))?
                        .into_bytes(),
                );
                let ed_str = std::str::from_utf8(&ed_raw.0)
                    .map_err(|_| format!("signing seed env var '{ed_var}' is not valid UTF-8"))?;
                let ml_str = std::str::from_utf8(&ml_raw.0)
                    .map_err(|_| format!("signing seed env var '{ml_var}' is not valid UTF-8"))?;
                let ed_bytes = ScrubArray32(decode_hex_32(ed_str, ed_var)?);
                let ml_bytes = ScrubArray32(decode_hex_32(ml_str, ml_var)?);
                if is_all_zero_32(&ed_bytes.0) {
                    return Err(format!(
                        "signing seed env var '{ed_var}' must not be all zeros"
                    ));
                }
                if is_all_zero_32(&ml_bytes.0) {
                    return Err(format!(
                        "signing seed env var '{ml_var}' must not be all zeros"
                    ));
                }
                if ct_eq_32(&ed_bytes.0, &ml_bytes.0) {
                    return Err("Ed25519 and ML-DSA-65 signing seeds must be distinct".to_owned());
                }
                (ed_bytes, ml_bytes, "release@sharbh.dev".to_owned())
            } else {
                (
                    ScrubArray32([0x41u8; 32]),
                    ScrubArray32([0x42u8; 32]),
                    "ephemeral-test@sharbh.dev".to_owned(),
                )
            };

            let sums_text =
                read_regular_text_bounded(&sums_file, "SHA256SUMS", MAX_CLI_FILE_BYTES)?;
            let sum_entries = parse_sha256sums_file(&sums_text)?;
            if sum_entries.len() > srx_verify::MAX_MANIFEST_ARTIFACTS {
                return Err(format!(
                    "SHA256SUMS contains {} entries, exceeding limit {}",
                    sum_entries.len(),
                    srx_verify::MAX_MANIFEST_ARTIFACTS
                ));
            }
            let confined = ConfinedDir::open(&art_dir)
                .map_err(|e| format!("cannot open artifacts dir '{}': {e}", art_dir.display()))?;
            let mut artifacts = Vec::with_capacity(sum_entries.len());
            for entry in &sum_entries {
                artifacts.push(hash_confined_artifact(
                    &confined,
                    &entry.name,
                    &entry.sha256_hex,
                )?);
            }

            let ed_sk = SigningKey::from_bytes(&ed_seed.0);
            let ed_vk = ed_sk.verifying_key().to_bytes();
            let (mldsa_vk, mldsa_sk_raw) = srx_sandbox_sys::pqc::mldsa65_keypair(&mldsa_seed.0)
                .map_err(|e| format!("ML-DSA-65 keypair failed: {e}"))?;
            let mldsa_sk = ScrubVec(mldsa_sk_raw);

            let mut manifest = HybridReleaseManifest {
                schema_version: PQC_RELEASE_MANIFEST_SCHEMA_V1.to_owned(),
                release_version: expected_ver.clone(),
                composite_oid: OID_MLDSA65_ED25519_SHA512.to_owned(),
                composite_label: COMPSIG_MLDSA65_ED25519_LABEL.to_owned(),
                min_envelope_version: srx_verify::PQC_MIN_ENVELOPE_VERSION,
                eval_utc,
                nonce,
                context: context.clone(),
                key_id: key_id.clone(),
                artifacts,
                ed25519_sig_b64: String::new(),
                mldsa65_sig_b64: String::new(),
                slh_dsa: None,
            };
            let canonical = canonical_manifest_signing_bytes(&manifest)
                .map_err(|e| format!("canonical manifest serialization failed: {e}"))?;
            let m_prime = composite_mldsa65_ed25519_prehash(context.as_bytes(), &canonical)
                .map_err(|e| format!("composite prehash failed: {e}"))?;

            let mldsa_rand32 = ScrubArray32({
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(b"srx-pqc-manifest-hedge-v1");
                h.update(mldsa_seed.0);
                h.update(&m_prime);
                let d = h.finalize();
                let mut r = [0u8; 32];
                r.copy_from_slice(&d);
                r
            });
            let ed_sig = ed_sk.sign(&m_prime).to_bytes();
            let mldsa_sig = srx_sandbox_sys::pqc::mldsa65_sign(
                &mldsa_sk.0,
                &m_prime,
                context.as_bytes(),
                &mldsa_rand32.0,
            )
            .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;
            manifest.ed25519_sig_b64 = encode_base64(&ed_sig);
            manifest.mldsa65_sig_b64 = encode_base64(&mldsa_sig);

            let signer_key = HybridSignerKey {
                key_id: key_id.clone(),
                ed25519_vk: ed_vk,
                mldsa65_vk: mldsa_vk,
                slh_dsa_vk: None,
            };
            let trust_root = TrustRoot {
                version: root_version,
                not_before_ns: 0,
                expires_ns: now_ns.saturating_add(365_i64 * 86_400 * 1_000_000_000),
                quorum_m: 1,
                signers: vec![TrustRootSigner {
                    key_id: key_id.clone(),
                    principal_nfc: principal,
                    public_key_bytes: ed_vk.to_vec(),
                }],
                revoked_key_ids: BTreeSet::new(),
            };

            let mut self_replay = NonceReplayStore::new(4);
            verify_hybrid_release_manifest(
                &manifest,
                &signer_key,
                &expected_ver,
                now_ns,
                &trust_root,
                root_version,
                false,
                &srx_verify::ArchiveMlDsa65Verifier,
                None,
                &mut self_replay,
            )
            .map_err(|e| format!("emitted manifest failed self-verification: {e}"))?;

            let manifest_bytes = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| format!("encode manifest JSON: {e}"))?;
            let signer_bytes = serde_json::to_vec_pretty(&signer_key)
                .map_err(|e| format!("encode signer key JSON: {e}"))?;
            let trust_bytes = serde_json::to_vec_pretty(&trust_root)
                .map_err(|e| format!("encode trust root JSON: {e}"))?;
            write_confined_atomic_file(&manifest_out, &manifest_bytes, "manifest")?;
            write_confined_atomic_file(&signer_out, &signer_bytes, "signer-key")?;
            write_confined_atomic_file(&trust_out, &trust_bytes, "trust-root")?;

            if json_out {
                let out = serde_json::json!({
                    "ok": true,
                    "schema_version": manifest.schema_version,
                    "release_version": manifest.release_version,
                    "key_id": manifest.key_id,
                    "artifacts": manifest.artifacts.len(),
                    "min_envelope_version": manifest.min_envelope_version,
                    "manifest": manifest_out.to_string_lossy(),
                    "signer_key": signer_out.to_string_lossy(),
                    "trust_root": trust_out.to_string_lossy(),
                });
                let text = serde_json::to_string_pretty(&out)
                    .map_err(|e| format!("json encode failed: {e}"))?;
                println!("{text}");
            } else {
                println!(
                    "pqc emit-manifest: ok release={} key_id={} artifacts={} out={}",
                    manifest.release_version,
                    manifest.key_id,
                    manifest.artifacts.len(),
                    manifest_out.display()
                );
            }
            return Ok(ExitCode::SUCCESS);
        }
    }

    if let Some(path) = manifest_path {
        let sk_path = signer_key_path
            .ok_or_else(|| "--manifest-json requires --signer-key-json".to_owned())?;
        let tr_path = trust_root_path
            .ok_or_else(|| "--manifest-json requires --trust-root-json".to_owned())?;
        let expected_ver = release_version
            .ok_or_else(|| "--manifest-json requires --release-version".to_owned())?;
        if expected_ver.is_empty()
            || expected_ver.len() > 128
            || expected_ver
                .chars()
                .any(|c| c.is_whitespace() || is_unsafe_pqc_cli_char(c))
        {
            return Err("invalid --release-version value".to_owned());
        }
        let slh_ctx_str = slh_ctx.unwrap_or_default();
        if slh_ctx_str.chars().any(is_unsafe_pqc_cli_char) {
            return Err("--slh-ctx contains unsafe control or invisible characters".to_owned());
        }
        let slh_ctx_bytes = slh_ctx_str.into_bytes();
        if slh_ctx_bytes.len() > 255 {
            return Err(format!(
                "--slh-ctx length {} exceeds 255 bytes",
                slh_ctx_bytes.len()
            ));
        }

        let manifest_raw = read_regular_text_bounded(&path, "manifest-json", MAX_CLI_FILE_BYTES)?;
        let manifest: HybridReleaseManifest = serde_json::from_str(&manifest_raw)
            .map_err(|e| format!("invalid HybridReleaseManifest JSON: {e}"))?;
        let signer_raw =
            read_regular_text_bounded(&sk_path, "signer-key-json", MAX_CLI_FILE_BYTES)?;
        let signer_key: HybridSignerKey = serde_json::from_str(&signer_raw)
            .map_err(|e| format!("invalid HybridSignerKey JSON: {e}"))?;
        let tr_raw = read_regular_text_bounded(&tr_path, "trust-root-json", MAX_CLI_FILE_BYTES)?;
        let trust_root: TrustRoot =
            serde_json::from_str(&tr_raw).map_err(|e| format!("invalid TrustRoot JSON: {e}"))?;

        let now_ns = eval_now_ns.unwrap_or_else(|| now_utc_and_ns().1);
        let min_ver = min_trust_root_version.unwrap_or(1);

        #[cfg(feature = "pqc-archive")]
        let verify_res = {
            if let Some(ref slh) = manifest.slh_dsa
                && slh.parameter_set != "SLH-DSA-SHAKE-192s"
            {
                return Err(format!(
                    "unsupported detached SLH-DSA parameter set '{}' for archive verifier (expected SLH-DSA-SHAKE-192s)",
                    slh.parameter_set
                ));
            }
            use srx_verify::{ArchiveMlDsa65Verifier, ArchiveSlhDsaShake192sVerifier};
            let slh = ArchiveSlhDsaShake192sVerifier::new(slh_ctx_bytes);
            if let Some(replay_path) = replay_db_path {
                let mut replay = SqliteNonceReplayStore::open(&replay_path)
                    .map_err(|e| format!("failed opening replay db: {e}"))?;
                verify_hybrid_release_manifest_persistent(
                    &manifest,
                    &signer_key,
                    &expected_ver,
                    now_ns,
                    &trust_root,
                    min_ver,
                    require_slh_dsa,
                    &ArchiveMlDsa65Verifier,
                    Some(&slh as &dyn srx_verify::SlhDsaVerifier),
                    &mut replay,
                )
            } else {
                let mut replay = NonceReplayStore::new(16);
                verify_hybrid_release_manifest(
                    &manifest,
                    &signer_key,
                    &expected_ver,
                    now_ns,
                    &trust_root,
                    min_ver,
                    require_slh_dsa,
                    &ArchiveMlDsa65Verifier,
                    Some(&slh as &dyn srx_verify::SlhDsaVerifier),
                    &mut replay,
                )
            }
        };
        #[cfg(not(feature = "pqc-archive"))]
        let verify_res = {
            let _ = &slh_ctx_bytes;
            if let Some(replay_path) = replay_db_path {
                let mut replay = SqliteNonceReplayStore::open(&replay_path)
                    .map_err(|e| format!("failed opening replay db: {e}"))?;
                verify_hybrid_release_manifest_persistent(
                    &manifest,
                    &signer_key,
                    &expected_ver,
                    now_ns,
                    &trust_root,
                    min_ver,
                    require_slh_dsa,
                    &FailClosedMlDsa65Verifier,
                    None,
                    &mut replay,
                )
            } else {
                let mut replay = NonceReplayStore::new(16);
                verify_hybrid_release_manifest(
                    &manifest,
                    &signer_key,
                    &expected_ver,
                    now_ns,
                    &trust_root,
                    min_ver,
                    require_slh_dsa,
                    &FailClosedMlDsa65Verifier,
                    None,
                    &mut replay,
                )
            }
        };

        verify_res.map_err(|e| format!("pqc manifest verification failed: {e}"))?;
        let slh_verified = require_slh_dsa || manifest.slh_dsa.is_some();
        if json_out {
            let out = serde_json::json!({
                "ok": true,
                "schema_version": manifest.schema_version,
                "release_version": manifest.release_version,
                "key_id": manifest.key_id,
                "min_envelope_version": manifest.min_envelope_version,
                "slh_dsa_verified": slh_verified,
            });
            let text = serde_json::to_string_pretty(&out)
                .map_err(|e| format!("json encode failed: {e}"))?;
            println!("{text}");
        } else {
            println!(
                "pqc manifest: ok release={} key_id={} slh_dsa_verified={slh_verified}",
                manifest.release_version, manifest.key_id
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    let report = if let Some(path) = ct_path {
        let raw = read_regular_text_bounded(&path, "ct-json", MAX_CLI_FILE_BYTES)?;
        let sample: PqcConstantTimeSample = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid PqcConstantTimeSample JSON: {e}"))?;
        evaluate_pqc_constant_time(&sample)
            .map_err(|e| format!("pqc constant-time evaluation failed: {e}"))?
    } else if let Some(path) = rp2350_path {
        let raw = read_regular_text_bounded(&path, "rp2350-json", MAX_CLI_FILE_BYTES)?;
        let sample: Rp2350BudgetSample = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid Rp2350BudgetSample JSON: {e}"))?;
        evaluate_rp2350_pqc_budget(&sample)
            .map_err(|e| format!("pqc rp2350 evaluation failed: {e}"))?
    } else {
        return Err("missing pqc mode".to_owned());
    };

    emit_verify_report("pqc", &report, cache_db, json_out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    to_hex(&hasher.finalize())
}

fn decode_hex_32(hex: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly 64 hex characters"));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for i in 0..32 {
        let pair = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])
            .map_err(|_| format!("{label} contains non-UTF-8 hex"))?;
        out[i] = u8::from_str_radix(pair, 16)
            .map_err(|e| format!("invalid hex byte in {label}: {e}"))?;
    }
    Ok(out)
}

const MAX_SHA256SUMS_ENTRIES: usize = 4_096;

fn is_safe_artifact_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 256
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FEFF}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
    {
        return false;
    }
    let mut has_segment = false;
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
            return false;
        }
        has_segment = true;
    }
    has_segment
}

fn parse_sha256sums_file(text: &str) -> Result<Vec<ReleaseArtifactDigest>, String> {
    let mut out = Vec::new();
    let mut seen_names = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_SHA256SUMS_ENTRIES {
            return Err(format!(
                "SHA256SUMS exceeds {MAX_SHA256SUMS_ENTRIES} artifact entries"
            ));
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(hex) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            return Err("invalid SHA256SUMS line: missing artifact name".to_owned());
        };
        let name = rest.trim().trim_start_matches('*').trim();
        if !is_safe_artifact_name(name)
            || hex.len() != 64
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || name.chars().any(is_unsafe_pqc_cli_char)
        {
            return Err("invalid SHA256SUMS entry".to_owned());
        }
        if name.contains('\\')
            || Path::new(name)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!("unsafe SHA256SUMS path: '{name}'"));
        }
        let norm_name = name.strip_prefix("./").unwrap_or(name).to_ascii_lowercase();
        if norm_name.is_empty() || !seen_names.insert(norm_name) {
            return Err(format!("duplicate SHA256SUMS artifact entry: '{name}'"));
        }
        out.push(ReleaseArtifactDigest {
            name: name.to_owned(),
            sha256_hex: hex.to_ascii_lowercase(),
        });
    }
    if out.is_empty() {
        return Err("SHA256SUMS contains no artifact digests".to_owned());
    }
    Ok(out)
}

fn run_cli_attest(args: &[String]) -> Result<ExitCode, String> {
    const MAX_ATTEST_FILE_BYTES: u64 = 16 * 1024 * 1024;
    let mut emit_release = false;
    let mut verify_bundle: Option<PathBuf> = None;
    let mut version: Option<String> = None;
    let mut sbom_path: Option<PathBuf> = None;
    let mut sums_path: Option<PathBuf> = None;
    let mut sigstore_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut signing_key_env: Option<String> = None;
    let mut ephemeral_test_key = false;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--emit-release" => emit_release = true,
            "--verify-release" => set_once(
                &mut verify_bundle,
                PathBuf::from(next_flag(args, &mut i, "--verify-release")?),
                "--verify-release",
            )?,
            "--version" => set_once(
                &mut version,
                next_flag(args, &mut i, "--version")?.to_owned(),
                "--version",
            )?,
            "--sbom" => set_once(
                &mut sbom_path,
                PathBuf::from(next_flag(args, &mut i, "--sbom")?),
                "--sbom",
            )?,
            "--sha256sums" => set_once(
                &mut sums_path,
                PathBuf::from(next_flag(args, &mut i, "--sha256sums")?),
                "--sha256sums",
            )?,
            "--sigstore-bundle" => set_once(
                &mut sigstore_path,
                PathBuf::from(next_flag(args, &mut i, "--sigstore-bundle")?),
                "--sigstore-bundle",
            )?,
            "--out" => set_once(
                &mut out_path,
                PathBuf::from(next_flag(args, &mut i, "--out")?),
                "--out",
            )?,
            "--signing-key-hex-env" => set_once(
                &mut signing_key_env,
                next_flag(args, &mut i, "--signing-key-hex-env")?.to_owned(),
                "--signing-key-hex-env",
            )?,
            "--ephemeral-test-key" => ephemeral_test_key = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown attest flag '{other}'")),
        }
        i += 1;
    }

    if emit_release == verify_bundle.is_some() {
        return Err("attest requires exactly one of --emit-release or --verify-release".to_owned());
    }
    let sbom_file = sbom_path.ok_or_else(|| "attest requires --sbom <path>".to_owned())?;
    let sums_file = sums_path.ok_or_else(|| "attest requires --sha256sums <path>".to_owned())?;
    let sbom_bytes = read_capped_file(
        &sbom_file,
        MAX_ATTEST_FILE_BYTES,
        &sbom_file.to_string_lossy(),
    )?;
    let sbom_sha256 = sha256_hex(&sbom_bytes);
    let sums_text = read_regular_text_bounded(&sums_file, "SHA256SUMS", MAX_CLI_FILE_BYTES)?;
    let artifacts = parse_sha256sums_file(&sums_text)?;
    let (eval_utc, now_ns) = now_utc_and_ns();

    if emit_release {
        let ver = version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        let bundle_out =
            out_path.ok_or_else(|| "attest --emit-release requires --out".to_owned())?;
        let (key_id, principal, seed) = match (signing_key_env.as_deref(), ephemeral_test_key) {
            (Some(var_name), false) => {
                let raw = env::var(var_name)
                    .map_err(|_| format!("signing key env var '{var_name}' is not set"))?;
                (
                    "sharbh-release-ed25519".to_owned(),
                    "release@sharbh.dev".to_owned(),
                    decode_hex_32(&raw, var_name)?,
                )
            }
            (None, true) => (
                "sharbh-ephemeral-test-k1".to_owned(),
                "ephemeral-test@sharbh.dev".to_owned(),
                [0x42u8; 32],
            ),
            _ => {
                return Err(
                    "attest --emit-release requires exactly one of --signing-key-hex-env or --ephemeral-test-key"
                        .to_owned(),
                );
            }
        };
        let sk = SigningKey::from_bytes(&seed);
        let trust_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: now_ns.saturating_add(365_i64 * 86_400 * 1_000_000_000),
            quorum_m: 1,
            signers: vec![TrustRootSigner {
                key_id: key_id.clone(),
                principal_nfc: principal,
                public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
            }],
            revoked_key_ids: BTreeSet::new(),
        };
        let sigstore_bundle_digest = match sigstore_path {
            Some(ref p) => {
                let bytes = read_capped_file(p, MAX_ATTEST_FILE_BYTES, "sigstore-bundle")?;
                Some(sha256_hex(&bytes))
            }
            None => None,
        };
        let pred = ReleaseAttestationPredicate {
            version: ver.clone(),
            sbom_sha256_hex: sbom_sha256.clone(),
            about_spdx_verified: true,
            sigstore_bundle_digest,
            artifacts: artifacts.clone(),
            eval_utc,
            replay_nonce: format!("rel-{now_ns}"),
        };
        let bundle_json =
            export_release_attestation_bundle_json(&pred, &trust_root, &[(&key_id, &sk)])
                .map_err(|e| format!("emit release attestation failed: {e}"))?;
        write_confined_atomic_file(&bundle_out, bundle_json.as_bytes(), "attestation")?;
        if as_json {
            let payload = serde_json::json!({
                "ok": true,
                "version": ver,
                "sbom_sha256": sbom_sha256,
                "artifacts": artifacts.len(),
                "out": bundle_out.to_string_lossy(),
            });
            println!("{payload}");
        } else {
            println!(
                "srx-verify attest OK: emitted v{ver} artifacts={} out={}",
                artifacts.len(),
                bundle_out.display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    let bundle_file = verify_bundle.ok_or_else(|| "missing --verify-release path".to_owned())?;
    let bundle_bytes = read_capped_file(
        &bundle_file,
        MAX_ATTEST_FILE_BYTES,
        &bundle_file.to_string_lossy(),
    )?;
    let mut nonces = NonceReplayStore::new(64);
    let verified = verify_release_attestation_bundle_json(
        &bundle_bytes,
        &sbom_sha256,
        &artifacts,
        &mut nonces,
        now_ns,
    )
    .map_err(|e| format!("release attestation verification failed: {e}"))?;
    if as_json {
        let payload = serde_json::json!({
            "ok": true,
            "version": verified.version,
            "sbom_sha256": verified.sbom_sha256_hex,
            "artifacts": verified.artifacts.len(),
        });
        println!("{payload}");
    } else {
        println!(
            "srx-verify attest OK: verified v{} artifacts={} sbom_sha256={}",
            verified.version,
            verified.artifacts.len(),
            verified.sbom_sha256_hex
        );
    }
    Ok(ExitCode::SUCCESS)
}

const MAX_AUDIT_RS_DEPTH: usize = 64;
const MAX_AUDIT_RS_FILES: usize = 16_384;

fn run_cli_assert_delta(args: &[String]) -> Result<ExitCode, String> {
    let mut before: Option<String> = None;
    let mut after: Option<String> = None;
    let mut rel_path: Option<String> = None;
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--before" => set_once(
                &mut before,
                next_flag(args, &mut i, "--before")?.to_owned(),
                "--before",
            )?,
            "--after" => set_once(
                &mut after,
                next_flag(args, &mut i, "--after")?.to_owned(),
                "--after",
            )?,
            "--rel-path" => set_once(
                &mut rel_path,
                next_flag(args, &mut i, "--rel-path")?.to_owned(),
                "--rel-path",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown assert-delta flag: {other}")),
        }
        i += 1;
    }
    let before_arg = before.ok_or_else(|| "missing required --before <path>".to_owned())?;
    let after_arg = after.ok_or_else(|| "missing required --after <path>".to_owned())?;
    let before_src = if before_arg.is_empty() {
        String::new()
    } else {
        read_regular_text_bounded(Path::new(&before_arg), "before", MAX_CLI_FILE_BYTES)?
    };
    let after_src = if after_arg.is_empty() {
        String::new()
    } else {
        read_regular_text_bounded(Path::new(&after_arg), "after", MAX_CLI_FILE_BYTES)?
    };
    let rel = rel_path.unwrap_or_else(|| {
        if !after_arg.is_empty() {
            after_arg.clone()
        } else {
            before_arg.clone()
        }
    });
    let delta = compute_file_assertion_delta(&rel, &before_src, &after_src, &[]);
    let gate = AssertionBalanceGate {
        rule_pack_sha256: [0u8; 32],
        blocked_patterns: Vec::new(),
        enforce_per_file_floor: true,
    };
    let (status, disposition, findings) =
        evaluate_assertion_balance(&gate, std::slice::from_ref(&delta));
    let ok = status == VerificationStatus::Verified && disposition == Disposition::ShipEligible;
    if json_out {
        let payload = serde_json::json!({
            "ok": ok,
            "status": status,
            "disposition": disposition,
            "delta": delta,
            "findings": findings,
        });
        println!("{payload}");
    } else {
        println!(
            "srx-verify assert-delta: rel={} before={} after={} blocked={} findings={}",
            delta.rel_path,
            delta.before_assertions,
            delta.after_assertions,
            delta.blocked_hits.len(),
            findings.len()
        );
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn run_cli_assert_balance(args: &[String]) -> Result<ExitCode, String> {
    let mut report_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--report-json" => set_once(
                &mut report_path,
                PathBuf::from(next_flag(args, &mut i, "--report-json")?),
                "--report-json",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown assert-balance flag: {other}")),
        }
        i += 1;
    }
    let path = report_path.ok_or_else(|| "missing required --report-json <path>".to_owned())?;
    let raw = read_regular_text_bounded(&path, "report-json", MAX_CLI_FILE_BYTES)?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid report JSON: {e}"))?;
    let deltas: Vec<FileAssertionDelta> = if value.is_array() {
        serde_json::from_value(value)
            .map_err(|e| format!("invalid FileAssertionDelta array: {e}"))?
    } else if let Some(arr) = value.get("deltas") {
        serde_json::from_value(arr.clone()).map_err(|e| format!("invalid deltas field: {e}"))?
    } else {
        return Err("report JSON must be an array or an object with 'deltas'".to_owned());
    };
    let gate = AssertionBalanceGate {
        rule_pack_sha256: [0u8; 32],
        blocked_patterns: Vec::new(),
        enforce_per_file_floor: true,
    };
    let (status, disposition, findings) = evaluate_assertion_balance(&gate, &deltas);
    let ok = status == VerificationStatus::Verified && disposition == Disposition::ShipEligible;
    if json_out {
        let payload = serde_json::json!({
            "ok": ok,
            "status": status,
            "disposition": disposition,
            "findings": findings,
        });
        println!("{payload}");
    } else {
        println!(
            "srx-verify assert-balance: files={} findings={} disposition={:?}",
            deltas.len(),
            findings.len(),
            disposition
        );
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn run_cli_bug_refute(args: &[String]) -> Result<ExitCode, String> {
    let mut base_path: Option<PathBuf> = None;
    let mut head_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--base-json" => set_once(
                &mut base_path,
                PathBuf::from(next_flag(args, &mut i, "--base-json")?),
                "--base-json",
            )?,
            "--head-json" => set_once(
                &mut head_path,
                PathBuf::from(next_flag(args, &mut i, "--head-json")?),
                "--head-json",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown bug-refute flag: {other}")),
        }
        i += 1;
    }
    let bp = base_path.ok_or_else(|| "missing required --base-json <path>".to_owned())?;
    let hp = head_path.ok_or_else(|| "missing required --head-json <path>".to_owned())?;
    let base_raw = read_regular_text_bounded(&bp, "base-json", MAX_CLI_FILE_BYTES)?;
    let head_raw = read_regular_text_bounded(&hp, "head-json", MAX_CLI_FILE_BYTES)?;
    let base_rep: VerifyReport =
        serde_json::from_str(&base_raw).map_err(|e| format!("invalid base VerifyReport: {e}"))?;
    let head_rep: VerifyReport =
        serde_json::from_str(&head_raw).map_err(|e| format!("invalid head VerifyReport: {e}"))?;
    let (status, disposition, reason) = evaluate_bug_refutation(&base_rep, &head_rep);
    let ok = status == VerificationStatus::Verified && disposition == Disposition::ShipEligible;
    if json_out {
        let payload = serde_json::json!({
            "ok": ok,
            "status": status,
            "disposition": disposition,
            "reason": reason,
        });
        println!("{payload}");
    } else {
        println!(
            "srx-verify bug-refute: ok={ok} disposition={:?} reason={}",
            disposition,
            reason.unwrap_or_default()
        );
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn run_cli_scan_allow(args: &[String]) -> Result<ExitCode, String> {
    let mut root: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => set_once(
                &mut root,
                PathBuf::from(next_flag(args, &mut i, "--root")?),
                "--root",
            )?,
            "--json" => json_out = true,
            other => return Err(format!("unknown scan-allow flag: {other}")),
        }
        i += 1;
    }
    let root_dir = root.ok_or_else(|| "missing required --root <path>".to_owned())?;
    let crates_dir = root_dir.join("crates");
    let has_crates = matches!(
        fs::symlink_metadata(&crates_dir),
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir()
    );
    let mut files = Vec::new();
    if has_crates {
        collect_rs_files_under(&crates_dir, &mut files)?;
        let tools_dir = root_dir.join("tools");
        if matches!(
            fs::symlink_metadata(&tools_dir),
            Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir()
        ) {
            collect_rs_files_under(&tools_dir, &mut files)?;
        }
    } else {
        collect_rs_files_under(&root_dir, &mut files)?;
    }
    let mut violations = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = read_regular_text_bounded(&path, &rel, MAX_SCAN_ALLOW_FILE_BYTES)?;
        for (line_no, attr) in scan_disallowed_method_allows(&rel, &text) {
            violations.push(serde_json::json!({
                "path": rel,
                "line": line_no,
                "attr": attr,
            }));
        }
    }
    let ok = violations.is_empty();
    if json_out {
        let payload = serde_json::json!({
            "ok": ok,
            "violations": violations,
        });
        println!("{payload}");
    } else if ok {
        println!("srx-verify scan-allow: ok violations=0");
    } else {
        println!("srx-verify scan-allow: violations={}", violations.len());
        for v in violations.iter().take(18) {
            println!(
                "  [T1:CLIPPY] {}:{} {}",
                v["path"].as_str().unwrap_or_default(),
                v["line"].as_u64().unwrap_or(0),
                v["attr"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn read_regular_text_bounded(path: &Path, label: &str, max_bytes: u64) -> Result<String, String> {
    let buf =
        srx_sys::read_regular_file_capped(path, max_bytes, label).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map_err(|e| format!("'{label}' is not valid UTF-8: {e}"))
}

fn collect_rs_files_under(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot inspect '{}': {e}", dir.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "audit directory '{}' must be a real non-symlink directory",
            dir.display()
        ));
    }
    collect_rs_files_under_depth(dir, 0, out)
}

fn collect_rs_files_under_depth(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_AUDIT_RS_DEPTH {
        return Err(format!(
            "audit directory depth exceeds {MAX_AUDIT_RS_DEPTH} at '{}'",
            dir.display()
        ));
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot read directory '{}': {e}", dir.display())),
    };
    let mut sorted = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry failed: {e}"))?;
        sorted.push(entry.path());
    }
    sorted.sort();
    for path in sorted {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot inspect '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            if matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("target" | ".git" | "vendor" | "node_modules")
            ) {
                continue;
            }
            collect_rs_files_under_depth(&path, depth + 1, out)?;
        } else if meta.file_type().is_file()
            && path.extension().and_then(|s| s.to_str()) == Some("rs")
        {
            if out.len() >= MAX_AUDIT_RS_FILES {
                return Err(format!(
                    "audit Rust file count exceeds {MAX_AUDIT_RS_FILES}"
                ));
            }
            out.push(path);
        }
    }
    Ok(())
}

fn run_cli_miri(args: &[String]) -> Result<ExitCode, String> {
    let mut audit_safety = false;
    let mut json_out = false;
    let mut workspace: Option<PathBuf> = None;
    let mut crate_name: Option<String> = None;
    let mut exit_code: Option<i32> = None;
    let mut stderr_path: Option<PathBuf> = None;
    let mut tree_stderr_path: Option<PathBuf> = None;
    let mut duration_ms: Option<u64> = None;
    let mut eval_utc: Option<String> = None;
    let mut cache_db: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--audit-safety" => audit_safety = true,
            "--json" => json_out = true,
            "--workspace" => {
                set_once(
                    &mut workspace,
                    PathBuf::from(next_flag(args, &mut i, "--workspace")?),
                    "--workspace",
                )?;
            }
            "--crate" => {
                set_once(
                    &mut crate_name,
                    next_flag(args, &mut i, "--crate")?.to_owned(),
                    "--crate",
                )?;
            }
            "--exit-code" => {
                let raw = next_flag(args, &mut i, "--exit-code")?;
                let parsed = raw
                    .parse::<i32>()
                    .map_err(|_| format!("invalid --exit-code '{raw}'"))?;
                set_once(&mut exit_code, parsed, "--exit-code")?;
            }
            "--stderr" => {
                set_once(
                    &mut stderr_path,
                    PathBuf::from(next_flag(args, &mut i, "--stderr")?),
                    "--stderr",
                )?;
            }
            "--tree-stderr" => {
                set_once(
                    &mut tree_stderr_path,
                    PathBuf::from(next_flag(args, &mut i, "--tree-stderr")?),
                    "--tree-stderr",
                )?;
            }
            "--duration-ms" => {
                let raw = next_flag(args, &mut i, "--duration-ms")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --duration-ms '{raw}'"))?;
                set_once(&mut duration_ms, parsed, "--duration-ms")?;
            }
            "--eval-utc" => {
                set_once(
                    &mut eval_utc,
                    next_flag(args, &mut i, "--eval-utc")?.to_owned(),
                    "--eval-utc",
                )?;
            }
            "--cache-db" => {
                set_once(
                    &mut cache_db,
                    PathBuf::from(next_flag(args, &mut i, "--cache-db")?),
                    "--cache-db",
                )?;
            }
            other => return Err(format!("unknown miri flag '{other}'")),
        }
        i += 1;
    }

    if audit_safety {
        let root = workspace.ok_or_else(|| "missing --workspace for --audit-safety".to_owned())?;
        let mut merged = UnsafeSafetyAuditReport {
            crates_checked: 0,
            unsafe_sites_checked: 0,
            findings: Vec::new(),
        };
        for leaf in ALLOWED_UNSAFE_LEAF_CRATES {
            let crates_src = root.join("crates").join(leaf).join("src");
            let tools_src = root.join("tools").join(leaf).join("src");
            let src_dir = if crates_src.is_dir() {
                crates_src
            } else {
                tools_src
            };
            let mut paths = Vec::new();
            collect_rs_files_under(&src_dir, &mut paths)?;
            let mut loaded: Vec<(String, String)> = Vec::new();
            for p in paths {
                let rel = p
                    .strip_prefix(&root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                let text = read_regular_text_bounded(&p, &rel, MAX_SCAN_ALLOW_FILE_BYTES)?;
                loaded.push((rel, text));
            }
            let refs: Vec<(&str, &str)> = loaded
                .iter()
                .map(|(rel, text)| (rel.as_str(), text.as_str()))
                .collect();
            let report = audit_unsafe_leaf_safety_comments(leaf, &refs);
            merged.crates_checked += report.crates_checked;
            merged.unsafe_sites_checked += report.unsafe_sites_checked;
            merged.findings.extend(report.findings);
        }
        if json_out {
            let encoded = serde_json::to_string(&merged)
                .map_err(|e| format!("serialize audit report: {e}"))?;
            println!("{encoded}");
        } else {
            println!(
                "srx-verify miri audit: crates={} unsafe_sites={} findings={}",
                merged.crates_checked,
                merged.unsafe_sites_checked,
                merged.findings.len()
            );
            for f in &merged.findings {
                println!(
                    "  {}:{} [{}] {}",
                    f.rel_path, f.line_no, f.rule_id, f.snippet
                );
            }
        }
        return Ok(if merged.findings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let crate_name = crate_name.ok_or_else(|| "missing --crate for miri mode".to_owned())?;
    let stacked_borrows_exit_code =
        exit_code.ok_or_else(|| "missing --exit-code for miri mode".to_owned())?;
    let stacked_borrows_stderr = match stderr_path {
        Some(p) => read_regular_text_bounded(&p, "stderr", MAX_CLI_FILE_BYTES)?,
        None => String::new(),
    };
    let tree_borrows_advisory_warnings = match tree_stderr_path {
        Some(p) => {
            let raw = read_regular_text_bounded(&p, "tree-stderr", MAX_CLI_FILE_BYTES)?;
            extract_tree_borrows_advisories(&raw)
        }
        None => Vec::new(),
    };
    let (_, recorded_ns) = now_utc_and_ns();
    let eval_utc = eval_utc.unwrap_or_else(|| "2026-01-01T00:00:00Z".to_owned());
    let sample = MiriBoundarySample {
        change_id: ChangeId([0u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        },
        tree_sha384: Sha384Digest([0u8; 48]),
        eval_utc,
        duration_ms: duration_ms.unwrap_or(0),
        crate_name,
        stacked_borrows_exit_code,
        stacked_borrows_stderr,
        tree_borrows_advisory_warnings,
        recorded_ns,
    };
    let report =
        evaluate_miri_boundary(&sample).map_err(|e| format!("miri evaluation failed: {e}"))?;
    if let Some(db_path) = cache_db {
        let cache =
            SqliteVerifyCache::open(&db_path).map_err(|e| format!("cannot open cache DB: {e}"))?;
        let _ = cache
            .insert(&report, recorded_ns)
            .map_err(|e| format!("cannot insert cache report: {e}"))?;
    }
    if json_out {
        let encoded =
            serde_json::to_string(&report).map_err(|e| format!("serialize miri report: {e}"))?;
        println!("{encoded}");
    } else {
        println!(
            "srx-verify miri: crate={} verdict={:?} disposition={:?} findings={}",
            sample.crate_name,
            report.envelope.verdict,
            report.disposition,
            report.findings.len()
        );
    }
    let ok =
        report.disposition == Disposition::ShipEligible && report.envelope.verdict == Verdict::Pass;
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod batch_af_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-verify-cli-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        dir
    }

    #[test]
    fn bounded_readers_enforce_caps_and_reject_symlinks() {
        let dir = temp_dir("readers");
        let ok_file = dir.join("ok.txt");
        fs::write(&ok_file, b"hello").unwrap_or_else(|e| panic!("write ok: {e}"));
        assert_eq!(read_capped_file(&ok_file, 16, "ok"), Ok(b"hello".to_vec()));
        assert_eq!(
            read_regular_text_bounded(&ok_file, "ok", 16),
            Ok("hello".to_owned())
        );
        assert!(read_capped_file(&ok_file, 4, "ok").is_err());
        assert!(read_regular_text_bounded(&ok_file, "ok", 4).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("link.txt");
            symlink(&ok_file, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_capped_file(&link, 16, "link").is_err());
            assert!(read_regular_text_bounded(&link, "link", 16).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_rs_files_under_skips_symlinks_rejects_symlink_root_and_bounds_depth() {
        let dir = temp_dir("audit");
        let real_rs = dir.join("lib.rs");
        fs::write(&real_rs, b"pub fn ok() {}\n").unwrap_or_else(|e| panic!("write rs: {e}"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_rs = dir.join("link.rs");
            symlink(&real_rs, &link_rs).unwrap_or_else(|e| panic!("symlink rs: {e}"));
            let mut found = Vec::new();
            collect_rs_files_under(&dir, &mut found)
                .unwrap_or_else(|e| panic!("collect_rs_files_under: {e}"));
            assert_eq!(found, vec![real_rs.clone()]);

            let link_dir = dir.join("link_root");
            symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
            let mut bad = Vec::new();
            assert!(collect_rs_files_under(&link_dir, &mut bad).is_err());
        }

        // Deep nesting beyond MAX_AUDIT_RS_DEPTH must fail closed.
        let mut deep = dir.join("deep");
        for i in 0..=(MAX_AUDIT_RS_DEPTH + 1) {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap_or_else(|e| panic!("mkdir deep: {e}"));
        let mut deep_out = Vec::new();
        assert!(collect_rs_files_under(&dir.join("deep"), &mut deep_out).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_allow_skips_build_dirs_and_reads_large_rs_files() {
        let dir = temp_dir("scan-allow-large");
        let crates_src = dir.join("crates/demo/src");
        fs::create_dir_all(&crates_src).unwrap_or_else(|e| panic!("mkdir crates_src: {e}"));
        let target_dir = dir.join("crates/demo/target");
        let git_dir = dir.join("crates/demo/.git");
        fs::create_dir_all(&target_dir).unwrap_or_else(|e| panic!("mkdir target: {e}"));
        fs::create_dir_all(&git_dir).unwrap_or_else(|e| panic!("mkdir .git: {e}"));
        fs::write(target_dir.join("gen.rs"), b"pub fn gen() {}\n")
            .unwrap_or_else(|e| panic!("write target: {e}"));
        fs::write(git_dir.join("hook.rs"), b"pub fn hook() {}\n")
            .unwrap_or_else(|e| panic!("write git: {e}"));

        let mut large_body = String::from("pub fn pad() {}\n").repeat(20_000);
        large_body.push_str("#[allow(clippy::disallowed_methods)]\npub fn bad() {}\n");
        assert!(large_body.len() > 256 * 1024);
        let large_rs = crates_src.join("big.rs");
        fs::write(&large_rs, large_body.as_bytes()).unwrap_or_else(|e| panic!("write big: {e}"));

        let mut found = Vec::new();
        collect_rs_files_under(&dir.join("crates"), &mut found)
            .unwrap_or_else(|e| panic!("collect_rs_files_under: {e}"));
        assert_eq!(found, vec![large_rs]);

        let code = run_cli_scan_allow(&["--root".to_owned(), dir.display().to_string()])
            .unwrap_or_else(|e| panic!("run_cli_scan_allow: {e}"));
        assert_eq!(code, ExitCode::from(2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quick_check_failure_reason_keeps_tail_strips_ansi_and_redacts_secret() {
        // A compiler writes to stderr; the Makefile recipe echoes to stdout.
        let stdout = b"building\n";
        let stderr =
            "early note\n\x1b[31merror[E0599]: no method\x1b[0m\nleaked ghp_0123456789012345678901234567890123456789\nerror: could not compile\n"
                .as_bytes();
        let reason = quick_check_failure_reason(stdout, stderr);
        // The real error survives and the terminal escape is gone.
        assert!(
            reason.contains("error[E0599]: no method"),
            "reason: {reason}"
        );
        assert!(!reason.contains('\x1b'), "escape leaked: {reason}");
        // The planted secret never reaches the operator.
        assert!(
            !reason.contains("ghp_0123456789"),
            "secret leaked: {reason}"
        );
        assert!(
            reason.contains("[REDACTED:SRX]"),
            "no redaction marker: {reason}"
        );
        // The reason starts at the first error line and keeps the lines after it.
        assert!(reason.starts_with("error[E0599]"), "reason: {reason}");
        assert!(reason.contains("could not compile"), "reason: {reason}");
    }

    #[test]
    fn quick_check_failure_reason_bounds_very_large_output() {
        let mut big = String::new();
        for i in 0..200_000 {
            big.push_str(&format!("noise line {i} padded with filler text\n"));
        }
        big.push_str("error: the real final failure line\n");
        let reason = quick_check_failure_reason(big.as_bytes(), b"");
        assert!(
            reason.len() <= QUICK_CHECK_REASON_MAX_BYTES + 3,
            "reason not bounded: {} bytes",
            reason.len()
        );
        // The bounded tail keeps the last useful line, not the first noise.
        assert!(
            reason.contains("the real final failure line"),
            "reason: {reason}"
        );
        assert!(!reason.contains("noise line 0 "), "kept the head: {reason}");
    }

    #[test]
    fn quick_check_reason_distinguishes_timeout_and_start_failure() {
        let timeout = quick_check_error_reason("quick-check timed out", 15_000);
        assert_eq!(timeout, "timed out after 15 s");
        // A missing program is a distinct "could not start" reason.
        let Err(missing) = resolve_quick_check_program("srx-definitely-absent-program-xyz") else {
            panic!("a missing program must not resolve");
        };
        let start = quick_check_error_reason(&missing, 15_000);
        assert!(
            start.starts_with("could not start the check:"),
            "start: {start}"
        );
        assert!(start.contains("missing from PATH"), "start: {start}");
        assert_ne!(timeout, start);
    }

    #[test]
    fn quick_check_capture_tail_output_keeps_last_bytes_and_bounds_memory() {
        let data: Vec<u8> = (0..1_000_000u32)
            .map(|i| b'a'.wrapping_add((i % 7) as u8))
            .collect();
        let tail = capture_tail_output(std::io::Cursor::new(data.clone()), 4096);
        assert_eq!(tail.len(), 4096);
        assert_eq!(&tail[..], &data[data.len() - 4096..]);
    }

    #[test]
    fn parse_sha256sums_scrub_and_ct_eq_hardening() {
        let good_hex = "ab".repeat(32);
        let ok =
            parse_sha256sums_file(&format!("{good_hex}  bin/srx\n{good_hex} *share/doc.txt\n"));
        assert!(ok.is_ok());
        assert_eq!(ok.map(|v| v.len()).unwrap_or(0), 2);

        for bad in [
            format!("{good_hex}  foo.tar.gz\n{good_hex}  ./foo.tar.gz\n"),
            format!("{good_hex}  ../escape.bin\n"),
            format!("{good_hex}  /abs/path.bin\n"),
            format!("{good_hex}  C:drive.bin\n"),
            format!("{good_hex}  bad\u{202E}name.bin\n"),
        ] {
            assert!(
                parse_sha256sums_file(&bad).is_err(),
                "expected SHA256SUMS rejection for {bad:?}"
            );
        }

        assert!(ct_eq_32(&[0x5Au8; 32], &[0x5Au8; 32]));
        assert!(!ct_eq_32(&[0x5Au8; 32], &[0x5Bu8; 32]));
        let s = ScrubArray32([0x42u8; 32]);
        assert_eq!(s.0, [0x42u8; 32]);
        drop(s);
    }

    #[test]
    fn batch_av_discover_cli_files_rejects_symlink_root_and_skips_symlinks() {
        let dir = temp_dir("discover");
        let real_file = dir.join("ok.rs");
        fs::write(&real_file, b"pub fn ok() {}\n").unwrap_or_else(|e| panic!("write ok: {e}"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_file = dir.join("link.rs");
            symlink(&real_file, &link_file).unwrap_or_else(|e| panic!("symlink file: {e}"));
            let found =
                discover_cli_files(&dir).unwrap_or_else(|e| panic!("discover_cli_files: {e}"));
            assert_eq!(found, vec!["ok.rs".to_owned()]);

            let link_root = temp_dir("discover-link");
            let sym_ws = link_root.join("sym-ws");
            symlink(&dir, &sym_ws).unwrap_or_else(|e| panic!("symlink root: {e}"));
            assert!(discover_cli_files(&sym_ws).is_err());
            let _ = fs::remove_dir_all(&link_root);
        }

        assert!(!is_safe_cli_rel_path("../escape.rs"));
        assert!(!is_safe_cli_rel_path("/abs.rs"));
        assert!(!is_safe_cli_rel_path("a\u{E0041}b.rs"));
        assert!(is_safe_cli_rel_path("crates/srx-verify/src/main.rs"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lane2_accepts_cargo_mutants_outcomes_over_256kib() {
        let dir = temp_dir("lane2-large-mutants");
        let outcomes_path = dir.join("outcomes.json");
        let padding = "x".repeat(300 * 1024);
        let payload = format!(
            "{{\"outcomes\":[{{\"summary\":\"CaughtMutant\",\"scenario\":{{\"Mutant\":{{\"name\":\"{padding}\"}}}}}}]}}"
        );
        assert!(payload.len() > 256 * 1024);
        fs::write(&outcomes_path, payload.as_bytes()).unwrap_or_else(|e| panic!("write json: {e}"));

        let change_id = "01".repeat(16);
        let tree_oid = "02".repeat(32);
        let raw = read_regular_text_bounded(
            &outcomes_path,
            "cargo-mutants-json",
            MAX_CARGO_MUTANTS_JSON_BYTES,
        )
        .unwrap_or_else(|e| panic!("read >256KiB outcomes.json: {e}"));
        let parsed = parse_cargo_mutants_outcomes(
            &raw,
            ChangeId(parse_hex_exact::<16>(&change_id, "--change-id").unwrap_or([0u8; 16])),
            Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: parse_hex_exact::<32>(&tree_oid, "--tree-oid").unwrap_or([0u8; 32]),
            },
            1,
        )
        .unwrap_or_else(|e| panic!("parse outcomes.json: {e}"));
        assert_eq!(parsed.total_mutants, 1);
        assert_eq!(parsed.killed_mutants, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr0034_verify_cli_rel_path_rejects_fillers_and_tag_chars() {
        for bad in [
            "src/\u{3164}lib.rs",
            "src/\u{FFA0}lib.rs",
            "src/\u{E0001}lib.rs",
            "src/\u{202E}lib.rs",
        ] {
            assert!(!is_safe_cli_rel_path(bad), "expected reject for {bad:?}");
        }
        assert!(is_safe_cli_rel_path("src/lib.rs"));
    }

    #[test]
    fn parse_sha256sums_rejects_duplicates_traversal_and_control_chars() {
        let digest = "a".repeat(64);
        let ok = parse_sha256sums_file(&format!("{digest}  srx-linux.tar.gz\n"));
        assert!(ok.is_ok());

        // Case-insensitive duplicate artifact names must fail closed.
        let dup = format!("{digest}  App.tar.gz\n{}  app.tar.gz\n", "b".repeat(64));
        assert!(parse_sha256sums_file(&dup).is_err());

        // Traversal, absolute paths, backslashes, and control/bidi chars must fail closed.
        for bad_name in [
            "../evil.tar.gz",
            "/etc/passwd",
            "dir\\file.bin",
            "bad\u{202E}name.bin",
            "bad\x1bname.bin",
            "trailing.",
        ] {
            let line = format!("{digest}  {bad_name}\n");
            assert!(
                parse_sha256sums_file(&line).is_err(),
                "expected rejection for {bad_name:?}"
            );
        }
    }
}
