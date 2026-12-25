use srx_docgen::check::Severity;
use srx_docgen::deferred::check_deferred_gate;
use srx_docgen::scan::scan_repo;
use srx_docgen::tokens::audit_sbc_quantized_tokens;
use srx_docgen::{check_all, sync_repo};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("srx-docgen — Synchronize and validate Sharbh documentation.");
    println!();
    println!("Usage:");
    println!("  srx-docgen sync [--repo <path>]   Update guarded sync blocks and Version headers.");
    println!(
        "  srx-docgen check [--repo <path>] [--check-trinity] [--warnings]  Validate docs and rules."
    );
    println!("  srx-docgen stats [--repo <path>]  Print repository facts derived from disk.");
    println!("  srx-docgen deferred-check [--repo <path>] [--base-ref <ref>] [--baseline <n>]");
    println!(
        "  srx-docgen sbc-check [--repo <path>]  Audit post-RGB565 and C8 LUT WCAG/CVD parity (G13)."
    );
    println!("  srx-docgen --help                 Show this help text.");
    println!("  srx-docgen --version              Show tool version.");
}

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn validate_cli_path(val: &str, flag: &str) -> Result<PathBuf, String> {
    if val.is_empty()
        || val
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(format!(
            "invalid {flag} path: empty or contains control/BiDi/invisible characters"
        ));
    }
    Ok(PathBuf::from(val))
}

fn parse_repo_arg(args: &[String]) -> Result<PathBuf, String> {
    let mut repo: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                if repo.is_some() {
                    return Err("duplicate --repo argument".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing path value after --repo".to_owned());
                };
                repo = Some(validate_cli_path(val, "--repo")?);
                i += 2;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    match repo {
        Some(p) => Ok(p),
        None => env::current_dir().map_err(|e| format!("failed to read current dir: {e}")),
    }
}

fn parse_check_args(args: &[String]) -> Result<(PathBuf, bool, bool), String> {
    let mut repo: Option<PathBuf> = None;
    let mut check_trinity = false;
    let mut show_warnings = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                if repo.is_some() {
                    return Err("duplicate --repo argument".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing path value after --repo".to_owned());
                };
                repo = Some(validate_cli_path(val, "--repo")?);
                i += 2;
            }
            "--check-trinity" => {
                check_trinity = true;
                i += 1;
            }
            "--warnings" => {
                show_warnings = true;
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let resolved = match repo {
        Some(p) => p,
        None => env::current_dir().map_err(|e| format!("failed to read current dir: {e}"))?,
    };
    Ok((resolved, check_trinity, show_warnings))
}

fn parse_deferred_args(
    args: &[String],
) -> Result<(PathBuf, Option<String>, Option<usize>), String> {
    let mut repo: Option<PathBuf> = None;
    let mut base_ref: Option<String> = None;
    let mut baseline: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                if repo.is_some() {
                    return Err("duplicate --repo argument".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing path value after --repo".to_owned());
                };
                repo = Some(validate_cli_path(val, "--repo")?);
                i += 2;
            }
            "--base-ref" => {
                if base_ref.is_some() {
                    return Err("duplicate --base-ref argument".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing git ref after --base-ref".to_owned());
                };
                if val.is_empty() {
                    return Err("empty git ref after --base-ref".to_owned());
                }
                base_ref = Some(val.clone());
                i += 2;
            }
            "--baseline" => {
                if baseline.is_some() {
                    return Err("duplicate --baseline argument".to_owned());
                }
                let Some(val) = args.get(i + 1) else {
                    return Err("missing count after --baseline".to_owned());
                };
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid integer after --baseline: {val}"))?;
                baseline = Some(n);
                i += 2;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let resolved = match repo {
        Some(p) => p,
        None => env::current_dir().map_err(|e| format!("failed to read current dir: {e}"))?,
    };
    Ok((resolved, base_ref, baseline))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_help();
        return ExitCode::FAILURE;
    };

    match cmd.as_str() {
        "--help" | "-h" | "help" => {
            if args.len() != 1 {
                eprintln!("ERROR: unexpected arguments after '{}'", args[0]);
                return ExitCode::FAILURE;
            }
            print_help();
            ExitCode::SUCCESS
        }
        "--version" | "-V" => {
            if args.len() != 1 {
                eprintln!("ERROR: unexpected arguments after '{}'", args[0]);
                return ExitCode::FAILURE;
            }
            println!("srx-docgen {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "sync" => {
            let repo = match parse_repo_arg(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match sync_repo(&repo) {
                Ok((_facts, modified)) => {
                    for path in modified {
                        println!("{path}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: sync failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "check" => {
            let (repo, check_trinity, show_warnings) = match parse_check_args(&args[1..]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match check_all(&repo) {
                Ok((facts, mut violations)) => {
                    if check_trinity {
                        match srx_docgen::check::check_trinity_links(&repo) {
                            Ok(extra) => violations.extend(extra),
                            Err(e) => {
                                eprintln!("ERROR: trinity check failed: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    let error_count = violations
                        .iter()
                        .filter(|v| v.severity == Severity::Error)
                        .count();
                    let warning_count = violations
                        .iter()
                        .filter(|v| v.severity == Severity::Warning)
                        .count();
                    for v in &violations {
                        if v.severity == Severity::Warning {
                            if show_warnings {
                                eprintln!("WARN {}:{} [{}] {}", v.file, v.line, v.code, v.message);
                            }
                        } else {
                            eprintln!("{}:{} [{}] {}", v.file, v.line, v.code, v.message);
                        }
                    }
                    if !show_warnings && warning_count > 0 {
                        eprintln!(
                            "NOTE: {warning_count} advisory warning(s) suppressed (pass --warnings to list)."
                        );
                    }
                    if error_count == 0 {
                        println!(
                            "OK: version={} dossiers={} ({}/{}/{}/{}) crates={} ({}) specs={} adrs={} principles={} features={} ({} sub) papers={} scripts={}",
                            facts.version,
                            facts.dossiers.total,
                            facts.dossiers.supersede,
                            facts.dossiers.foundation,
                            facts.dossiers.interop,
                            facts.dossiers.disqualified,
                            facts.roadmap.total,
                            facts.roadmap.partition_label(),
                            facts.spec_count,
                            facts.adrs.len(),
                            facts.principles.len(),
                            facts.feature_doc_count,
                            facts.subsystem_spec_count,
                            facts.paper_count,
                            facts.scripts.len()
                        );
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("FAIL: {error_count} documentation violation(s).");
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("ERROR: check failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "deferred-check" => cmd_deferred_check(&args[1..]),
        "sbc-check" => cmd_sbc_check(&args[1..]),
        "stats" => {
            let repo = match parse_repo_arg(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match scan_repo(&repo) {
                Ok(facts) => {
                    println!("version: {}", facts.version);
                    println!("workspace_members: {}", facts.workspace_members.join(", "));
                    println!(
                        "dossiers: {} (Supersede: {}, Foundation: {}, Interop: {}, Disqualified: {}, missing: {})",
                        facts.dossiers.total,
                        facts.dossiers.supersede,
                        facts.dossiers.foundation,
                        facts.dossiers.interop,
                        facts.dossiers.disqualified,
                        facts.dossiers.missing_verdict_paths.len()
                    );
                    println!(
                        "roadmap: {} ({}; self-host 0C: {})",
                        facts.roadmap.total,
                        facts.roadmap.partition_label(),
                        facts.roadmap.self_host_checkpoint
                    );
                    println!("specs: {}", facts.spec_count);
                    println!("adrs: {}", facts.adrs.len());
                    println!(
                        "features: {} ({} subsystem specs)",
                        facts.feature_doc_count, facts.subsystem_spec_count
                    );
                    println!(
                        "research: {} papers, {} topic briefs",
                        facts.paper_count, facts.topic_brief_count
                    );
                    println!("scripts: {}", facts.scripts.len());
                    match &facts.tokens {
                        Some(Ok(t)) => {
                            let short: String = t.schema_sha256.chars().take(12).collect();
                            println!("tokens: {} themes (sha256: {short})", t.themes.len());
                        }
                        Some(Err(errs)) => {
                            println!("tokens: parse_error ({} issue(s))", errs.len());
                        }
                        None => {}
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: stats failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("ERROR: unknown command: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn cmd_sbc_check(args: &[String]) -> ExitCode {
    let repo = match parse_repo_arg(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };
    let facts = match scan_repo(&repo) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("ERROR: sbc-check failed scanning repo: {e}");
            return ExitCode::FAILURE;
        }
    };
    let Some(tokens_res) = facts.tokens.as_ref() else {
        eprintln!("ERROR: sbc-check found no brand/tokens.toml.");
        return ExitCode::FAILURE;
    };
    let tokens = match tokens_res {
        Ok(t) => t,
        Err(errs) => {
            eprintln!(
                "ERROR: sbc-check failed parsing brand tokens ({} issue(s)).",
                errs.len()
            );
            return ExitCode::FAILURE;
        }
    };
    let report = match audit_sbc_quantized_tokens(tokens) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: G13 sbc-check failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut rgb565_errors = 0usize;
    let mut c8_errors = 0usize;
    for d in &report.rgb565_diagnostics {
        if d.severity == Severity::Error {
            rgb565_errors += 1;
            eprintln!("rgb565 {}:{} [{}] {}", d.file, d.line, d.code, d.message);
        } else {
            eprintln!(
                "WARN rgb565 {}:{} [{}] {}",
                d.file, d.line, d.code, d.message
            );
        }
    }
    for d in &report.c8_diagnostics {
        if d.severity == Severity::Error {
            c8_errors += 1;
            eprintln!("c8 {}:{} [{}] {}", d.file, d.line, d.code, d.message);
        } else {
            eprintln!("WARN c8 {}:{} [{}] {}", d.file, d.line, d.code, d.message);
        }
    }
    if rgb565_errors > 0 || c8_errors > 0 {
        eprintln!("FAIL: G13 sbc-check found rgb565_errors={rgb565_errors} c8_errors={c8_errors}.");
        return ExitCode::FAILURE;
    }
    println!(
        "OK: G13 sbc-check themes={} max_c8_lut={}/256 rgb565_errors=0 c8_errors=0",
        report.theme_count, report.max_c8_lut_entries
    );
    ExitCode::SUCCESS
}

fn cmd_deferred_check(args: &[String]) -> ExitCode {
    let (repo, base_ref, baseline) = match parse_deferred_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };

    match check_deferred_gate(&repo, base_ref.as_deref(), baseline) {
        Ok(res) if res.passed => {
            let tag = if res.adr_recorded {
                "OK (ADR-recorded)"
            } else {
                "OK"
            };
            println!(
                "{tag}: deferred open={} closed={} total={} (baseline={})",
                res.current.open_rows,
                res.current.closed_rows,
                res.current.total_rows,
                res.baseline_open
            );
            ExitCode::SUCCESS
        }
        Ok(res) => {
            eprintln!(
                "FAIL [DEFERRED_REGRESSION]: DEFERRED.md open rows increased from {} to {} without an ADR in adr/*.md.",
                res.baseline_open, res.current.open_rows
            );
            ExitCode::FAILURE
        }
        Err(msg) => {
            eprintln!("ERROR: deferred-check failed: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn repo_and_check_args_reject_empty_invisible_and_duplicate_paths() {
        assert!(parse_repo_arg(&args(&["--repo", ""])).is_err());
        assert!(parse_repo_arg(&args(&["--repo", "/tmp/a\u{202E}b"])).is_err());
        assert!(parse_repo_arg(&args(&["--repo", "/tmp/a\u{E0001}b"])).is_err());
        assert!(parse_repo_arg(&args(&["--repo", "/tmp/a", "--repo", "/tmp/b"])).is_err());
        assert_eq!(
            parse_repo_arg(&args(&["--repo", "/tmp/repo"])),
            Ok(PathBuf::from("/tmp/repo"))
        );

        assert!(parse_check_args(&args(&["--repo", "", "--check-trinity"])).is_err());
        assert!(parse_check_args(&args(&["--repo", "/tmp/a", "--repo", "/tmp/b"])).is_err());
        assert_eq!(
            parse_check_args(&args(&["--repo", "/tmp/repo", "--check-trinity"])),
            Ok((PathBuf::from("/tmp/repo"), true, false))
        );
        assert_eq!(
            parse_check_args(&args(&[
                "--repo",
                "/tmp/repo",
                "--check-trinity",
                "--warnings",
            ])),
            Ok((PathBuf::from("/tmp/repo"), true, true))
        );
    }

    #[test]
    fn deferred_args_reject_empty_and_duplicate_flags() {
        assert!(parse_deferred_args(&args(&["--base-ref", ""])).is_err());
        assert!(
            parse_deferred_args(&args(&["--base-ref", "HEAD~1", "--base-ref", "HEAD~2"])).is_err()
        );
        assert!(parse_deferred_args(&args(&["--baseline", "1", "--baseline", "2"])).is_err());
        assert!(parse_deferred_args(&args(&["--repo", ""])).is_err());
        assert_eq!(
            parse_deferred_args(&args(&[
                "--repo",
                "/tmp/repo",
                "--base-ref",
                "HEAD~1",
                "--baseline",
                "0",
            ])),
            Ok((
                PathBuf::from("/tmp/repo"),
                Some("HEAD~1".to_owned()),
                Some(0)
            ))
        );
    }
}
