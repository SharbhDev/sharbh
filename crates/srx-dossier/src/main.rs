use srx_dossier::audit::{
    CheckOptions, audit_repo, check_dossiers_with_check_options, summarize_audits,
};
use srx_dossier::discover::discover_repo;
use srx_dossier::queue::{TierFilter, build_queue_with_filters, queue_to_json};
use srx_dossier::refresh::{RefreshOptions, refresh_repo};
use srx_dossier::scaffold::{ScaffoldOptions, scaffold_dossier};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("srx-dossier — Audit, refresh, discover, and scaffold design dossiers.");
    println!();
    println!("Usage:");
    println!("  srx-dossier audit [--repo <path>] [--tier <tier>] [--json]");
    println!(
        "  srx-dossier queue [--repo <path>] [--tier <tier>] [--below <score>] [--missing-product-depth] [--missing-frameworks] [--limit <n>] [--json]"
    );
    println!(
        "  srx-dossier refresh [--repo <path>] [--tier <tier>] [--slug <slug>] [--limit <n>] [--offline] [--write] [--dry-run]"
    );
    println!("  srx-dossier discover [--repo <path>] [--offline] [--limit <n>]");
    println!(
        "  srx-dossier scaffold <slug> --verdict <verdict> [--track <text>] [--github <owner/repo>] [--title <text>] [--offline] [--repo <path>]"
    );
    println!(
        "  srx-dossier check [--repo <path>] [--min-tier1-score <score>] [--require-frameworks] [--min-score <score>] [--require-build-grade] [--require-all-frameworks] [--strict]"
    );
    println!("  srx-dossier --help");
    println!("  srx-dossier --version");
    println!();
    println!("Tiers: all | tier1 | supersede | foundation | interop | disqualified | clusters");
    println!("Verdicts: Supersede | Foundation | Interop | Disqualified");
}

fn default_repo() -> Result<PathBuf, String> {
    env::current_dir().map_err(|e| format!("failed to read current directory: {e}"))
}

fn is_unsafe_cli_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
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

fn sanitize_terminal_text(raw: &str) -> String {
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
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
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
            '\r' | '\n' | '\t' => out.push(' '),
            c if is_unsafe_cli_char(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    let val = args
        .get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value after {flag}"))?;
    if val.chars().any(is_unsafe_cli_char) {
        return Err(format!("invalid control or invisible characters in {flag}"));
    }
    Ok(val)
}

fn parse_score_bound(raw: &str, flag: &str) -> Result<u32, String> {
    let val = raw
        .parse::<u32>()
        .map_err(|_| format!("invalid {flag}: {raw}"))?;
    if val > 100 {
        return Err(format!("{flag} must be between 0 and 100, got {val}"));
    }
    Ok(val)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_help();
        return ExitCode::FAILURE;
    };
    let rest = &args[1..];
    let res = match cmd.as_str() {
        "-h" | "--help" | "help" => {
            if !rest.is_empty() {
                Err(format!("unexpected argument: {}", rest[0]))
            } else {
                print_help();
                Ok(())
            }
        }
        "-V" | "--version" => {
            if !rest.is_empty() {
                Err(format!("unexpected argument: {}", rest[0]))
            } else {
                println!("srx-dossier {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
        }
        "audit" => cmd_audit(rest),
        "queue" => cmd_queue(rest),
        "refresh" => cmd_refresh(rest),
        "discover" => cmd_discover(rest),
        "scaffold" => cmd_scaffold(rest),
        "check" => cmd_check(rest),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {}", sanitize_terminal_text(&msg));
            ExitCode::FAILURE
        }
    }
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut tier = TierFilter::All;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = PathBuf::from(next_val(args, &mut i, "--repo")?),
            "--tier" => tier = TierFilter::parse(next_val(args, &mut i, "--tier")?)?,
            "--json" => as_json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let all = audit_repo(&repo)?;
    let filtered: Vec<_> = all.into_iter().filter(|a| tier.matches(a)).collect();
    let s = summarize_audits(&filtered);
    if as_json {
        println!(
            "{{\n  \"total\": {},\n  \"avg_score\": {},\n  \"deep\": {},\n  \"moderate\": {},\n  \"shallow\": {},\n  \"stub\": {},\n  \"with_urls\": {},\n  \"with_upstream_repo\": {},\n  \"with_research_block\": {},\n  \"with_surface_table\": {},\n  \"with_primary_sources\": {},\n  \"with_mermaid\": {},\n  \"with_release_notes\": {},\n  \"with_settings_schema\": {},\n  \"with_workflow_analysis\": {},\n  \"build_grade\": {},\n  \"with_swot\": {},\n  \"with_stride\": {},\n  \"with_competitive_tco\": {},\n  \"with_jtbd_switching\": {},\n  \"with_fmea\": {},\n  \"with_gtm_strategy\": {},\n  \"strategic_grade\": {},\n  \"tier1_count\": {},\n  \"tier1_avg_score\": {},\n  \"tier1_below_85\": {}\n}}",
            s.total,
            s.avg_score,
            s.deep,
            s.moderate,
            s.shallow,
            s.stub,
            s.with_urls,
            s.with_upstream_repo,
            s.with_research_block,
            s.with_surface_table,
            s.with_primary_sources,
            s.with_mermaid,
            s.with_release_notes,
            s.with_settings_schema,
            s.with_workflow_analysis,
            s.build_grade,
            s.with_swot,
            s.with_stride,
            s.with_competitive_tco,
            s.with_jtbd_switching,
            s.with_fmea,
            s.with_gtm_strategy,
            s.strategic_grade,
            s.tier1_count,
            s.tier1_avg_score,
            s.tier1_below_85
        );
    } else {
        println!(
            "Audit: total={} avg_score={}/100 | Deep={} Moderate={} Shallow={} Stub={}",
            s.total, s.avg_score, s.deep, s.moderate, s.shallow, s.stub
        );
        println!(
            "Coverage: urls={}/{} upstream_repo={}/{} research_block={}/{} surface_table={}/{} primary_sources={}/{} mermaid={}/{}",
            s.with_urls,
            s.total,
            s.with_upstream_repo,
            s.total,
            s.with_research_block,
            s.total,
            s.with_surface_table,
            s.total,
            s.with_primary_sources,
            s.total,
            s.with_mermaid,
            s.total
        );
        println!(
            "Product Depth: release_notes={}/{} settings_schema={}/{} workflow_analysis={}/{} build_grade={}/{}",
            s.with_release_notes,
            s.total,
            s.with_settings_schema,
            s.total,
            s.with_workflow_analysis,
            s.total,
            s.build_grade,
            s.total
        );
        println!(
            "Strategic Frameworks: swot={}/{} stride={}/{} competitive_tco={}/{} jtbd_switching={}/{} fmea={}/{} gtm={}/{} strategic_grade={}/{}",
            s.with_swot,
            s.total,
            s.with_stride,
            s.total,
            s.with_competitive_tco,
            s.total,
            s.with_jtbd_switching,
            s.total,
            s.with_fmea,
            s.total,
            s.with_gtm_strategy,
            s.total,
            s.strategic_grade,
            s.total
        );
        if s.tier1_count > 0 {
            println!(
                "Tier-1: count={} avg_score={}/100 below_85={}",
                s.tier1_count, s.tier1_avg_score, s.tier1_below_85
            );
        }
    }
    Ok(())
}

fn cmd_queue(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut tier = TierFilter::All;
    let mut below: Option<u32> = None;
    let mut missing_product_depth = false;
    let mut missing_frameworks = false;
    let mut limit = 25usize;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = PathBuf::from(next_val(args, &mut i, "--repo")?),
            "--tier" => tier = TierFilter::parse(next_val(args, &mut i, "--tier")?)?,
            "--below" => {
                let raw = next_val(args, &mut i, "--below")?;
                below = Some(parse_score_bound(raw, "--below")?);
            }
            "--missing-product-depth" => missing_product_depth = true,
            "--missing-frameworks" => missing_frameworks = true,
            "--limit" => {
                let raw = next_val(args, &mut i, "--limit")?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit: {raw}"))?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let audits = audit_repo(&repo)?;
    let items = build_queue_with_filters(
        &audits,
        tier,
        below,
        missing_product_depth,
        missing_frameworks,
        limit,
    );
    if as_json {
        print!("{}", queue_to_json(&items));
    } else {
        for a in items {
            let t1 = if a.is_tier1 { "T1" } else { "  " };
            let repo_label = a.upstream_repo.as_deref().unwrap_or("-");
            let gaps = a
                .issues
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            println!(
                "{t1} {:3}/100 {:8} {:12} {:26} {:30} {}",
                a.score,
                a.grade.as_str(),
                sanitize_terminal_text(&a.verdict),
                sanitize_terminal_text(&a.slug),
                sanitize_terminal_text(repo_label),
                sanitize_terminal_text(&gaps)
            );
        }
    }
    Ok(())
}

fn cmd_refresh(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut opts = RefreshOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = PathBuf::from(next_val(args, &mut i, "--repo")?),
            "--tier" => opts.tier = TierFilter::parse(next_val(args, &mut i, "--tier")?)?,
            "--slug" => opts.slug = Some(next_val(args, &mut i, "--slug")?.to_owned()),
            "--limit" => {
                let raw = next_val(args, &mut i, "--limit")?;
                opts.limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit: {raw}"))?;
            }
            "--offline" => opts.offline = true,
            "--write" => opts.write = true,
            "--dry-run" => opts.dry_run = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let report = refresh_repo(&repo, &opts)?;
    let mode = if opts.offline { "offline" } else { "online" };
    println!(
        "OK: refresh ({mode}) checked={} live={} local={} cache={} 304={} updated={} warnings={}",
        report.checked,
        report.refreshed_live,
        report.refreshed_local,
        report.refreshed_cache,
        report.cache_hits_304,
        report.files_updated,
        report.warnings.len()
    );
    for w in report.warnings.iter().take(40) {
        println!("  WARN: {}", sanitize_terminal_text(w));
    }
    if report.warnings.len() > 40 {
        println!("  ... and {} more warning(s)", report.warnings.len() - 40);
    }
    Ok(())
}

fn cmd_discover(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut offline = false;
    let mut limit = 30usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = PathBuf::from(next_val(args, &mut i, "--repo")?),
            "--offline" => offline = true,
            "--limit" => {
                let raw = next_val(args, &mut i, "--limit")?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit: {raw}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let report = discover_repo(&repo, offline, limit)?;
    let mode = if offline { "offline" } else { "online" };
    println!(
        "OK: discover ({mode}) sources={} cataloged={} aliases={} excluded={} broken_links={} candidates={}",
        report.sources_parsed,
        report.cataloged_repos,
        report.alias_entries,
        report.excluded_entries,
        report.broken_links.len(),
        report.candidates.len()
    );
    for b in &report.broken_links {
        println!("  BROKEN: {}", sanitize_terminal_text(b));
    }
    for c in &report.candidates {
        let stars = c
            .stars
            .map(|n| format!("{n}*"))
            .unwrap_or_else(|| "-".to_owned());
        let lic = c.license.as_deref().unwrap_or("-");
        println!(
            "  NEW: {:36} {:8} {:12} [{}]",
            sanitize_terminal_text(&c.repo),
            stars,
            sanitize_terminal_text(lic),
            sanitize_terminal_text(&c.source)
        );
    }
    for w in report.warnings.iter().take(10) {
        println!("  WARN: {}", sanitize_terminal_text(w));
    }
    if !report.broken_links.is_empty() {
        return Err(format!(
            "{} broken alias link(s) in dossiers/sources.md",
            report.broken_links.len()
        ));
    }
    Ok(())
}

fn cmd_scaffold(args: &[String]) -> Result<(), String> {
    let Some(slug) = args.first() else {
        return Err("missing <slug> argument for scaffold".to_owned());
    };
    let mut repo = default_repo()?;
    let mut verdict: Option<String> = None;
    let mut track = "Section 2. Multi-Agent Orchestrators & Worktree Control Planes".to_owned();
    let mut github: Option<String> = None;
    let mut title: Option<String> = None;
    let mut offline = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = PathBuf::from(next_val(args, &mut i, "--repo")?),
            "--verdict" => verdict = Some(next_val(args, &mut i, "--verdict")?.to_owned()),
            "--track" => track = next_val(args, &mut i, "--track")?.to_owned(),
            "--github" => github = Some(next_val(args, &mut i, "--github")?.to_owned()),
            "--title" => title = Some(next_val(args, &mut i, "--title")?.to_owned()),
            "--offline" => offline = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let verdict = verdict.ok_or_else(|| {
        "missing required --verdict <Supersede|Foundation|Interop|Disqualified>".to_owned()
    })?;
    let path = scaffold_dossier(
        &repo,
        &ScaffoldOptions {
            slug: slug.clone(),
            verdict,
            track,
            repo: github,
            title,
            offline,
        },
    )?;
    println!("OK: scaffolded {}", path.display());
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut opts = CheckOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = PathBuf::from(next_val(args, &mut i, "--repo")?),
            "--min-tier1-score" => {
                let raw = next_val(args, &mut i, "--min-tier1-score")?;
                opts.min_tier1_score = Some(parse_score_bound(raw, "--min-tier1-score")?);
            }
            "--require-frameworks" => opts.require_frameworks_tier1 = true,
            "--min-score" => {
                let raw = next_val(args, &mut i, "--min-score")?;
                opts.min_all_score = Some(parse_score_bound(raw, "--min-score")?);
            }
            "--require-build-grade" => opts.require_all_build_grade = true,
            "--require-all-frameworks" => {
                opts.require_all_strategic_grade = true;
                opts.require_frameworks_tier1 = true;
            }
            "--strict" => {
                let s = CheckOptions::strict();
                opts.min_all_score = s.min_all_score;
                opts.require_all_build_grade = s.require_all_build_grade;
                opts.require_all_strategic_grade = s.require_all_strategic_grade;
                opts.require_frameworks_tier1 = s.require_frameworks_tier1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let violations = check_dossiers_with_check_options(&repo, opts)?;
    if violations.is_empty() {
        let mut labels = Vec::new();
        if let Some(n) = opts.min_tier1_score {
            labels.push(format!(" min_tier1={n}"));
        }
        if opts.require_frameworks_tier1 {
            labels.push(" require_frameworks=true".to_owned());
        }
        if let Some(n) = opts.min_all_score {
            labels.push(format!(" min_score={n}"));
        }
        if opts.require_all_build_grade {
            labels.push(" build_grade=true".to_owned());
        }
        if opts.require_all_strategic_grade {
            labels.push(" strategic_grade=true".to_owned());
        }
        println!("OK: dossier check passed{}", labels.join(""));
        Ok(())
    } else {
        for v in &violations {
            eprintln!(
                "{}:{} [{}] {}",
                sanitize_terminal_text(&v.file),
                v.line,
                sanitize_terminal_text(v.code),
                sanitize_terminal_text(&v.message)
            );
        }
        Err(format!("{} dossier violation(s)", violations.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_strips_escapes_and_invisibles() {
        let dirty = "ok\x1b[31m\x1b]0;spoof\x07\u{009B}2J\u{202E}\u{E0001}end";
        assert_eq!(sanitize_terminal_text(dirty), "okend");
    }

    #[test]
    fn next_val_and_score_bound_reject_controls_and_out_of_range_scores() {
        let args = vec!["--slug".to_owned(), "bad\u{202E}slug".to_owned()];
        let mut idx = 0;
        assert!(next_val(&args, &mut idx, "--slug").is_err());

        assert_eq!(parse_score_bound("0", "--below").ok(), Some(0));
        assert_eq!(parse_score_bound("100", "--below").ok(), Some(100));
        assert!(parse_score_bound("101", "--below").is_err());
        assert!(parse_score_bound("abc", "--below").is_err());
    }
}
