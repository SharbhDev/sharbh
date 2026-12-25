use srx_research::check::{RECENT_CUTOFF_YEAR, published_year};
use srx_research::json::JsonValue;
use srx_research::model::SharbhRelation;
use srx_research::{
    BatchObservation, CATALOG_REL_PATH, Catalog, CoverageCheckOptions, PaperRecord, RejectedRecord,
    ResearchCheckOptions, StoppingRuleConfig, SweptWindow, audit_repo_citations,
    audit_repo_coverage_with_options, check_ledger_due, check_repo, check_repo_with_options,
    evaluate_stopping_rule, fetch_paper, query_arxiv, query_openalex, read_version,
    resolve_arxiv_ids, resolve_crossref_doi, resolve_rfc, today_utc, write_rendered_views,
};
use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("srx-research — Manage Sharbh academic literature catalog, receipts, and views.");
    println!();
    println!("Usage:");
    println!(
        "  srx-research query --substrate arxiv|openalex --query <q> [--domain <d>] [--max <n>] [--sort date|relevance] [--repo <path>]"
    );
    println!("  srx-research resolve --id <id1,id2|doi|rfc:NNNN> [--domain <d>] [--repo <path>]");
    println!(
        "  srx-research fetch [--id <canonical-id> | --domain <d> | --all] [--write-digests] [--repo <path>]"
    );
    println!("  srx-research admit --file <paper-or-array.json> [--repo <path>]");
    println!(
        "  srx-research reject --id <canonical-id> --title <t> --url <u> --domain <d> --code <reason_code> --reason <text> [--repo <path>]"
    );
    println!(
        "  srx-research record-sweep --from <YYYY-MM-DD> --to <YYYY-MM-DD> --battery full|targeted|seed --domains <d1,d2|all> --hits <n> --admitted <n> --rejected <n> --notes <text> [--repo <path>]"
    );
    println!("  srx-research due --class <source-class> --query <q> [--repo <path>]");
    println!(
        "  srx-research stop-eval --batches <eval:admit,...> --axes <axis=count,...> [--min-queries <n>] [--max-queries <n>] [--window-k <n>] [--threshold <f>] [--deferred <reason>] [--exhausted]"
    );
    println!("  srx-research render [--repo <path>]");
    println!(
        "  srx-research check [--repo <path>] [--min-domain-papers <n>] [--min-peer-reviewed <n>] [--min-recent <n>] [--min-adopt <n>] [--min-validate <n>] [--min-baseline <n>] [--min-multi-claim <n>] [--min-cached-pdf <n>] [--min-threat <n>] [--min-counterpoint <n>] [--require-threat-axis] [--require-counterpoint-axis] [--strict]"
    );
    println!("  srx-research audit-citations [--repo <path>]");
    println!(
        "  srx-research audit-coverage [--repo <path>] [--require-spec-evidence] [--require-feature-evidence] [--require-adr-evidence] [--require-principle-evidence] [--require-design-evidence] [--min-cited-pct <n>] [--min-domain-cited-pct <n>] [--strict] [--json]"
    );
    println!("  srx-research sync [--repo <path>]");
    println!("  srx-research stats [--repo <path>] [--json]");
}

fn default_repo() -> Result<PathBuf, String> {
    env::current_dir().map_err(|e| format!("failed to read current directory: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_help();
        return ExitCode::FAILURE;
    };
    let rest = &args[1..];
    let result = match cmd.as_str() {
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
                println!("srx-research {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
        }
        "query" => cmd_query(rest),
        "resolve" => cmd_resolve(rest),
        "fetch" => cmd_fetch(rest),
        "admit" => cmd_admit(rest),
        "reject" => cmd_reject(rest),
        "record-sweep" => cmd_record_sweep(rest),
        "due" => cmd_due(rest),
        "stop-eval" => cmd_stop_eval(rest),
        "render" => cmd_render(rest),
        "check" => cmd_check(rest),
        "audit-citations" => cmd_audit_citations(rest),
        "audit-coverage" => cmd_audit_coverage(rest),
        "sync" => cmd_sync(rest),
        "stats" => cmd_stats(rest),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {}", srx_research::sanitize_terminal_text(&msg));
            ExitCode::FAILURE
        }
    }
}

const MAX_QUERY_RESULTS: usize = 500;

fn is_forbidden_cli_char(c: char) -> bool {
    c.is_control()
        || matches!(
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

fn parse_cli_path(raw: &str, flag: &str) -> Result<PathBuf, String> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.len() > 4_096
        || raw.chars().any(is_forbidden_cli_char)
    {
        return Err(format!(
            "invalid {flag}: path must be non-empty, unpadded, and free of control/invisible chars"
        ));
    }
    Ok(PathBuf::from(raw))
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn cmd_query(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut substrate = "arxiv".to_owned();
    let mut query: Option<String> = None;
    let mut domain = "general".to_owned();
    let mut max_results = 10usize;
    let mut sort_by = "relevance".to_owned();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--substrate" => substrate = next_val(args, &mut i, "--substrate")?.to_owned(),
            "--query" => query = Some(next_val(args, &mut i, "--query")?.to_owned()),
            "--domain" => domain = next_val(args, &mut i, "--domain")?.to_owned(),
            "--max" => {
                let raw = next_val(args, &mut i, "--max")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max: {raw}"))?;
                if parsed == 0 || parsed > MAX_QUERY_RESULTS {
                    return Err(format!(
                        "--max must be between 1 and {MAX_QUERY_RESULTS}: {raw}"
                    ));
                }
                max_results = parsed;
            }
            "--sort" => sort_by = next_val(args, &mut i, "--sort")?.to_owned(),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let q = query.ok_or_else(|| "missing --query".to_owned())?;
    let (papers, receipt_id) = match substrate.as_str() {
        "arxiv" => query_arxiv(&repo, &q, &domain, max_results, &sort_by)?,
        "openalex" => query_openalex(&repo, &q, &domain, max_results)?,
        other => return Err(format!("unsupported --substrate: {other}")),
    };
    let mut out = JsonValue::empty_object();
    out.set("receipt_id", JsonValue::String(receipt_id));
    out.set("count", JsonValue::Int(papers.len() as i64));
    out.set(
        "results",
        JsonValue::Array(papers.iter().map(|p| p.to_json()).collect()),
    );
    print!("{}", out.to_pretty_string());
    Ok(())
}

fn cmd_resolve(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut id_arg: Option<String> = None;
    let mut domain = "general".to_owned();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--id" => id_arg = Some(next_val(args, &mut i, "--id")?.to_owned()),
            "--domain" => domain = next_val(args, &mut i, "--domain")?.to_owned(),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let raw_id = id_arg.ok_or_else(|| "missing --id".to_owned())?;
    let (papers, receipt_id) = if raw_id.starts_with("rfc:") || raw_id.starts_with("RFC") {
        let (p, r) = resolve_rfc(&repo, &raw_id, &domain)?;
        (vec![p], r)
    } else if raw_id.starts_with("doi:")
        || raw_id.starts_with("10.")
        || raw_id.starts_with("https://doi.org/")
    {
        let (p, r) = resolve_crossref_doi(&repo, &raw_id, &domain)?;
        (vec![p], r)
    } else {
        let ids: Vec<String> = raw_id
            .split(',')
            .map(|s| s.trim().trim_start_matches("arxiv:").to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        resolve_arxiv_ids(&repo, &ids, &domain)?
    };
    let mut out = JsonValue::empty_object();
    out.set("receipt_id", JsonValue::String(receipt_id));
    out.set("count", JsonValue::Int(papers.len() as i64));
    out.set(
        "results",
        JsonValue::Array(papers.iter().map(|p| p.to_json()).collect()),
    );
    print!("{}", out.to_pretty_string());
    Ok(())
}

fn cmd_fetch(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut id_filter: Option<String> = None;
    let mut domain_filter: Option<String> = None;
    let mut fetch_all = false;
    let mut write_digests = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--id" => id_filter = Some(next_val(args, &mut i, "--id")?.to_owned()),
            "--domain" => domain_filter = Some(next_val(args, &mut i, "--domain")?.to_owned()),
            "--all" => fetch_all = true,
            "--write-digests" => write_digests = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if id_filter.is_none() && domain_filter.is_none() && !fetch_all {
        return Err("pass --id <canonical-id>, --domain <slug>, or --all".to_owned());
    }
    let catalog_path = repo.join(CATALOG_REL_PATH);
    let mut catalog = Catalog::load(&catalog_path)?;
    let mut fetched = 0usize;
    let mut digests_updated = 0usize;
    for paper in &mut catalog.papers {
        if let Some(id) = &id_filter
            && paper.canonical_id != *id
            && paper.pinned_id != *id
        {
            continue;
        }
        if let Some(d) = &domain_filter
            && paper.domain != *d
        {
            continue;
        }
        if paper.pdf_url.is_none() {
            continue;
        }
        let outcome = fetch_paper(&repo, paper)?;
        fetched += 1;
        if write_digests {
            let mut changed = false;
            if paper.cache_pdf_sha256.as_deref() != Some(outcome.pdf_sha256.as_str()) {
                paper.cache_pdf_sha256 = Some(outcome.pdf_sha256.clone());
                changed = true;
            }
            if outcome.text_sha256.is_some() && paper.cache_text_sha256 != outcome.text_sha256 {
                paper.cache_text_sha256 = outcome.text_sha256.clone();
                changed = true;
            }
            if changed {
                digests_updated += 1;
            }
        }
        println!(
            "OK: {} pdf_sha256={} text_sha256={} extractor={}",
            outcome.canonical_id,
            outcome.pdf_sha256,
            outcome.text_sha256.as_deref().unwrap_or("none"),
            outcome.extractor.as_deref().unwrap_or("none"),
        );
        if let Some(w) = outcome.warning {
            eprintln!("WARN: {}", srx_research::sanitize_terminal_text(&w));
        }
    }
    if write_digests && digests_updated > 0 {
        catalog.updated = today_utc();
        catalog.save(&catalog_path)?;
        println!("--- updated digests for {digests_updated} paper(s) in {CATALOG_REL_PATH}");
    }
    println!("--- fetched {fetched} paper(s) into .srx/research-cache/");
    Ok(())
}

fn cmd_admit(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut file_arg: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--file" => {
                file_arg = Some(parse_cli_path(next_val(args, &mut i, "--file")?, "--file")?)
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let path = file_arg.ok_or_else(|| "missing --file".to_owned())?;
    let raw = srx_research::read_bounded_utf8_file(&path, 16 * 1024 * 1024)?;
    let parsed =
        JsonValue::parse(&raw).map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    let entries: Vec<PaperRecord> = match parsed {
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in &items {
                out.push(PaperRecord::from_json(item)?);
            }
            out
        }
        obj @ JsonValue::Object(_) => vec![PaperRecord::from_json(&obj)?],
        _ => return Err("expected a JSON object or array of PaperRecord objects".to_owned()),
    };
    let catalog_path = repo.join(CATALOG_REL_PATH);
    let mut catalog = Catalog::load(&catalog_path)?;
    let mut admitted = 0usize;
    for paper in entries {
        let cid = paper.canonical_id.clone();
        catalog.admit_paper(&repo, paper)?;
        admitted += 1;
        println!("OK: admitted {cid}");
    }
    catalog.save(&catalog_path)?;
    println!("--- admitted {admitted} paper(s) into {CATALOG_REL_PATH}");
    Ok(())
}

fn cmd_reject(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut url: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut code: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--id" => id = Some(next_val(args, &mut i, "--id")?.to_owned()),
            "--title" => title = Some(next_val(args, &mut i, "--title")?.to_owned()),
            "--url" => url = Some(next_val(args, &mut i, "--url")?.to_owned()),
            "--domain" => domain = Some(next_val(args, &mut i, "--domain")?.to_owned()),
            "--code" => code = Some(next_val(args, &mut i, "--code")?.to_owned()),
            "--reason" => reason = Some(next_val(args, &mut i, "--reason")?.to_owned()),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let rec = RejectedRecord {
        canonical_id: id.ok_or_else(|| "missing --id".to_owned())?,
        title: title.ok_or_else(|| "missing --title".to_owned())?,
        url: url.ok_or_else(|| "missing --url".to_owned())?,
        source_domain: domain.ok_or_else(|| "missing --domain".to_owned())?,
        reason_code: code.ok_or_else(|| "missing --code".to_owned())?,
        reason: reason.ok_or_else(|| "missing --reason".to_owned())?,
        evaluated_on: today_utc(),
    };
    let cid = rec.canonical_id.clone();
    let catalog_path = repo.join(CATALOG_REL_PATH);
    let mut catalog = Catalog::load(&catalog_path)?;
    catalog.reject_paper(rec)?;
    catalog.save(&catalog_path)?;
    println!("OK: rejected {cid}");
    Ok(())
}

fn cmd_record_sweep(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut battery: Option<String> = None;
    let mut domains_raw: Option<String> = None;
    let mut hits: Option<u64> = None;
    let mut admitted: Option<u64> = None;
    let mut rejected: Option<u64> = None;
    let mut notes = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--from" => from = Some(next_val(args, &mut i, "--from")?.to_owned()),
            "--to" => to = Some(next_val(args, &mut i, "--to")?.to_owned()),
            "--battery" => battery = Some(next_val(args, &mut i, "--battery")?.to_owned()),
            "--domains" => domains_raw = Some(next_val(args, &mut i, "--domains")?.to_owned()),
            "--hits" => {
                let raw = next_val(args, &mut i, "--hits")?;
                hits = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --hits: {raw}"))?,
                );
            }
            "--admitted" => {
                let raw = next_val(args, &mut i, "--admitted")?;
                admitted = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --admitted: {raw}"))?,
                );
            }
            "--rejected" => {
                let raw = next_val(args, &mut i, "--rejected")?;
                rejected = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --rejected: {raw}"))?,
                );
            }
            "--notes" => notes = next_val(args, &mut i, "--notes")?.to_owned(),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let domains: Vec<String> = domains_raw
        .ok_or_else(|| "missing --domains".to_owned())?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let window = SweptWindow {
        from: from.ok_or_else(|| "missing --from".to_owned())?,
        to: to.ok_or_else(|| "missing --to".to_owned())?,
        run: today_utc(),
        battery: battery.ok_or_else(|| "missing --battery".to_owned())?,
        domains,
        hits_evaluated: hits.ok_or_else(|| "missing --hits".to_owned())?,
        admitted: admitted.ok_or_else(|| "missing --admitted".to_owned())?,
        rejected: rejected.ok_or_else(|| "missing --rejected".to_owned())?,
        notes,
    };
    let label = format!("{}..{} ({})", window.from, window.to, window.battery);
    let catalog_path = repo.join(CATALOG_REL_PATH);
    let mut catalog = Catalog::load(&catalog_path)?;
    catalog.record_sweep(window)?;
    catalog.save(&catalog_path)?;
    println!("OK: recorded sweep {label}");
    Ok(())
}

fn cmd_due(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut class: Option<String> = None;
    let mut query: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--class" => class = Some(next_val(args, &mut i, "--class")?.to_owned()),
            "--query" => query = Some(next_val(args, &mut i, "--query")?.to_owned()),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let cls = class.ok_or_else(|| "missing --class".to_owned())?;
    let q = query.ok_or_else(|| "missing --query".to_owned())?;
    let (status, last) = check_ledger_due(&repo, &cls, &q)?;
    let label = match status {
        srx_research::DueStatus::Due => "DUE",
        srx_research::DueStatus::Fresh => "FRESH",
    };
    println!(
        "{label} class={cls} last_epoch={}",
        last.map(|v| v.to_string())
            .unwrap_or_else(|| "never".to_owned())
    );
    Ok(())
}

fn cmd_stop_eval(args: &[String]) -> Result<(), String> {
    let mut config = StoppingRuleConfig::default();
    let mut batches_raw: Option<String> = None;
    let mut axes_raw: Option<String> = None;
    let mut deferred: Option<String> = None;
    let mut exhausted = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--batches" => batches_raw = Some(next_val(args, &mut i, "--batches")?.to_owned()),
            "--axes" => axes_raw = Some(next_val(args, &mut i, "--axes")?.to_owned()),
            "--min-queries" => {
                let v = next_val(args, &mut i, "--min-queries")?;
                config.min_queries = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --min-queries: {v}"))?;
            }
            "--max-queries" => {
                let v = next_val(args, &mut i, "--max-queries")?;
                config.max_queries = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-queries: {v}"))?;
            }
            "--window-k" => {
                let v = next_val(args, &mut i, "--window-k")?;
                config.window_k = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --window-k: {v}"))?;
            }
            "--threshold" => {
                let v = next_val(args, &mut i, "--threshold")?;
                let parsed = v
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --threshold: {v}"))?;
                if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
                    return Err(format!("--threshold must be finite within 0.0..=1.0: {v}"));
                }
                config.marginal_yield_threshold = parsed;
            }
            "--deferred" => deferred = Some(next_val(args, &mut i, "--deferred")?.to_owned()),
            "--exhausted" => exhausted = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let mut batches = Vec::new();
    if let Some(raw) = batches_raw {
        for pair in raw.split(',').filter(|s| !s.trim().is_empty()) {
            let (ev, ad) = pair
                .split_once(':')
                .ok_or_else(|| format!("invalid batch entry `{pair}`; expected eval:admit"))?;
            batches.push(BatchObservation {
                candidates_evaluated: ev
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid eval count `{ev}`"))?,
                novel_claims_admitted: ad
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid admit count `{ad}`"))?,
            });
        }
    }
    let mut axes = BTreeMap::new();
    if let Some(raw) = axes_raw {
        for pair in raw.split(',').filter(|s| !s.trim().is_empty()) {
            let (name, count) = pair
                .split_once('=')
                .ok_or_else(|| format!("invalid axis entry `{pair}`; expected axis=count"))?;
            axes.insert(
                name.trim().to_owned(),
                count
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid axis count `{count}`"))?,
            );
        }
    }
    let decision =
        evaluate_stopping_rule(&batches, &axes, &config, deferred.as_deref(), exhausted)?;
    print!("{}", decision.to_json().to_pretty_string());
    Ok(())
}

fn cmd_render(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let catalog = Catalog::load(&repo.join(CATALOG_REL_PATH))?;
    let version = read_version(&repo)?;
    let written = write_rendered_views(&repo, &catalog, &version)?;
    for rel in &written {
        println!("{rel}");
    }
    if written.is_empty() {
        println!("OK: all research views already up to date");
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut opts = ResearchCheckOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--min-domain-papers" => {
                let raw = next_val(args, &mut i, "--min-domain-papers")?;
                opts.min_domain_papers = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-domain-papers: {raw}"))?,
                );
            }
            "--min-peer-reviewed" => {
                let raw = next_val(args, &mut i, "--min-peer-reviewed")?;
                opts.min_peer_reviewed_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-peer-reviewed: {raw}"))?,
                );
            }
            "--min-recent" => {
                let raw = next_val(args, &mut i, "--min-recent")?;
                opts.min_recent_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-recent: {raw}"))?,
                );
            }
            "--min-adopt" => {
                let raw = next_val(args, &mut i, "--min-adopt")?;
                opts.min_adopt_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-adopt: {raw}"))?,
                );
            }
            "--min-validate" => {
                let raw = next_val(args, &mut i, "--min-validate")?;
                opts.min_validate_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-validate: {raw}"))?,
                );
            }
            "--min-baseline" => {
                let raw = next_val(args, &mut i, "--min-baseline")?;
                opts.min_baseline_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-baseline: {raw}"))?,
                );
            }
            "--min-multi-claim" => {
                let raw = next_val(args, &mut i, "--min-multi-claim")?;
                opts.min_multi_claim_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-multi-claim: {raw}"))?,
                );
            }
            "--min-cached-pdf" => {
                let raw = next_val(args, &mut i, "--min-cached-pdf")?;
                opts.min_cached_pdf_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-cached-pdf: {raw}"))?,
                );
            }
            "--min-threat" => {
                let raw = next_val(args, &mut i, "--min-threat")?;
                opts.min_threat_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-threat: {raw}"))?,
                );
            }
            "--min-counterpoint" => {
                let raw = next_val(args, &mut i, "--min-counterpoint")?;
                opts.min_counterpoint_per_domain = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --min-counterpoint: {raw}"))?,
                );
            }
            "--require-threat-axis" => opts.require_threat_per_domain = true,
            "--require-counterpoint-axis" => opts.require_counterpoint_per_domain = true,
            "--strict" => opts = ResearchCheckOptions::strict(),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (catalog, violations) = check_repo_with_options(&repo, true, opts)?;
    if violations.is_empty() {
        let min_label = opts
            .min_domain_papers
            .map(|n| format!(" min_domain_papers={n}"))
            .unwrap_or_default();
        let pr_label = opts
            .min_peer_reviewed_per_domain
            .map(|n| format!(" min_peer_reviewed={n}"))
            .unwrap_or_default();
        let recent_label = opts
            .min_recent_per_domain
            .map(|n| format!(" min_recent={n}"))
            .unwrap_or_default();
        let adopt_label = opts
            .min_adopt_per_domain
            .map(|n| format!(" min_adopt={n}"))
            .unwrap_or_default();
        let validate_label = opts
            .min_validate_per_domain
            .map(|n| format!(" min_validate={n}"))
            .unwrap_or_default();
        let baseline_label = opts
            .min_baseline_per_domain
            .map(|n| format!(" min_baseline={n}"))
            .unwrap_or_default();
        let mc_label = opts
            .min_multi_claim_per_domain
            .map(|n| format!(" min_multi_claim={n}"))
            .unwrap_or_default();
        let pdf_label = opts
            .min_cached_pdf_per_domain
            .map(|n| format!(" min_cached_pdf={n}"))
            .unwrap_or_default();
        let min_threat_label = opts
            .min_threat_per_domain
            .map(|n| format!(" min_threat={n}"))
            .unwrap_or_default();
        let min_counterpoint_label = opts
            .min_counterpoint_per_domain
            .map(|n| format!(" min_counterpoint={n}"))
            .unwrap_or_default();
        let threat_label = if opts.require_threat_per_domain {
            " require_threat=true"
        } else {
            ""
        };
        let counterpoint_label = if opts.require_counterpoint_per_domain {
            " require_counterpoint=true"
        } else {
            ""
        };
        println!(
            "OK: domains={} papers={} rejected={} swept={}{min_label}{pr_label}{recent_label}{adopt_label}{validate_label}{baseline_label}{mc_label}{pdf_label}{min_threat_label}{min_counterpoint_label}{threat_label}{counterpoint_label}",
            catalog.domains.len(),
            catalog.papers.len(),
            catalog.rejected.len(),
            catalog.swept.len(),
        );
        return Ok(());
    }
    for v in &violations {
        eprintln!(
            "FAIL [{}] {}: {}",
            v.code,
            srx_research::sanitize_terminal_text(&v.file),
            srx_research::sanitize_terminal_text(&v.message)
        );
    }
    Err(format!(
        "{} research validation error(s) found",
        violations.len()
    ))
}

fn cmd_audit_citations(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (checked, violations) = audit_repo_citations(&repo)?;
    if violations.is_empty() {
        println!("OK: audit-citations checked={checked} uncited=0");
        return Ok(());
    }
    for v in &violations {
        eprintln!(
            "FAIL [{}] {}: {}",
            v.code,
            srx_research::sanitize_terminal_text(&v.file),
            srx_research::sanitize_terminal_text(&v.message)
        );
    }
    Err(format!(
        "{} uncataloged citation(s) found",
        violations.len()
    ))
}

fn cmd_audit_coverage(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut opts = CoverageCheckOptions::default();
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--require-spec-evidence" => opts.require_spec_evidence = true,
            "--require-feature-evidence" => opts.require_feature_evidence = true,
            "--require-adr-evidence" => opts.require_adr_evidence = true,
            "--require-principle-evidence" => opts.require_principle_evidence = true,
            "--require-design-evidence" => opts.require_design_evidence = true,
            "--min-cited-pct" => {
                let raw = next_val(args, &mut i, "--min-cited-pct")?;
                let pct = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --min-cited-pct: {raw}"))?;
                if pct > 100 {
                    return Err(format!("--min-cited-pct must be <= 100: {raw}"));
                }
                opts.min_cited_pct = Some(pct);
            }
            "--min-domain-cited-pct" => {
                let raw = next_val(args, &mut i, "--min-domain-cited-pct")?;
                let pct = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --min-domain-cited-pct: {raw}"))?;
                if pct > 100 {
                    return Err(format!("--min-domain-cited-pct must be <= 100: {raw}"));
                }
                opts.min_domain_cited_pct = Some(pct);
            }
            "--strict" => opts = CoverageCheckOptions::strict(),
            "--json" => as_json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (report, violations) = audit_repo_coverage_with_options(&repo, opts)?;
    if as_json {
        let mut root = JsonValue::empty_object();
        root.set("total_papers", JsonValue::Int(report.total_papers as i64));
        root.set("cited_papers", JsonValue::Int(report.cited_papers as i64));
        root.set(
            "uncited_papers",
            JsonValue::Int(report.uncited_papers as i64),
        );
        root.set("active_specs", JsonValue::Int(report.active_specs as i64));
        root.set(
            "specs_with_evidence",
            JsonValue::Int(report.specs_with_evidence as i64),
        );
        root.set(
            "specs_missing_evidence",
            JsonValue::string_array(&report.specs_missing_evidence),
        );
        root.set(
            "subsystem_features",
            JsonValue::Int(report.subsystem_features as i64),
        );
        root.set(
            "features_with_evidence",
            JsonValue::Int(report.features_with_evidence as i64),
        );
        root.set(
            "features_missing_evidence",
            JsonValue::string_array(&report.features_missing_evidence),
        );
        root.set("active_adrs", JsonValue::Int(report.active_adrs as i64));
        root.set(
            "adrs_with_evidence",
            JsonValue::Int(report.adrs_with_evidence as i64),
        );
        root.set(
            "adrs_missing_evidence",
            JsonValue::string_array(&report.adrs_missing_evidence),
        );
        root.set(
            "active_principles",
            JsonValue::Int(report.active_principles as i64),
        );
        root.set(
            "principles_with_evidence",
            JsonValue::Int(report.principles_with_evidence as i64),
        );
        root.set(
            "principles_missing_evidence",
            JsonValue::string_array(&report.principles_missing_evidence),
        );
        root.set("active_design", JsonValue::Int(report.active_design as i64));
        root.set(
            "design_with_evidence",
            JsonValue::Int(report.design_with_evidence as i64),
        );
        root.set(
            "design_missing_evidence",
            JsonValue::string_array(&report.design_missing_evidence),
        );
        let mut dom_obj = JsonValue::empty_object();
        for (dom, cov) in &report.by_domain {
            let mut row = JsonValue::empty_object();
            row.set("cited", JsonValue::Int(cov.cited as i64));
            row.set("total", JsonValue::Int(cov.total as i64));
            dom_obj.set(dom, row);
        }
        root.set("by_domain", dom_obj);
        print!("{}", root.to_pretty_string());
    } else if violations.is_empty() {
        let pct = if report.total_papers == 0 {
            100.0
        } else {
            (report.cited_papers as f64) * 100.0 / (report.total_papers as f64)
        };
        println!(
            "OK: coverage cited={}/{} ({pct:.1}%) active_specs={}/{} subsystem_features={}/{} active_adrs={}/{} active_principles={}/{} active_design={}/{}",
            report.cited_papers,
            report.total_papers,
            report.specs_with_evidence,
            report.active_specs,
            report.features_with_evidence,
            report.subsystem_features,
            report.adrs_with_evidence,
            report.active_adrs,
            report.principles_with_evidence,
            report.active_principles,
            report.design_with_evidence,
            report.active_design,
        );
        for (dom, cov) in &report.by_domain {
            println!("  {dom}: {}/{}", cov.cited, cov.total);
        }
    }
    if violations.is_empty() {
        return Ok(());
    }
    for v in &violations {
        eprintln!(
            "FAIL [{}] {}: {}",
            v.code,
            srx_research::sanitize_terminal_text(&v.file),
            srx_research::sanitize_terminal_text(&v.message)
        );
    }
    Err(format!(
        "{} coverage validation error(s) found",
        violations.len()
    ))
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let catalog = Catalog::load(&repo.join(CATALOG_REL_PATH))?;
    let version = read_version(&repo)?;
    let written = write_rendered_views(&repo, &catalog, &version)?;
    let (checked, violations) = check_repo(&repo, true)?;
    if !violations.is_empty() {
        for v in &violations {
            eprintln!(
                "FAIL [{}] {}: {}",
                v.code,
                srx_research::sanitize_terminal_text(&v.file),
                srx_research::sanitize_terminal_text(&v.message)
            );
        }
        return Err(format!(
            "{} research validation error(s) found",
            violations.len()
        ));
    }
    println!(
        "OK: sync updated={} domains={} papers={} rejected={}",
        written.len(),
        checked.domains.len(),
        checked.papers.len(),
        checked.rejected.len(),
    );
    Ok(())
}

#[derive(Default)]
struct DomainMetrics {
    total: usize,
    peer_reviewed: usize,
    recent_2025: usize,
    adopt: usize,
    validate: usize,
    baseline: usize,
    multi_claim: usize,
    threat: usize,
    counterpoint: usize,
    cached_pdfs: usize,
}

fn cmd_stats(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = parse_cli_path(next_val(args, &mut i, "--repo")?, "--repo")?,
            "--json" => as_json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let catalog = Catalog::load(&repo.join(CATALOG_REL_PATH))?;
    let mut by_domain: BTreeMap<String, usize> = BTreeMap::new();
    let mut domain_metrics: BTreeMap<String, DomainMetrics> = BTreeMap::new();
    for d in &catalog.domains {
        by_domain.insert(d.slug.clone(), 0);
        domain_metrics.insert(d.slug.clone(), DomainMetrics::default());
    }
    let mut by_tier: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_relation: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_claims = 0usize;
    let mut multi_claim_papers = 0usize;
    let mut cached_pdfs = 0usize;
    let mut peer_reviewed = 0usize;
    for p in &catalog.papers {
        *by_domain.entry(p.domain.clone()).or_insert(0) += 1;
        let m = domain_metrics.entry(p.domain.clone()).or_default();
        m.total += 1;
        *by_tier.entry(p.trust_tier.as_str().to_owned()).or_insert(0) += 1;
        *by_relation
            .entry(p.relation.as_str().to_owned())
            .or_insert(0) += 1;
        match p.relation {
            SharbhRelation::Adopt => m.adopt += 1,
            SharbhRelation::Validate => m.validate += 1,
            SharbhRelation::Baseline => m.baseline += 1,
            SharbhRelation::Threat => m.threat += 1,
            SharbhRelation::Counterpoint => m.counterpoint += 1,
        }
        total_claims += p.claims.len();
        if p.claims.len() >= 2 {
            multi_claim_papers += 1;
            m.multi_claim += 1;
        }
        if p.cache_pdf_sha256.is_some() {
            cached_pdfs += 1;
            m.cached_pdfs += 1;
        }
        if p.peer_reviewed {
            peer_reviewed += 1;
            m.peer_reviewed += 1;
        }
        if published_year(&p.published).is_some_and(|y| y >= RECENT_CUTOFF_YEAR) {
            m.recent_2025 += 1;
        }
    }
    let full_swept_windows = catalog.swept.iter().filter(|w| w.battery == "full").count();
    if as_json {
        let mut root = JsonValue::empty_object();
        root.set("domains", JsonValue::Int(catalog.domains.len() as i64));
        root.set("papers", JsonValue::Int(catalog.papers.len() as i64));
        root.set("total_claims", JsonValue::Int(total_claims as i64));
        root.set(
            "multi_claim_papers",
            JsonValue::Int(multi_claim_papers as i64),
        );
        root.set("cached_pdfs", JsonValue::Int(cached_pdfs as i64));
        root.set("peer_reviewed", JsonValue::Int(peer_reviewed as i64));
        root.set("rejected", JsonValue::Int(catalog.rejected.len() as i64));
        root.set("swept", JsonValue::Int(catalog.swept.len() as i64));
        root.set(
            "full_swept_windows",
            JsonValue::Int(full_swept_windows as i64),
        );
        let mut dom_obj = JsonValue::empty_object();
        for (k, v) in &by_domain {
            dom_obj.set(k, JsonValue::Int(*v as i64));
        }
        root.set("by_domain", dom_obj);
        let mut metrics_obj = JsonValue::empty_object();
        for (k, m) in &domain_metrics {
            let mut row = JsonValue::empty_object();
            row.set("total", JsonValue::Int(m.total as i64));
            row.set("peer_reviewed", JsonValue::Int(m.peer_reviewed as i64));
            row.set("recent_2025", JsonValue::Int(m.recent_2025 as i64));
            row.set("adopt", JsonValue::Int(m.adopt as i64));
            row.set("validate", JsonValue::Int(m.validate as i64));
            row.set("baseline", JsonValue::Int(m.baseline as i64));
            row.set("multi_claim", JsonValue::Int(m.multi_claim as i64));
            row.set("threat", JsonValue::Int(m.threat as i64));
            row.set("counterpoint", JsonValue::Int(m.counterpoint as i64));
            row.set("cached_pdfs", JsonValue::Int(m.cached_pdfs as i64));
            metrics_obj.set(k, row);
        }
        root.set("domain_metrics", metrics_obj);
        let mut tier_obj = JsonValue::empty_object();
        for (k, v) in &by_tier {
            tier_obj.set(k, JsonValue::Int(*v as i64));
        }
        root.set("by_tier", tier_obj);
        let mut rel_obj = JsonValue::empty_object();
        for (k, v) in &by_relation {
            rel_obj.set(k, JsonValue::Int(*v as i64));
        }
        root.set("by_relation", rel_obj);
        print!("{}", root.to_pretty_string());
    } else {
        println!(
            "domains={} papers={} claims={} multi_claim={} cached_pdfs={} peer_reviewed={} rejected={} swept={} full_swept={}",
            catalog.domains.len(),
            catalog.papers.len(),
            total_claims,
            multi_claim_papers,
            cached_pdfs,
            peer_reviewed,
            catalog.rejected.len(),
            catalog.swept.len(),
            full_swept_windows,
        );
        for (k, m) in &domain_metrics {
            println!(
                "  {k}: {} (pr={} 2025+={} adopt={} val={} base={} mc={} threat={} counterpoint={} pdf={})",
                m.total,
                m.peer_reviewed,
                m.recent_2025,
                m.adopt,
                m.validate,
                m.baseline,
                m.multi_claim,
                m.threat,
                m.counterpoint,
                m.cached_pdfs
            );
        }
        if !by_relation.is_empty() {
            println!("relations:");
            for (k, v) in &by_relation {
                println!("  {k}: {v}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_guards_reject_bad_paths_max_threshold_and_percentages() {
        for bad in [
            "",
            " /tmp/repo",
            "/tmp/repo\n",
            "/tmp/\u{202E}repo",
            "/tmp/\u{E0001}repo",
        ] {
            assert!(
                parse_cli_path(bad, "--repo").is_err(),
                "expected error for {bad:?}"
            );
        }
        assert!(parse_cli_path("/tmp/repo", "--repo").is_ok());

        let zero_max = vec![
            "--query".to_owned(),
            "rust".to_owned(),
            "--max".to_owned(),
            "0".to_owned(),
        ];
        assert!(cmd_query(&zero_max).is_err());

        let huge_max = vec![
            "--query".to_owned(),
            "rust".to_owned(),
            "--max".to_owned(),
            "9999".to_owned(),
        ];
        assert!(cmd_query(&huge_max).is_err());

        for bad_t in ["NaN", "inf", "-0.1", "1.5"] {
            let args = vec!["--threshold".to_owned(), bad_t.to_owned()];
            assert!(
                cmd_stop_eval(&args).is_err(),
                "expected error for threshold {bad_t}"
            );
        }

        let bad_pct = vec!["--min-cited-pct".to_owned(), "101".to_owned()];
        assert!(cmd_audit_coverage(&bad_pct).is_err());
        let bad_dom_pct = vec!["--min-domain-cited-pct".to_owned(), "101".to_owned()];
        assert!(cmd_audit_coverage(&bad_dom_pct).is_err());
    }
}
