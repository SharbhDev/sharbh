use srx_track::json::JsonValue;
use srx_track::model::{ItemKind, ItemStatus, LEDGER_REL_PATH, Ledger};
use srx_track::poll::{PollOptions, TierFilter};
use srx_track::{
    add_manual_item, check_repo, compute_stats, poll_repo, render_repo, scan_repo,
    tier_counts_label, update_item_status,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("srx-track — Track features, pain points, and requests across design dossiers.");
    println!();
    println!("Usage:");
    println!("  srx-track scan [--repo <path>]");
    println!(
        "  srx-track poll [--repo <path>] [--tier all|tier1|tier2|tier3|tier4] [--slug <slug>]"
    );
    println!(
        "                 [--limit <n>] [--min-reactions <n>] [--offline] [--fetch-submodules] [--dry-run]"
    );
    println!("  srx-track render [--repo <path>]");
    println!("  srx-track sync [--repo <path>]");
    println!(
        "  srx-track pending [--repo <path>] [--kind all|feature|pain-point|feature-request] [--slug <slug>] [--limit <n>]"
    );
    println!(
        "  srx-track approve <id>... [--repo <path>] [--owner <crate>] [--spec <path>] [--note <text>] [--by <name>]"
    );
    println!("  srx-track reject <id>... --note <reason> [--repo <path>] [--by <name>]");
    println!("  srx-track defer <id>... [--repo <path>] [--note <reason>] [--by <name>]");
    println!(
        "  srx-track set-status <id>... --status <status> [--repo <path>] [--owner <crate>] [--note <text>] [--by <name>]"
    );
    println!("  srx-track add --kind <kind> --source <slug> --title <title> --summary <summary>");
    println!("                [--domain <domain>] [--owner <crate>] [--ref <ref>] [--repo <path>]");
    println!("  srx-track stats [--repo <path>] [--json]");
    println!("  srx-track check [--repo <path>]");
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
                println!("srx-track {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
        }
        "scan" => cmd_scan(rest),
        "poll" => cmd_poll(rest),
        "render" => cmd_render(rest),
        "sync" => cmd_sync(rest),
        "pending" => cmd_pending(rest),
        "approve" => cmd_status_change(rest, Some(ItemStatus::Approved), false),
        "reject" => cmd_status_change(rest, Some(ItemStatus::Rejected), true),
        "defer" => cmd_status_change(rest, Some(ItemStatus::Deferred), false),
        "set-status" => cmd_status_change(rest, None, false),
        "add" => cmd_add(rest),
        "stats" => cmd_stats(rest),
        "check" => cmd_check(rest),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {}", srx_track::sanitize_terminal_text(&msg));
            ExitCode::FAILURE
        }
    }
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn validate_cli_val<'a>(val: &'a str, flag: &str) -> Result<&'a str, String> {
    if srx_track::has_unsafe_control(val) {
        return Err(format!("invalid control characters in {flag}"));
    }
    Ok(val)
}

fn next_repo(args: &[String], i: &mut usize) -> Result<PathBuf, String> {
    let raw = validate_cli_val(next_val(args, i, "--repo")?, "--repo")?;
    Ok(PathBuf::from(raw))
}

fn cmd_scan(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (_ledger, report, is_boot) = scan_repo(&repo)?;
    let mode = if is_boot { "bootstrap" } else { "incremental" };
    println!(
        "OK: scan ({mode}) sources={} new_features={} new_pains={} new_requests={} new_anti={} updated={} zero_feat={}",
        report.sources_scanned,
        report.new_features,
        report.new_pain_points,
        report.new_requests,
        report.new_anti_features,
        report.updated_existing,
        report.zero_feature_dossiers.len()
    );
    Ok(())
}

fn cmd_poll(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut opts = PollOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            "--tier" => opts.tier = TierFilter::parse(next_val(args, &mut i, "--tier")?)?,
            "--slug" => {
                opts.slug =
                    Some(validate_cli_val(next_val(args, &mut i, "--slug")?, "--slug")?.to_owned());
            }
            "--limit" => {
                let raw = next_val(args, &mut i, "--limit")?;
                opts.limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit: {raw}"))?;
            }
            "--min-reactions" => {
                let raw = next_val(args, &mut i, "--min-reactions")?;
                opts.min_reactions = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --min-reactions: {raw}"))?;
            }
            "--offline" => opts.offline = true,
            "--fetch-submodules" => opts.fetch_submodules = true,
            "--dry-run" => opts.dry_run = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (_ledger, report) = poll_repo(&repo, &opts)?;
    println!(
        "OK: poll submodules={} repos={} cache_304={} new_features={} new_pains={} new_requests={} warnings={}",
        report.submodules_checked,
        report.repos_polled,
        report.cache_hits_304,
        report.new_features,
        report.new_pain_points,
        report.new_requests,
        report.warnings.len()
    );
    for w in &report.warnings {
        eprintln!("WARN: {}", srx_track::sanitize_terminal_text(w));
    }
    Ok(())
}

fn cmd_render(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let md = render_repo(&repo)?;
    println!("OK: rendered features/unified.md ({} bytes)", md.len());
    Ok(())
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (_ledger, report, is_boot) = scan_repo(&repo)?;
    let md = render_repo(&repo)?;
    let mode = if is_boot { "bootstrap" } else { "incremental" };
    println!(
        "OK: sync ({mode}) sources={} new_features={} new_pains={} new_requests={} new_anti={} updated={} unified_bytes={}",
        report.sources_scanned,
        report.new_features,
        report.new_pain_points,
        report.new_requests,
        report.new_anti_features,
        report.updated_existing,
        md.len()
    );
    Ok(())
}

fn cmd_pending(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut kind_filter: Option<ItemKind> = None;
    let mut slug_filter: Option<String> = None;
    let mut limit = 50usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            "--kind" => {
                let raw = next_val(args, &mut i, "--kind")?;
                kind_filter = if raw.eq_ignore_ascii_case("all") {
                    None
                } else {
                    Some(ItemKind::parse(raw)?)
                };
            }
            "--slug" => {
                slug_filter =
                    Some(validate_cli_val(next_val(args, &mut i, "--slug")?, "--slug")?.to_owned());
            }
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
    let ledger = Ledger::load_from_path(&repo.join(LEDGER_REL_PATH))?;
    let mut shown = 0usize;
    let mut total = 0usize;
    for it in &ledger.items {
        if it.status != ItemStatus::PendingApproval {
            continue;
        }
        if kind_filter.is_some_and(|k| it.kind != k) {
            continue;
        }
        if slug_filter.as_deref().is_some_and(|s| it.source_slug != s) {
            continue;
        }
        total += 1;
        if shown < limit {
            println!(
                "{} | {} | {} | {} ({})",
                srx_track::sanitize_terminal_text(&it.id),
                it.kind.as_str(),
                srx_track::sanitize_terminal_text(&it.source_slug),
                srx_track::sanitize_terminal_text(&it.title),
                it.origin.as_str()
            );
            shown += 1;
        }
    }
    println!("--- showing {shown} of {total} pending-approval items");
    Ok(())
}

fn cmd_status_change(
    args: &[String],
    fixed_status: Option<ItemStatus>,
    require_note: bool,
) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut ids = Vec::new();
    let mut status = fixed_status;
    let mut owner: Option<String> = None;
    let mut spec: Option<String> = None;
    let mut note: Option<String> = None;
    let mut by: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            "--status" => {
                if fixed_status.is_some() {
                    return Err("--status is only valid with `set-status`".to_owned());
                }
                let raw = validate_cli_val(next_val(args, &mut i, "--status")?, "--status")?;
                status = Some(ItemStatus::parse(raw)?);
            }
            "--owner" => {
                owner = Some(
                    validate_cli_val(next_val(args, &mut i, "--owner")?, "--owner")?.to_owned(),
                )
            }
            "--spec" => {
                spec =
                    Some(validate_cli_val(next_val(args, &mut i, "--spec")?, "--spec")?.to_owned())
            }
            "--note" => {
                note =
                    Some(validate_cli_val(next_val(args, &mut i, "--note")?, "--note")?.to_owned())
            }
            "--by" => {
                by = Some(validate_cli_val(next_val(args, &mut i, "--by")?, "--by")?.to_owned())
            }
            other if other.starts_with('-') => return Err(format!("unknown argument: {other}")),
            id => {
                let clean = validate_cli_val(id, "<id>")?.trim();
                if clean.is_empty() {
                    return Err("item id cannot be empty".to_owned());
                }
                ids.push(clean.to_owned());
            }
        }
        i += 1;
    }
    if ids.is_empty() {
        return Err("provide at least one item id".to_owned());
    }
    let final_status = status.ok_or_else(|| "missing --status <value>".to_owned())?;
    if require_note && note.as_deref().is_none_or(|n| n.trim().is_empty()) {
        return Err("provide --note <reason> when rejecting items".to_owned());
    }
    let count = update_item_status(
        &repo,
        &ids,
        final_status,
        owner.as_deref(),
        spec.as_deref(),
        note.as_deref(),
        by.as_deref(),
    )?;
    println!("OK: updated {count} item(s) to {}", final_status.as_str());
    Ok(())
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut kind: Option<ItemKind> = None;
    let mut source: Option<String> = None;
    let mut title: Option<String> = None;
    let mut summary: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut owner: Option<String> = None;
    let mut origin_ref: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            "--kind" => kind = Some(ItemKind::parse(next_val(args, &mut i, "--kind")?)?),
            "--source" => {
                source = Some(
                    validate_cli_val(next_val(args, &mut i, "--source")?, "--source")?.to_owned(),
                );
            }
            "--title" => {
                title = Some(
                    validate_cli_val(next_val(args, &mut i, "--title")?, "--title")?.to_owned(),
                )
            }
            "--summary" => {
                summary = Some(
                    validate_cli_val(next_val(args, &mut i, "--summary")?, "--summary")?.to_owned(),
                )
            }
            "--domain" => {
                domain = Some(
                    validate_cli_val(next_val(args, &mut i, "--domain")?, "--domain")?.to_owned(),
                )
            }
            "--owner" => {
                owner = Some(
                    validate_cli_val(next_val(args, &mut i, "--owner")?, "--owner")?.to_owned(),
                )
            }
            "--ref" => {
                origin_ref =
                    Some(validate_cli_val(next_val(args, &mut i, "--ref")?, "--ref")?.to_owned())
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let id = add_manual_item(
        &repo,
        kind.ok_or_else(|| "missing --kind".to_owned())?,
        source
            .as_deref()
            .ok_or_else(|| "missing --source".to_owned())?,
        title
            .as_deref()
            .ok_or_else(|| "missing --title".to_owned())?,
        summary
            .as_deref()
            .ok_or_else(|| "missing --summary".to_owned())?,
        domain.as_deref(),
        owner.as_deref(),
        origin_ref.as_deref(),
    )?;
    println!(
        "OK: added {} (status=pending-approval)",
        srx_track::sanitize_terminal_text(&id)
    );
    Ok(())
}

fn cmd_stats(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            "--json" => as_json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let ledger = Ledger::load_from_path(&repo.join(LEDGER_REL_PATH))?;
    let stats = compute_stats(&ledger);
    if as_json {
        let mut root = JsonValue::empty_object();
        root.set(
            "sources",
            JsonValue::Int(i64::try_from(stats.sources).unwrap_or(i64::MAX)),
        );
        root.set(
            "with_upstream_repo",
            JsonValue::Int(i64::try_from(stats.with_upstream_repo).unwrap_or(i64::MAX)),
        );
        root.set(
            "pending",
            JsonValue::Int(i64::try_from(stats.pending).unwrap_or(i64::MAX)),
        );
        let mut kinds_obj = JsonValue::empty_object();
        for (k, v) in &stats.kinds {
            kinds_obj.set(k, JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)));
        }
        root.set("kinds", kinds_obj);
        let mut statuses_obj = JsonValue::empty_object();
        for (k, v) in &stats.statuses {
            statuses_obj.set(k, JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)));
        }
        root.set("statuses", statuses_obj);
        let mut tiers_obj = JsonValue::empty_object();
        for (k, v) in &stats.tiers {
            tiers_obj.set(k, JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)));
        }
        root.set("tiers", tiers_obj);
        print!("{}", root.to_pretty_string());
    } else {
        println!(
            "sources={} with_repo={} ({}) features={} pains={} requests={} anti={} pending={} approved={} rejected={}",
            stats.sources,
            stats.with_upstream_repo,
            tier_counts_label(&ledger),
            stats.kinds.get("feature").copied().unwrap_or(0),
            stats.kinds.get("pain-point").copied().unwrap_or(0),
            stats.kinds.get("feature-request").copied().unwrap_or(0),
            stats.kinds.get("anti-feature").copied().unwrap_or(0),
            stats.pending,
            stats.statuses.get("approved").copied().unwrap_or(0),
            stats.statuses.get("rejected").copied().unwrap_or(0),
        );
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut repo = default_repo()?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = next_repo(args, &mut i)?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let (ledger, violations) = check_repo(&repo)?;
    if violations.is_empty() {
        let stats = compute_stats(&ledger);
        println!(
            "OK: sources={} items={} pending={} ({})",
            stats.sources,
            ledger.items.len(),
            stats.pending,
            tier_counts_label(&ledger)
        );
        return Ok(());
    }
    for v in &violations {
        eprintln!(
            "FAIL [{}]: {}",
            srx_track::sanitize_terminal_text(v.code),
            srx_track::sanitize_terminal_text(&v.message)
        );
    }
    Err(format!("{} validation error(s) found", violations.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_status_subcommands_reject_status_flag_override_and_empty_ids() {
        let override_args = vec![
            "FEAT-001".to_owned(),
            "--status".to_owned(),
            "approved".to_owned(),
            "--note".to_owned(),
            "bypass".to_owned(),
        ];
        assert!(cmd_status_change(&override_args, Some(ItemStatus::Rejected), true).is_err());

        let blank_id_args = vec!["   ".to_owned(), "--note".to_owned(), "reason".to_owned()];
        assert!(cmd_status_change(&blank_id_args, Some(ItemStatus::Rejected), true).is_err());
    }
}
