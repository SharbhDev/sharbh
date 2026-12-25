pub mod extract;
pub mod json;
pub mod model;
pub mod poll;
pub mod render;
pub(crate) mod safety;
pub mod yaml;

use extract::{ScanReport, collect_dossier_paths, scan_into_ledger};
use model::{
    CandidateItem, ItemKind, ItemOrigin, ItemStatus, LEDGER_REL_PATH, Ledger, PollTier,
    UNIFIED_REL_PATH, today_utc,
};
use poll::{PollOptions, PollReport, poll_into_ledger};
use render::render_unified_markdown;
use safety::{
    MAX_LEDGER_BYTES, MAX_VERSION_BYTES, atomic_write_nofollow, contains_unsafe_control,
    is_valid_slug, read_file_bounded_nofollow,
};
pub use safety::{has_unsafe_control, sanitize_terminal_text};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

pub fn read_version(root: &Path) -> Result<String, String> {
    let text = read_file_bounded_nofollow(&root.join("VERSION"), MAX_VERSION_BYTES)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("VERSION file is empty".to_owned());
    }
    if contains_unsafe_control(trimmed) {
        return Err("VERSION file contains invalid control characters".to_owned());
    }
    Ok(trimmed.to_owned())
}

pub fn load_or_new_ledger(root: &Path) -> Result<(Ledger, bool), String> {
    let path = root.join(LEDGER_REL_PATH);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok((Ledger::new(), true)),
        Ok(_) => Ok((Ledger::load_from_path(&path)?, false)),
        Err(e) => Err(format!("failed to inspect {}: {e}", path.display())),
    }
}

pub fn scan_repo(root: &Path) -> Result<(Ledger, ScanReport, bool), String> {
    let (mut ledger, is_bootstrap) = load_or_new_ledger(root)?;
    let today = today_utc();
    let report = scan_into_ledger(root, &mut ledger, is_bootstrap, &today)?;
    ledger.save_to_path(&root.join(LEDGER_REL_PATH))?;
    Ok((ledger, report, is_bootstrap))
}

pub fn poll_repo(root: &Path, opts: &PollOptions) -> Result<(Ledger, PollReport), String> {
    let (mut ledger, _is_bootstrap) = load_or_new_ledger(root)?;
    let today = today_utc();
    let report = poll_into_ledger(root, &mut ledger, opts, &today)?;
    if !opts.dry_run {
        ledger.save_to_path(&root.join(LEDGER_REL_PATH))?;
    }
    Ok((ledger, report))
}

pub fn render_repo(root: &Path) -> Result<String, String> {
    let ledger = Ledger::load_from_path(&root.join(LEDGER_REL_PATH))?;
    let version = read_version(root)?;
    let md = render_unified_markdown(&ledger, &version);
    let out_path = root.join(UNIFIED_REL_PATH);
    atomic_write_nofollow(&out_path, md.as_bytes(), false)?;
    Ok(md)
}

const MAX_TRACK_META_BYTES: usize = 256;
const MAX_TRACK_NOTE_BYTES: usize = 512;

fn validate_optional_meta(
    label: &str,
    val: Option<&str>,
    max_bytes: usize,
    forbid_pipe: bool,
) -> Result<Option<String>, String> {
    let Some(raw) = val else {
        return Ok(None);
    };
    if contains_unsafe_control(raw) {
        return Err(format!("invalid control characters in {label}"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(format!(
            "{label} must be 1..={max_bytes} non-whitespace bytes"
        ));
    }
    if forbid_pipe && trimmed.contains('|') {
        return Err(format!(
            "{label} must not contain markdown table delimiter '|'"
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn update_item_status(
    root: &Path,
    ids: &[String],
    status: ItemStatus,
    owner: Option<&str>,
    spec: Option<&str>,
    note: Option<&str>,
    by: Option<&str>,
) -> Result<usize, String> {
    if ids.is_empty() {
        return Err("provide at least one item id".to_owned());
    }
    let clean_owner = validate_optional_meta("owner", owner, MAX_TRACK_META_BYTES, true)?;
    let clean_spec = validate_optional_meta("spec", spec, MAX_TRACK_META_BYTES, true)?;
    let clean_note = validate_optional_meta("note", note, MAX_TRACK_NOTE_BYTES, false)?;
    let clean_by = validate_optional_meta("by", by, MAX_TRACK_META_BYTES, true)?;

    let mut unique_ids = Vec::with_capacity(ids.len());
    let mut seen = HashSet::with_capacity(ids.len());
    for target_id in ids {
        if target_id.trim().is_empty() || contains_unsafe_control(target_id) {
            return Err(format!("invalid item id: {target_id}"));
        }
        if seen.insert(target_id.as_str()) {
            unique_ids.push(target_id);
        }
    }

    let path = root.join(LEDGER_REL_PATH);
    let mut ledger = Ledger::load_from_path(&path)?;
    // Validate all target IDs exist before mutating any item.
    for target_id in &unique_ids {
        if !ledger.items.iter().any(|it| it.id == **target_id) {
            return Err(format!("item id not found: {target_id}"));
        }
    }
    let today = today_utc();
    let mut updated = 0usize;

    for target_id in &unique_ids {
        let Some(item) = ledger.items.iter_mut().find(|it| it.id == **target_id) else {
            return Err(format!("item id not found: {target_id}"));
        };
        item.status = status;
        item.last_seen = today.clone();
        if let Some(ref o) = clean_owner {
            item.sharbh_owner = o.clone();
        }
        if let Some(ref s) = clean_spec {
            item.sharbh_spec = s.clone();
        }
        if let Some(ref n) = clean_note {
            item.decision_note = Some(n.clone());
        }
        if let Some(ref actor) = clean_by {
            item.approved_by = Some(actor.clone());
            item.approved_at = Some(today.clone());
        } else if matches!(
            status,
            ItemStatus::Approved | ItemStatus::Rejected | ItemStatus::Deferred
        ) {
            item.approved_by = Some("maintainer".to_owned());
            item.approved_at = Some(today.clone());
        }
        updated += 1;
    }

    ledger.save_to_path(&path)?;
    Ok(updated)
}

#[allow(clippy::too_many_arguments)]
pub fn add_manual_item(
    root: &Path,
    kind: ItemKind,
    source_slug: &str,
    title: &str,
    summary: &str,
    domain: Option<&str>,
    owner: Option<&str>,
    origin_ref: Option<&str>,
) -> Result<String, String> {
    if !is_valid_slug(source_slug) {
        return Err(format!("invalid source slug: {source_slug}"));
    }
    let clean_domain = validate_optional_meta("domain", domain, MAX_TRACK_META_BYTES, true)?;
    let clean_owner = validate_optional_meta("owner", owner, MAX_TRACK_META_BYTES, true)?;
    let clean_origin_ref =
        validate_optional_meta("origin_ref", origin_ref, MAX_TRACK_META_BYTES, true)?;
    let clean_title = extract::sanitize_cell(title, 90);
    let clean_summary = extract::sanitize_cell(summary, 180);
    if clean_title.is_empty() {
        return Err("item title must not be empty".to_owned());
    }
    if clean_summary.is_empty() {
        return Err("item summary must not be empty".to_owned());
    }
    let path = root.join(LEDGER_REL_PATH);
    let mut ledger = Ledger::load_from_path(&path)?;
    let today = today_utc();
    let (source_name, verdict) = ledger
        .sources
        .iter()
        .find(|s| s.slug == source_slug)
        .map(|s| (s.name.clone(), s.verdict.clone()))
        .unwrap_or_else(|| (source_slug.to_owned(), "Supersede".to_owned()));
    let cand = CandidateItem {
        kind,
        source_slug: source_slug.to_owned(),
        source_name,
        verdict,
        domain: clean_domain.unwrap_or_else(|| "Ecosystem and Interop".to_owned()),
        title: clean_title,
        summary: clean_summary,
        origin: ItemOrigin::Manual,
        origin_ref: clean_origin_ref.unwrap_or_else(|| "manual".to_owned()),
        sharbh_owner: clean_owner.unwrap_or_else(|| "unassigned".to_owned()),
        sharbh_spec: String::new(),
        initial_status: ItemStatus::PendingApproval,
        priority: "high".to_owned(),
        approved_by: None,
        decision_note: None,
    };
    let id = ledger
        .upsert_item(cand, &today)
        .ok_or_else(|| "an identical item already exists in features/ledger.yaml".to_owned())?;
    ledger.save_to_path(&path)?;
    Ok(id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckViolation {
    pub code: &'static str,
    pub message: String,
}

pub fn check_repo(root: &Path) -> Result<(Ledger, Vec<CheckViolation>), String> {
    let mut violations = Vec::new();
    let ledger_path = root.join(LEDGER_REL_PATH);
    match fs::symlink_metadata(&ledger_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(format!(
                "missing {LEDGER_REL_PATH}; run srx-track sync first"
            ));
        }
        Err(e) => return Err(format!("failed to inspect {LEDGER_REL_PATH}: {e}")),
        Ok(_) => {}
    }
    let ledger = Ledger::load_from_path(&ledger_path)?;
    let version = read_version(root)?;

    // 1. Verify every dossiers/*/README.md dossier is registered.
    let registered: HashSet<&str> = ledger.sources.iter().map(|s| s.slug.as_str()).collect();
    for path in collect_dossier_paths(&root.join("dossiers"))? {
        if let Some(slug) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            && !registered.contains(slug)
        {
            violations.push(CheckViolation {
                code: "MISSING_DOSSIER",
                message: format!(
                    "dossiers/{slug}/README.md is not registered in {LEDGER_REL_PATH}"
                ),
            });
        }
    }

    // 2. Verify unique source slugs, item IDs, and fingerprints.
    let mut seen_slugs = HashSet::new();
    for s in &ledger.sources {
        if !seen_slugs.insert(s.slug.as_str()) {
            violations.push(CheckViolation {
                code: "DUP_SOURCE",
                message: format!("duplicate source slug: {}", s.slug),
            });
        }
    }

    let mut seen_ids = HashSet::new();
    let mut seen_fps = HashSet::new();
    for it in &ledger.items {
        if !seen_ids.insert(it.id.as_str()) {
            violations.push(CheckViolation {
                code: "DUP_ID",
                message: format!("duplicate item id: {}", it.id),
            });
        }
        if !seen_fps.insert(it.fingerprint.as_str()) {
            violations.push(CheckViolation {
                code: "DUP_FINGERPRINT",
                message: format!("duplicate item fingerprint: {} ({})", it.fingerprint, it.id),
            });
        }
    }

    // 3. Verify features/unified.md matches deterministic render output.
    let unified_path = root.join(UNIFIED_REL_PATH);
    let expected = render_unified_markdown(&ledger, &version);
    match fs::symlink_metadata(&unified_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            violations.push(CheckViolation {
                code: "MISSING_MATRIX",
                message: format!("missing {UNIFIED_REL_PATH}. Run `cargo xtask track render`."),
            });
        }
        Err(e) => {
            return Err(format!("failed to inspect {UNIFIED_REL_PATH}: {e}"));
        }
        Ok(_) => {
            let actual = read_file_bounded_nofollow(&unified_path, MAX_LEDGER_BYTES)?;
            if actual != expected {
                violations.push(CheckViolation {
                    code: "MATRIX_DRIFT",
                    message: format!(
                        "{UNIFIED_REL_PATH} is out of date. Run `cargo xtask track render`."
                    ),
                });
            }
        }
    }

    Ok((ledger, violations))
}

#[derive(Debug, Clone)]
pub struct StatsSummary {
    pub sources: usize,
    pub with_upstream_repo: usize,
    pub tiers: BTreeMap<String, usize>,
    pub kinds: BTreeMap<String, usize>,
    pub statuses: BTreeMap<String, usize>,
    pub pending: usize,
}

pub fn compute_stats(ledger: &Ledger) -> StatsSummary {
    let mut tiers = BTreeMap::new();
    let mut with_upstream_repo = 0usize;
    for s in &ledger.sources {
        *tiers.entry(s.poll_tier.as_str().to_owned()).or_insert(0) += 1;
        if s.upstream_repo.is_some() {
            with_upstream_repo += 1;
        }
    }
    let mut kinds = BTreeMap::new();
    let mut statuses = BTreeMap::new();
    let mut pending = 0usize;
    for it in &ledger.items {
        *kinds.entry(it.kind.as_str().to_owned()).or_insert(0) += 1;
        *statuses.entry(it.status.as_str().to_owned()).or_insert(0) += 1;
        if it.status == ItemStatus::PendingApproval {
            pending += 1;
        }
    }
    StatsSummary {
        sources: ledger.sources.len(),
        with_upstream_repo,
        tiers,
        kinds,
        statuses,
        pending,
    }
}

pub fn tier_counts_label(ledger: &Ledger) -> String {
    let mut t1 = 0usize;
    let mut t2 = 0usize;
    let mut t3 = 0usize;
    let mut t4 = 0usize;
    for s in &ledger.sources {
        match s.poll_tier {
            PollTier::Tier1Submodule => t1 += 1,
            PollTier::Tier2Supersede => t2 += 1,
            PollTier::Tier3Foundation => t3 += 1,
            PollTier::Tier4Interop => t4 += 1,
            PollTier::None => {}
        }
    }
    format!("t1={t1} t2={t2} t3={t3} t4={t4}")
}

#[cfg(test)]
mod lib_hardening_tests {
    use super::*;

    #[test]
    fn validate_optional_meta_rejects_empty_oversized_controls_and_pipes() {
        assert!(validate_optional_meta("owner", Some("   "), 256, true).is_err());
        assert!(validate_optional_meta("owner", Some("a|b"), 256, true).is_err());
        assert!(validate_optional_meta("owner", Some("a\u{202E}b"), 256, true).is_err());
        assert!(validate_optional_meta("owner", Some(&"x".repeat(300)), 256, true).is_err());
        assert_eq!(
            validate_optional_meta("owner", Some("  team-a  "), 256, true),
            Ok(Some("team-a".to_owned()))
        );
    }
}
