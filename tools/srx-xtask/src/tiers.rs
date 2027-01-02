//! Declarative test tier runner and validator (`cargo xtask test <smoke|sanity|regression|check|list>`).
//!
//! Reads `.srx/test-tiers.yaml` and partitions every `crates/*/tests/*.rs` target into
//! `smoke`, `sanity`, `regression` (default remainder), or `excluded`.

use crate::dispatch::read_regular_utf8_capped;
use crate::tdd::{EXIT_PASS, EXIT_TDD_DEFECT};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

const MANIFEST_REL_PATH: &str = ".srx/test-tiers.yaml";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Single integration test entry inside `smoke` or `sanity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierTarget {
    pub crate_name: String,
    pub test_name: String,
    pub features: Option<String>,
    pub no_default_features: bool,
    pub unix_only: bool,
    pub cdp: bool,
}

/// Excluded integration test entry inside `regression.excluded_targets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedTarget {
    pub crate_name: String,
    pub test_name: String,
    pub reason: Option<String>,
}

/// Parsed `.srx/test-tiers.yaml` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierManifest {
    pub schema_version: u32,
    pub smoke_prebuild: Vec<String>,
    pub smoke_targets: Vec<TierTarget>,
    pub sanity_prebuild: Vec<String>,
    pub sanity_targets: Vec<TierTarget>,
    pub regression_default_remainder: bool,
    pub regression_include_lib_tests: bool,
    pub excluded_targets: Vec<ExcludedTarget>,
}

/// Partitioned workspace integration test counts and target lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierPartition {
    pub total: usize,
    pub smoke: Vec<(String, String)>,
    pub sanity: Vec<(String, String)>,
    pub regression: Vec<(String, String)>,
    pub excluded: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopSection {
    None,
    Smoke,
    Sanity,
    Regression,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubList {
    None,
    SmokePrebuild,
    SmokeTargets,
    SanityPrebuild,
    SanityTargets,
    ExcludedTargets,
}

#[derive(Debug, Default)]
struct PartialTarget {
    crate_name: Option<String>,
    test_name: Option<String>,
    features: Option<String>,
    no_default_features: bool,
    unix_only: bool,
    cdp: bool,
}

impl PartialTarget {
    fn finish(self, section: &str) -> Result<TierTarget, String> {
        let crate_name = self
            .crate_name
            .ok_or_else(|| format!("{section} target is missing required field 'crate'."))?;
        let test_name = self
            .test_name
            .ok_or_else(|| format!("{section} target for '{crate_name}' is missing 'test'."))?;
        Ok(TierTarget {
            crate_name,
            test_name,
            features: self.features,
            no_default_features: self.no_default_features,
            unix_only: self.unix_only,
            cdp: self.cdp,
        })
    }
}

#[derive(Debug, Default)]
struct PartialExcluded {
    crate_name: Option<String>,
    test_name: Option<String>,
    reason: Option<String>,
}

impl PartialExcluded {
    fn finish(self) -> Result<ExcludedTarget, String> {
        let crate_name = self.crate_name.ok_or_else(|| {
            "regression.excluded_targets entry is missing required field 'crate'.".to_owned()
        })?;
        let test_name = self.test_name.ok_or_else(|| {
            format!("regression.excluded_targets entry for '{crate_name}' is missing 'test'.")
        })?;
        Ok(ExcludedTarget {
            crate_name,
            test_name,
            reason: self.reason,
        })
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_bool(val: &str, line_no: usize, field: &str) -> Result<bool, String> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "line {line_no}: field '{field}' expects boolean true/false, got '{other}'."
        )),
    }
}

fn parse_inline_list(raw: &str, line_no: usize) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("line {line_no}: expected inline list '[...]', got '{trimmed}'."))?;
    let mut items = Vec::new();
    for part in inner.split(',') {
        let item = unquote_scalar(part);
        if !item.is_empty() {
            items.push(item);
        }
    }
    Ok(items)
}

fn split_kv(text: &str, line_no: usize) -> Result<(&str, &str), String> {
    let (k, v) = text
        .split_once(':')
        .ok_or_else(|| format!("line {line_no}: expected 'key: value', got '{text}'."))?;
    Ok((k.trim(), v.trim()))
}

fn flush_item(
    sub: SubList,
    partial_target: &mut Option<PartialTarget>,
    partial_excluded: &mut Option<PartialExcluded>,
    smoke_targets: &mut Vec<TierTarget>,
    sanity_targets: &mut Vec<TierTarget>,
    excluded_targets: &mut Vec<ExcludedTarget>,
) -> Result<(), String> {
    if let Some(t) = partial_target.take() {
        match sub {
            SubList::SmokeTargets => smoke_targets.push(t.finish("smoke")?),
            SubList::SanityTargets => sanity_targets.push(t.finish("sanity")?),
            _ => return Err("internal parser state error: unexpected target item.".to_owned()),
        }
    }
    if let Some(e) = partial_excluded.take() {
        excluded_targets.push(e.finish()?);
    }
    Ok(())
}

fn apply_target_field(
    target: &mut PartialTarget,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "crate" => target.crate_name = Some(unquote_scalar(val)),
        "test" => target.test_name = Some(unquote_scalar(val)),
        "features" => {
            let f = unquote_scalar(val);
            if f.is_empty() {
                return Err(format!("line {line_no}: 'features' must not be empty."));
            }
            target.features = Some(f);
        }
        "no_default_features" => {
            target.no_default_features = parse_bool(val, line_no, key)?;
        }
        "unix_only" => target.unix_only = parse_bool(val, line_no, key)?,
        "cdp" => target.cdp = parse_bool(val, line_no, key)?,
        other => {
            return Err(format!(
                "line {line_no}: unknown target field '{other}' in test-tiers.yaml."
            ));
        }
    }
    Ok(())
}

fn apply_excluded_field(
    excluded: &mut PartialExcluded,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "crate" => excluded.crate_name = Some(unquote_scalar(val)),
        "test" => excluded.test_name = Some(unquote_scalar(val)),
        "reason" => excluded.reason = Some(unquote_scalar(val)),
        other => {
            return Err(format!(
                "line {line_no}: unknown excluded_targets field '{other}' in test-tiers.yaml."
            ));
        }
    }
    Ok(())
}

/// Parses `.srx/test-tiers.yaml` strictly without external YAML dependencies.
pub fn parse_manifest(text: &str) -> Result<TierManifest, String> {
    let mut schema_version: Option<u32> = None;
    let mut smoke_prebuild = Vec::new();
    let mut smoke_targets = Vec::new();
    let mut sanity_prebuild = Vec::new();
    let mut sanity_targets = Vec::new();
    let mut regression_default_remainder = false;
    let mut regression_include_lib_tests = false;
    let mut excluded_targets = Vec::new();

    let mut top = TopSection::None;
    let mut sub = SubList::None;
    let mut partial_target: Option<PartialTarget> = None;
    let mut partial_excluded: Option<PartialExcluded> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = strip_comment(raw_line).trim_end();
        if without_comment.trim().is_empty() {
            continue;
        }
        let indent = without_comment.bytes().take_while(|b| *b == b' ').count();
        if without_comment.as_bytes().get(indent) == Some(&b'\t') {
            return Err(format!(
                "line {line_no}: tabs are forbidden for indentation in test-tiers.yaml."
            ));
        }
        let trimmed = without_comment[indent..].trim();

        if indent == 0 {
            flush_item(
                sub,
                &mut partial_target,
                &mut partial_excluded,
                &mut smoke_targets,
                &mut sanity_targets,
                &mut excluded_targets,
            )?;
            sub = SubList::None;
            let (k, v) = split_kv(trimmed, line_no)?;
            match k {
                "schema_version" => {
                    let parsed = v.parse::<u32>().map_err(|_| {
                        format!("line {line_no}: invalid schema_version integer '{v}'.")
                    })?;
                    schema_version = Some(parsed);
                    top = TopSection::None;
                }
                "smoke" if v.is_empty() => top = TopSection::Smoke,
                "sanity" if v.is_empty() => top = TopSection::Sanity,
                "regression" if v.is_empty() => top = TopSection::Regression,
                other => {
                    return Err(format!(
                        "line {line_no}: unknown top-level key '{other}' in test-tiers.yaml."
                    ));
                }
            }
            continue;
        }

        if indent == 2 {
            flush_item(
                sub,
                &mut partial_target,
                &mut partial_excluded,
                &mut smoke_targets,
                &mut sanity_targets,
                &mut excluded_targets,
            )?;
            let (k, v) = split_kv(trimmed, line_no)?;
            match (top, k) {
                (TopSection::Smoke, "prebuild") => {
                    if v.is_empty() {
                        sub = SubList::SmokePrebuild;
                    } else {
                        smoke_prebuild = parse_inline_list(v, line_no)?;
                        sub = SubList::None;
                    }
                }
                (TopSection::Smoke, "targets") if v.is_empty() => sub = SubList::SmokeTargets,
                (TopSection::Sanity, "prebuild") => {
                    if v.is_empty() {
                        sub = SubList::SanityPrebuild;
                    } else {
                        sanity_prebuild = parse_inline_list(v, line_no)?;
                        sub = SubList::None;
                    }
                }
                (TopSection::Sanity, "targets") if v.is_empty() => sub = SubList::SanityTargets,
                (TopSection::Regression, "default_remainder") => {
                    regression_default_remainder = parse_bool(v, line_no, k)?;
                    sub = SubList::None;
                }
                (TopSection::Regression, "include_lib_tests") => {
                    regression_include_lib_tests = parse_bool(v, line_no, k)?;
                    sub = SubList::None;
                }
                (TopSection::Regression, "excluded_targets") if v.is_empty() => {
                    sub = SubList::ExcludedTargets;
                }
                (_, other) => {
                    return Err(format!(
                        "line {line_no}: unknown key '{other}' under section {top:?}."
                    ));
                }
            }
            continue;
        }

        if indent == 4 {
            let item = trimmed.strip_prefix("- ").ok_or_else(|| {
                format!("line {line_no}: expected list entry '- ...' at indent 4.")
            })?;
            match sub {
                SubList::SmokePrebuild => smoke_prebuild.push(unquote_scalar(item)),
                SubList::SanityPrebuild => sanity_prebuild.push(unquote_scalar(item)),
                SubList::SmokeTargets | SubList::SanityTargets => {
                    flush_item(
                        sub,
                        &mut partial_target,
                        &mut partial_excluded,
                        &mut smoke_targets,
                        &mut sanity_targets,
                        &mut excluded_targets,
                    )?;
                    let (k, v) = split_kv(item, line_no)?;
                    let mut entry = PartialTarget::default();
                    apply_target_field(&mut entry, k, v, line_no)?;
                    partial_target = Some(entry);
                }
                SubList::ExcludedTargets => {
                    flush_item(
                        sub,
                        &mut partial_target,
                        &mut partial_excluded,
                        &mut smoke_targets,
                        &mut sanity_targets,
                        &mut excluded_targets,
                    )?;
                    let (k, v) = split_kv(item, line_no)?;
                    let mut entry = PartialExcluded::default();
                    apply_excluded_field(&mut entry, k, v, line_no)?;
                    partial_excluded = Some(entry);
                }
                SubList::None => {
                    return Err(format!("line {line_no}: unexpected list item '{trimmed}'."));
                }
            }
            continue;
        }

        if indent == 6 {
            let (k, v) = split_kv(trimmed, line_no)?;
            if let Some(target) = partial_target.as_mut() {
                apply_target_field(target, k, v, line_no)?;
            } else if let Some(excluded) = partial_excluded.as_mut() {
                apply_excluded_field(excluded, k, v, line_no)?;
            } else {
                return Err(format!(
                    "line {line_no}: unexpected nested field '{trimmed}'."
                ));
            }
            continue;
        }

        return Err(format!(
            "line {line_no}: unexpected indentation ({indent} spaces) in test-tiers.yaml."
        ));
    }

    flush_item(
        sub,
        &mut partial_target,
        &mut partial_excluded,
        &mut smoke_targets,
        &mut sanity_targets,
        &mut excluded_targets,
    )?;

    let version = schema_version
        .ok_or_else(|| "test-tiers.yaml is missing required 'schema_version'.".to_owned())?;
    if version != SUPPORTED_SCHEMA_VERSION {
        return Err(format!(
            "unsupported test-tiers.yaml schema_version={version}; expected {SUPPORTED_SCHEMA_VERSION}."
        ));
    }

    Ok(TierManifest {
        schema_version: version,
        smoke_prebuild,
        smoke_targets,
        sanity_prebuild,
        sanity_targets,
        regression_default_remainder,
        regression_include_lib_tests,
        excluded_targets,
    })
}

/// Loads `.srx/test-tiers.yaml` from `repo_root`.
pub fn load_manifest(repo_root: &Path) -> Result<TierManifest, String> {
    let path = repo_root.join(MANIFEST_REL_PATH);
    let text = read_regular_utf8_capped(&path, MAX_MANIFEST_BYTES)
        .map_err(|e| format!("failed to read {MANIFEST_REL_PATH}: {e}"))?;
    parse_manifest(&text)
}

/// Discovers all integration test targets `crates/<crate>/tests/<stem>.rs`.
pub fn discover_workspace_tests(repo_root: &Path) -> Result<BTreeSet<(String, String)>, String> {
    let mut found = BTreeSet::new();
    let crates_dir = repo_root.join("crates");
    let entries = fs::read_dir(&crates_dir)
        .map_err(|e| format!("failed to read {}: {e}", crates_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read crates entry: {e}"))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("failed to inspect crates entry: {e}"))?;
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let crate_name = entry.file_name().to_string_lossy().into_owned();
        let tests_dir = entry.path().join("tests");
        if !tests_dir.is_dir() {
            continue;
        }
        let test_entries = fs::read_dir(&tests_dir)
            .map_err(|e| format!("failed to read {}: {e}", tests_dir.display()))?;
        for test_entry in test_entries {
            let test_entry =
                test_entry.map_err(|e| format!("failed to read test dir entry: {e}"))?;
            let test_type = test_entry
                .file_type()
                .map_err(|e| format!("failed to inspect test entry: {e}"))?;
            if !test_type.is_file() || test_type.is_symlink() {
                continue;
            }
            let file_name = test_entry.file_name().to_string_lossy().into_owned();
            if let Some(stem) = file_name.strip_suffix(".rs")
                && !stem.is_empty()
            {
                found.insert((crate_name.clone(), stem.to_owned()));
            }
        }
    }
    Ok(found)
}

/// Validates manifest consistency and partitions all discovered tests into tiers.
pub fn validate_and_partition(
    manifest: &TierManifest,
    discovered: &BTreeSet<(String, String)>,
) -> Result<TierPartition, Vec<String>> {
    let mut errors = Vec::new();
    if manifest.smoke_targets.is_empty() {
        errors.push("smoke.targets must not be empty.".to_owned());
    }
    if manifest.sanity_targets.is_empty() {
        errors.push("sanity.targets must not be empty.".to_owned());
    }
    if !manifest.regression_default_remainder {
        errors.push("regression.default_remainder must be true to cover all tests.".to_owned());
    }

    let mut smoke_set = BTreeSet::new();
    for t in &manifest.smoke_targets {
        let key = (t.crate_name.clone(), t.test_name.clone());
        if !smoke_set.insert(key.clone()) {
            errors.push(format!("duplicate smoke target: {}/{}", key.0, key.1));
        }
        if !discovered.contains(&key) {
            errors.push(format!(
                "stale smoke target missing file crates/{}/tests/{}.rs",
                key.0, key.1
            ));
        }
    }

    let mut sanity_set = BTreeSet::new();
    for t in &manifest.sanity_targets {
        let key = (t.crate_name.clone(), t.test_name.clone());
        if !sanity_set.insert(key.clone()) {
            errors.push(format!("duplicate sanity target: {}/{}", key.0, key.1));
        }
        if smoke_set.contains(&key) {
            errors.push(format!(
                "target {}/{} is assigned to both smoke and sanity.",
                key.0, key.1
            ));
        }
        if !discovered.contains(&key) {
            errors.push(format!(
                "stale sanity target missing file crates/{}/tests/{}.rs",
                key.0, key.1
            ));
        }
    }

    let mut excluded_set = BTreeSet::new();
    for e in &manifest.excluded_targets {
        let key = (e.crate_name.clone(), e.test_name.clone());
        if !excluded_set.insert(key.clone()) {
            errors.push(format!("duplicate excluded target: {}/{}", key.0, key.1));
        }
        if smoke_set.contains(&key) || sanity_set.contains(&key) {
            errors.push(format!(
                "excluded target {}/{} also appears in smoke or sanity.",
                key.0, key.1
            ));
        }
        if !discovered.contains(&key) {
            errors.push(format!(
                "stale excluded target missing file crates/{}/tests/{}.rs",
                key.0, key.1
            ));
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut regression = Vec::new();
    for key in discovered {
        if !smoke_set.contains(key) && !sanity_set.contains(key) && !excluded_set.contains(key) {
            regression.push(key.clone());
        }
    }

    Ok(TierPartition {
        total: discovered.len(),
        smoke: smoke_set.into_iter().collect(),
        sanity: sanity_set.into_iter().collect(),
        regression,
        excluded: excluded_set.into_iter().collect(),
    })
}

/// Validates `.srx/test-tiers.yaml` as part of `cargo xtask validate`.
pub fn validate_manifest(repo_root: &Path, errors: &mut Vec<String>) {
    let manifest_path = repo_root.join(MANIFEST_REL_PATH);
    if !manifest_path.exists() && !repo_root.join("crates/srxd/Cargo.toml").is_file() {
        return;
    }
    let manifest = match load_manifest(repo_root) {
        Ok(m) => m,
        Err(e) => {
            errors.push(e);
            return;
        }
    };
    let discovered = match discover_workspace_tests(repo_root) {
        Ok(d) => d,
        Err(e) => {
            errors.push(e);
            return;
        }
    };
    if let Err(mut tier_errors) = validate_and_partition(&manifest, &discovered) {
        errors.append(&mut tier_errors);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    crate_name: String,
    no_default_features: bool,
    features: Option<String>,
}

fn group_targets(targets: &[TierTarget], is_windows: bool) -> BTreeMap<GroupKey, Vec<String>> {
    let mut groups: BTreeMap<GroupKey, Vec<String>> = BTreeMap::new();
    for t in targets {
        if t.cdp || (is_windows && t.unix_only) {
            continue;
        }
        let key = GroupKey {
            crate_name: t.crate_name.clone(),
            no_default_features: t.no_default_features,
            features: t.features.clone(),
        };
        groups.entry(key).or_default().push(t.test_name.clone());
    }
    groups
}

fn format_command_preview(args: &[String]) -> String {
    format!("cargo {}", args.join(" "))
}

fn build_prebuild_commands(bins: &[String], offline: bool, jobs: Option<&str>) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if bins.iter().any(|b| b == "srxd") {
        let mut args = vec![
            "build".to_owned(),
            "-p".to_owned(),
            "srxd".to_owned(),
            "--bin".to_owned(),
            "srxd".to_owned(),
            "--no-default-features".to_owned(),
        ];
        if offline {
            args.push("--offline".to_owned());
        }
        if let Some(j) = jobs {
            args.push("-j".to_owned());
            args.push(j.to_owned());
        }
        cmds.push(args);
    }
    let others: Vec<&String> = bins.iter().filter(|b| b.as_str() != "srxd").collect();
    if !others.is_empty() {
        let mut args = vec!["build".to_owned()];
        for b in others {
            args.push("-p".to_owned());
            args.push(b.clone());
        }
        if offline {
            args.push("--offline".to_owned());
        }
        if let Some(j) = jobs {
            args.push("-j".to_owned());
            args.push(j.to_owned());
        }
        cmds.push(args);
    }
    cmds
}

fn build_group_commands(
    groups: &BTreeMap<GroupKey, Vec<String>>,
    offline: bool,
    jobs: Option<&str>,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    for (key, tests) in groups {
        let mut args = vec!["test".to_owned(), "-p".to_owned(), key.crate_name.clone()];
        if key.no_default_features {
            args.push("--no-default-features".to_owned());
        }
        if let Some(features) = &key.features {
            args.push("--features".to_owned());
            args.push(features.clone());
        }
        if offline {
            args.push("--offline".to_owned());
        }
        if let Some(j) = jobs {
            args.push("-j".to_owned());
            args.push(j.to_owned());
        }
        for t in tests {
            args.push("--test".to_owned());
            args.push(t.clone());
        }
        cmds.push(args);
    }
    cmds
}

fn run_cargo_step(repo_root: &Path, args: &[String], dry_run: bool) -> Result<(), String> {
    println!(">> {}", format_command_preview(args));
    if dry_run {
        return Ok(());
    }
    let status = Command::new("cargo")
        .current_dir(repo_root)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run {}: {e}", format_command_preview(args)))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} exited with status {:?}",
            format_command_preview(args),
            status.code()
        ))
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn print_usage() {
    println!(
        "Usage: cargo xtask test <smoke|sanity|regression|check|list> [flags]\n\
         Subcommands:\n\
         \x20 check       Validate .srx/test-tiers.yaml against workspace test files\n\
         \x20 list        List targets (--tier smoke|sanity|regression|excluded) [--json]\n\
         \x20 smoke       Run fast boot, wire, confinement, and surface smoke suite\n\
         \x20 sanity      Run live daemon, CDP, GPUI, TUI, CLI, Web, and contract sanity suite\n\
         \x20 regression  Run full workspace tests (or --only for remainder targets)\n\
         Flags: [--dry-run] [--offline] [--skip-prebuild] [--only] [-j <N>|--jobs <N>]"
    );
}

#[derive(Debug, Default)]
struct RunOpts {
    dry_run: bool,
    offline: bool,
    skip_prebuild: bool,
    only: bool,
    jobs: Option<String>,
}

fn parse_run_opts(args: &[String]) -> Result<RunOpts, String> {
    let mut opts = RunOpts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => opts.dry_run = true,
            "--offline" => opts.offline = true,
            "--skip-prebuild" => opts.skip_prebuild = true,
            "--only" => opts.only = true,
            "-j" | "--jobs" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for '{}'.", args[i]));
                };
                if val.parse::<u32>().ok().filter(|n| *n > 0).is_none() {
                    return Err(format!(
                        "invalid job count '{val}'; expected positive integer."
                    ));
                }
                opts.jobs = Some(val.clone());
                i += 1;
            }
            other => return Err(format!("unknown test flag '{other}'.")),
        }
        i += 1;
    }
    Ok(opts)
}

fn print_tier_json(name: &str, items: &[(String, String)]) -> String {
    let mut buf = format!("\"{}\":[", json_escape(name));
    for (idx, (c, t)) in items.iter().enumerate() {
        if idx > 0 {
            buf.push(',');
        }
        buf.push_str(&format!("\"{}/{}\"", json_escape(c), json_escape(t)));
    }
    buf.push(']');
    buf
}

fn run_list(repo_root: &Path, args: &[String]) -> Result<u8, String> {
    let mut tier: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for '--tier'.".to_owned());
                };
                match val.as_str() {
                    "smoke" | "sanity" | "regression" | "excluded" => tier = Some(val.clone()),
                    other => {
                        return Err(format!(
                            "unknown tier '{other}'; expected smoke, sanity, regression, or excluded."
                        ));
                    }
                }
                i += 1;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown test list flag '{other}'.")),
        }
        i += 1;
    }

    let manifest = load_manifest(repo_root)?;
    let discovered = discover_workspace_tests(repo_root)?;
    let partition =
        validate_and_partition(&manifest, &discovered).map_err(|errs| errs.join("\n"))?;

    if as_json {
        let mut fields = Vec::new();
        fields.push(format!("\"total\":{}", partition.total));
        match tier.as_deref() {
            Some("smoke") => fields.push(print_tier_json("smoke", &partition.smoke)),
            Some("sanity") => fields.push(print_tier_json("sanity", &partition.sanity)),
            Some("regression") => fields.push(print_tier_json("regression", &partition.regression)),
            Some("excluded") => fields.push(print_tier_json("excluded", &partition.excluded)),
            _ => {
                fields.push(print_tier_json("smoke", &partition.smoke));
                fields.push(print_tier_json("sanity", &partition.sanity));
                fields.push(print_tier_json("regression", &partition.regression));
                fields.push(print_tier_json("excluded", &partition.excluded));
            }
        }
        println!("{{{}}}", fields.join(","));
    } else {
        let sections: Vec<(&str, &[(String, String)])> = match tier.as_deref() {
            Some("smoke") => vec![("smoke", &partition.smoke)],
            Some("sanity") => vec![("sanity", &partition.sanity)],
            Some("regression") => vec![("regression", &partition.regression)],
            Some("excluded") => vec![("excluded", &partition.excluded)],
            _ => vec![
                ("smoke", &partition.smoke),
                ("sanity", &partition.sanity),
                ("regression", &partition.regression),
                ("excluded", &partition.excluded),
            ],
        };
        for (label, items) in sections {
            println!("[{label}] ({})", items.len());
            for (c, t) in items {
                println!("  {c}/{t}");
            }
        }
    }
    Ok(EXIT_PASS)
}

/// Dispatches `cargo xtask test <smoke|sanity|regression|check|list>`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<u8, String> {
    let sub = args.first().map(String::as_str);
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            Ok(EXIT_PASS)
        }
        Some("check") => {
            if !rest.is_empty() {
                return Err(format!("unexpected test check argument '{}'.", rest[0]));
            }
            let manifest = load_manifest(repo_root)?;
            let discovered = discover_workspace_tests(repo_root)?;
            let part =
                validate_and_partition(&manifest, &discovered).map_err(|errs| errs.join("\n"))?;
            println!(
                "OK: test-tiers schema={} total={} smoke={} sanity={} regression={} excluded={}",
                manifest.schema_version,
                part.total,
                part.smoke.len(),
                part.sanity.len(),
                part.regression.len(),
                part.excluded.len()
            );
            Ok(EXIT_PASS)
        }
        Some("list") => run_list(repo_root, rest),
        Some("smoke") => {
            let opts = parse_run_opts(rest)?;
            let manifest = load_manifest(repo_root)?;
            let discovered = discover_workspace_tests(repo_root)?;
            let _ =
                validate_and_partition(&manifest, &discovered).map_err(|errs| errs.join("\n"))?;
            if !opts.skip_prebuild {
                for cmd in build_prebuild_commands(
                    &manifest.smoke_prebuild,
                    opts.offline,
                    opts.jobs.as_deref(),
                ) {
                    run_cargo_step(repo_root, &cmd, opts.dry_run)?;
                }
            }
            let groups = group_targets(&manifest.smoke_targets, cfg!(windows));
            for cmd in build_group_commands(&groups, opts.offline, opts.jobs.as_deref()) {
                run_cargo_step(repo_root, &cmd, opts.dry_run)?;
            }
            println!(
                "OK: smoke tier ({} target(s)) completed.",
                manifest.smoke_targets.len()
            );
            Ok(EXIT_PASS)
        }
        Some("sanity") => {
            let opts = parse_run_opts(rest)?;
            let manifest = load_manifest(repo_root)?;
            let discovered = discover_workspace_tests(repo_root)?;
            let _ =
                validate_and_partition(&manifest, &discovered).map_err(|errs| errs.join("\n"))?;
            if !cfg!(windows) && !opts.skip_prebuild {
                for cmd in build_prebuild_commands(
                    &manifest.sanity_prebuild,
                    opts.offline,
                    opts.jobs.as_deref(),
                ) {
                    run_cargo_step(repo_root, &cmd, opts.dry_run)?;
                }
            }
            let groups = group_targets(&manifest.sanity_targets, cfg!(windows));
            for cmd in build_group_commands(&groups, opts.offline, opts.jobs.as_deref()) {
                run_cargo_step(repo_root, &cmd, opts.dry_run)?;
            }
            let has_cdp = manifest.sanity_targets.iter().any(|t| t.cdp);
            if has_cdp && !cfg!(windows) {
                if opts.dry_run {
                    println!(">> cargo xtask tdd cdp");
                } else {
                    let mode = env::var("CDP_GATE_MODE").unwrap_or_else(|_| "enforce".to_owned());
                    let rc = crate::cdp::run_cdp_gate(repo_root, opts.offline)?;
                    if rc != EXIT_PASS {
                        if mode.trim().eq_ignore_ascii_case("enforce") {
                            eprintln!(
                                "ERROR: sanity CDP gate exited with code {rc} (CDP_GATE_MODE={mode})."
                            );
                            return Ok(if rc == 0 { EXIT_TDD_DEFECT } else { rc });
                        }
                        eprintln!("WARN: sanity CDP gate exited with code {rc} in mode '{mode}'.");
                    }
                }
            }
            println!(
                "OK: sanity tier ({} target(s)) completed.",
                manifest.sanity_targets.len()
            );
            Ok(EXIT_PASS)
        }
        Some("regression") => {
            let opts = parse_run_opts(rest)?;
            let manifest = load_manifest(repo_root)?;
            let discovered = discover_workspace_tests(repo_root)?;
            let part =
                validate_and_partition(&manifest, &discovered).map_err(|errs| errs.join("\n"))?;
            if !opts.only {
                let mut args = vec!["test".to_owned(), "--workspace".to_owned()];
                if opts.offline {
                    args.push("--offline".to_owned());
                }
                if let Some(j) = opts.jobs.as_deref() {
                    args.push("-j".to_owned());
                    args.push(j.to_owned());
                }
                run_cargo_step(repo_root, &args, opts.dry_run)?;
            } else {
                if manifest.regression_include_lib_tests {
                    let mut args = vec![
                        "test".to_owned(),
                        "--workspace".to_owned(),
                        "--lib".to_owned(),
                    ];
                    if opts.offline {
                        args.push("--offline".to_owned());
                    }
                    if let Some(j) = opts.jobs.as_deref() {
                        args.push("-j".to_owned());
                        args.push(j.to_owned());
                    }
                    run_cargo_step(repo_root, &args, opts.dry_run)?;
                }
                let mut per_crate: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for (c, t) in &part.regression {
                    per_crate.entry(c.clone()).or_default().push(t.clone());
                }
                for (c, tests) in per_crate {
                    let mut args = vec!["test".to_owned(), "-p".to_owned(), c];
                    if opts.offline {
                        args.push("--offline".to_owned());
                    }
                    if let Some(j) = opts.jobs.as_deref() {
                        args.push("-j".to_owned());
                        args.push(j.to_owned());
                    }
                    for t in tests {
                        args.push("--test".to_owned());
                        args.push(t);
                    }
                    run_cargo_step(repo_root, &args, opts.dry_run)?;
                }
            }
            println!(
                "OK: regression tier ({} remainder target(s)) completed.",
                part.regression.len()
            );
            Ok(EXIT_PASS)
        }
        Some(other) => {
            print_usage();
            Err(format!("unknown test subcommand '{other}'."))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_YAML: &str = "\
schema_version: 1
smoke:
  prebuild: [srxd]
  targets:
    - crate: srx-proto
      test: proto
    - crate: srx-editor
      test: layer0_pure
      no_default_features: true
sanity:
  prebuild: [srxd, srx]
  targets:
    - crate: srx-ui
      test: gpui_headless_e2e
      features: gpui-headless
    - crate: srx-web
      test: web_cdp_live_e2e
      unix_only: true
      cdp: true
regression:
  default_remainder: true
  include_lib_tests: true
  excluded_targets:
    - crate: srx-ui
      test: visual_capture
      reason: opt-in harness
";

    fn sample_discovered() -> BTreeSet<(String, String)> {
        [
            ("srx-proto", "proto"),
            ("srx-editor", "layer0_pure"),
            ("srx-ui", "gpui_headless_e2e"),
            ("srx-web", "web_cdp_live_e2e"),
            ("srx-ui", "visual_capture"),
            ("srx-store", "kernel_v14"),
        ]
        .into_iter()
        .map(|(c, t)| (c.to_owned(), t.to_owned()))
        .collect()
    }

    #[test]
    fn parse_and_partition_valid_manifest() -> Result<(), String> {
        let manifest = parse_manifest(SAMPLE_YAML)?;
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.smoke_prebuild, vec!["srxd".to_owned()]);
        assert_eq!(
            manifest.sanity_prebuild,
            vec!["srxd".to_owned(), "srx".to_owned()]
        );
        let part = validate_and_partition(&manifest, &sample_discovered())
            .map_err(|errs| errs.join("; "))?;
        assert_eq!(part.total, 6);
        assert_eq!(part.smoke.len(), 2);
        assert_eq!(part.sanity.len(), 2);
        assert_eq!(part.excluded.len(), 1);
        assert_eq!(
            part.regression,
            vec![("srx-store".to_owned(), "kernel_v14".to_owned())]
        );
        Ok(())
    }

    #[test]
    fn rejects_overlap_between_smoke_and_sanity() -> Result<(), String> {
        let yaml = SAMPLE_YAML
            .replace("test: gpui_headless_e2e", "test: proto")
            .replace(
                "crate: srx-ui\n      test: proto",
                "crate: srx-proto\n      test: proto",
            );
        let manifest = parse_manifest(&yaml)?;
        let err = validate_and_partition(&manifest, &sample_discovered());
        assert!(err.is_err());
        let msgs = err.err().unwrap_or_default().join("\n");
        assert!(msgs.contains("both smoke and sanity"), "got: {msgs}");
        Ok(())
    }

    #[test]
    fn rejects_stale_target_missing_on_disk() -> Result<(), String> {
        let manifest = parse_manifest(SAMPLE_YAML)?;
        let mut discovered = sample_discovered();
        discovered.remove(&("srx-proto".to_owned(), "proto".to_owned()));
        let err = validate_and_partition(&manifest, &discovered);
        assert!(err.is_err());
        let msgs = err.err().unwrap_or_default().join("\n");
        assert!(msgs.contains("stale smoke target"), "got: {msgs}");
        Ok(())
    }

    #[test]
    fn rejects_unknown_yaml_key() {
        let yaml = format!("{SAMPLE_YAML}\nextra_key: true\n");
        let res = parse_manifest(&yaml);
        assert!(res.is_err());
    }

    #[test]
    fn groups_commands_by_crate_and_features_skipping_cdp() -> Result<(), String> {
        let manifest = parse_manifest(SAMPLE_YAML)?;
        let smoke_groups = group_targets(&manifest.smoke_targets, false);
        let smoke_cmds = build_group_commands(&smoke_groups, true, Some("2"));
        assert_eq!(smoke_cmds.len(), 2);
        assert!(smoke_cmds[0].contains(&"--no-default-features".to_owned()));
        assert!(smoke_cmds[0].contains(&"--offline".to_owned()));
        assert!(smoke_cmds[0].contains(&"-j".to_owned()));

        let sanity_groups = group_targets(&manifest.sanity_targets, false);
        let sanity_cmds = build_group_commands(&sanity_groups, false, None);
        assert_eq!(sanity_cmds.len(), 1);
        assert!(sanity_cmds[0].contains(&"gpui-headless".to_owned()));
        assert!(!sanity_cmds[0].iter().any(|a| a == "web_cdp_live_e2e"));
        Ok(())
    }
}
