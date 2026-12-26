use srx_xtask::ratchet::{
    BaselineMap, evaluate_ratchet, parse_clippy_disallowed_json_line, parse_lint_baseline,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[test]
fn parse_lint_baseline_accepts_valid_schema() -> Result<(), String> {
    let yaml = r#"
# comment line
schema_version: 1
crates:
  srx:
    std::fs::File::open: 1
    std::os::unix::fs::PermissionsExt::from_mode: 21
  srxd:
    std::fs::remove_file: 74
"#;
    let map = parse_lint_baseline(yaml)?;
    assert_eq!(map.len(), 2);
    assert_eq!(map["srx"]["std::fs::File::open"], 1);
    assert_eq!(
        map["srx"]["std::os::unix::fs::PermissionsExt::from_mode"],
        21
    );
    assert_eq!(map["srxd"]["std::fs::remove_file"], 74);
    Ok(())
}

#[test]
fn parse_lint_baseline_rejects_missing_schema_or_bad_counts() {
    assert!(parse_lint_baseline("crates:\n  srx:\n    std::fs::read: 1\n").is_err());
    assert!(parse_lint_baseline("schema_version: 2\ncrates:\n").is_err());
    assert!(parse_lint_baseline("schema_version: 1\ncrates:\n  srx:\n    a: -1\n").is_err());
    assert!(parse_lint_baseline("schema_version: 1\ncrates:\n  srx:\n    a: abc\n").is_err());
}

#[test]
fn parse_clippy_json_line_matches_disallowed_methods_only() {
    let unix_line = r#"{"reason":"compiler-message","package_id":"path+file:///repo/crates/srx-llm#0.0.1","manifest_path":"/repo/crates/srx-llm/Cargo.toml","target":{"name":"srx_llm"},"message":{"code":{"code":"clippy::disallowed_methods","explanation":null},"message":"use of a disallowed method `std::fs::File::open`"}}"#;
    assert_eq!(
        parse_clippy_disallowed_json_line(unix_line),
        Some(("srx-llm".to_owned(), "std::fs::File::open".to_owned()))
    );

    let win_line = r#"{"reason":"compiler-message","manifest_path":"D:\\repo\\crates\\srx-web\\Cargo.toml","target":{"name":"srx_web"},"message":{"code":{"code":"clippy::disallowed_methods"},"message":"use of a disallowed associated function `std::fs::write`"}}"#;
    assert_eq!(
        parse_clippy_disallowed_json_line(win_line),
        Some(("srx-web".to_owned(), "std::fs::write".to_owned()))
    );

    let artifact_line =
        r#"{"reason":"compiler-artifact","package_id":"foo","target":{"name":"foo"}}"#;
    assert_eq!(parse_clippy_disallowed_json_line(artifact_line), None);

    let other_lint = r#"{"reason":"compiler-message","manifest_path":"/repo/crates/srx/Cargo.toml","message":{"code":{"code":"clippy::unwrap_used"},"message":"used `unwrap()`"}}"#;
    assert_eq!(parse_clippy_disallowed_json_line(other_lint), None);
}

#[test]
fn evaluate_ratchet_reports_regressions_and_headroom() {
    let mut baseline: BaselineMap = BTreeMap::new();
    baseline
        .entry("srx".to_owned())
        .or_default()
        .insert("std::fs::read".to_owned(), 3);
    baseline
        .entry("srx".to_owned())
        .or_default()
        .insert("std::fs::write".to_owned(), 2);

    let mut live_ok: BaselineMap = BTreeMap::new();
    live_ok
        .entry("srx".to_owned())
        .or_default()
        .insert("std::fs::read".to_owned(), 2);
    live_ok
        .entry("srx".to_owned())
        .or_default()
        .insert("std::fs::write".to_owned(), 2);
    let ok_report = evaluate_ratchet(&baseline, &live_ok);
    assert_eq!(ok_report.total_baseline, 5);
    assert_eq!(ok_report.total_live, 4);
    assert!(ok_report.violations.is_empty());

    let mut live_bad = live_ok;
    live_bad
        .entry("srx".to_owned())
        .or_default()
        .insert("std::fs::read".to_owned(), 4);
    live_bad
        .entry("srx-new".to_owned())
        .or_default()
        .insert("std::fs::copy".to_owned(), 1);
    let bad_report = evaluate_ratchet(&baseline, &live_bad);
    assert_eq!(bad_report.violations.len(), 2);
    assert_eq!(bad_report.violations[0].crate_name, "srx");
    assert_eq!(bad_report.violations[0].baseline, 3);
    assert_eq!(bad_report.violations[0].live, 4);
    assert_eq!(bad_report.violations[1].crate_name, "srx-new");
    assert_eq!(bad_report.violations[1].baseline, 0);
    assert_eq!(bad_report.violations[1].live, 1);
}

#[test]
fn real_repo_lint_baseline_parses_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../.srx/lint-baseline.yaml");
    let text = fs::read_to_string(path)?;
    let parsed = parse_lint_baseline(&text)?;
    assert!(parsed.contains_key("srx"));
    assert!(parsed.contains_key("srxd"));
    Ok(())
}
