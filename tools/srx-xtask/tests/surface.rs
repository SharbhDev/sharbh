use srx_xtask::release::parse_semver;
use srx_xtask::surface::{
    DynamicBudgets, DynamicMeasurement, GraphCeiling, GraphMeasurement, check_against_base,
    check_ceilings, check_deny_parity, check_dynamic_budgets, format_dynamic_json,
    format_report_json, measure_bin_dir_kib, parse_lane0_receipt_rss_mib, parse_ratchet_toml, run,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

const SAMPLE_CONFIG: &str = r#"
schema_version = 1
repo = "sharbh"
aggregation = "dedup_union"

[manifests]
locked = ["Cargo.toml"]
unlocked = []

[static_graph.runtime_default]
transitive_crates = 100
native_build_crates = 10

[static_graph.optional]
transitive_crates = 120
native_build_crates = 12

[dynamic_artifact]
shipped_binary_kib = 0
cold_compile_secs = 0
srxd_idle_rss_mib = 50

[zone2]
code_paths = [
  "crates/srx-editor/src/diff.rs",
  "vendor/zed-font-kit/**",
]

[exit_class_overrides]
zed-font-kit = "DisposableShim"
ring = "Custody"

[[deny_sunsets]]
id = "RUSTSEC-2026-0620"
sunset_version = "0.2.0"
review_after = "2027-06-01"
"#;

const SAMPLE_DENY: &str = r#"
[advisories]
ignore = [
  { id = "RUSTSEC-2026-0620", reason = "test" },
]
[bans]
deny = [
  { crate = "reqwest", wrappers = ["iroh"], reason = "test" },
]
[sources]
allow-git = []
"#;

fn make_temp_repo(label: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srx-surface-test-{label}-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(dir.join(".srx"))?;
    fs::create_dir_all(dir.join("adr"))?;
    Ok(dir)
}

#[test]
fn rejects_duplicate_and_unknown_keys() {
    let dup = SAMPLE_CONFIG.replace("repo = \"sharbh\"", "repo = \"sharbh\"\nrepo = \"x\"");
    assert!(parse_ratchet_toml(&dup).is_err());

    let unknown = SAMPLE_CONFIG.replace("repo = \"sharbh\"", "repo = \"sharbh\"\nbogus = 1");
    assert!(parse_ratchet_toml(&unknown).is_err());

    let bad_class = SAMPLE_CONFIG.replace("Custody", "UnknownLane");
    assert!(parse_ratchet_toml(&bad_class).is_err());
}

#[test]
fn rejects_net_new_and_unapproved_removed_zone2_paths() -> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp_repo("z2")?;
    let base = parse_ratchet_toml(SAMPLE_CONFIG)?;
    let ver = parse_semver("0.0.1")?;
    let live = GraphMeasurement {
        runtime_default: GraphCeiling {
            transitive_crates: 100,
            native_build_crates: 10,
        },
        optional: GraphCeiling {
            transitive_crates: 120,
            native_build_crates: 12,
        },
    };

    let mut added = base.clone();
    added.zone2_code_paths.push("crates/foo/bar.rs".to_owned());
    let errs = check_against_base(&dir, &added, &base, &live, &ver, None);
    assert!(errs.iter().any(|e| e.contains("Net-new Zone 2")));

    let mut removed = base.clone();
    removed.zone2_code_paths.pop();
    let errs = check_against_base(&dir, &removed, &base, &live, &ver, None);
    assert!(errs.iter().any(|e| e.contains("[[zone2_removals]]")));

    fs::write(
        dir.join("adr/0099-remove.md"),
        "# ADR\n**Status:** Accepted\n",
    )?;
    let with_adr = SAMPLE_CONFIG.replace("  \"vendor/zed-font-kit/**\",\n", "")
        + "\n[[zone2_removals]]\npath = \"vendor/zed-font-kit/**\"\nadr_path = \"adr/0099-remove.md\"\nreason = \"retired\"\n";
    let removed_ok = parse_ratchet_toml(&with_adr)?;
    let errs = check_against_base(&dir, &removed_ok, &base, &live, &ver, None);
    assert!(
        errs.is_empty(),
        "expected approved removal to pass: {errs:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn auto_passes_neutral_swaps_and_blocks_growth() -> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp_repo("swap")?;
    let base = parse_ratchet_toml(SAMPLE_CONFIG)?;
    let ver = parse_semver("0.0.1")?;

    let neutral = GraphMeasurement {
        runtime_default: GraphCeiling {
            transitive_crates: 99,
            native_build_crates: 10,
        },
        optional: GraphCeiling {
            transitive_crates: 120,
            native_build_crates: 11,
        },
    };
    assert!(check_ceilings(&base, &neutral).is_empty());
    assert!(check_against_base(&dir, &base, &base, &neutral, &ver, None).is_empty());

    let grown = GraphMeasurement {
        runtime_default: GraphCeiling {
            transitive_crates: 101,
            native_build_crates: 10,
        },
        optional: neutral.optional,
    };
    assert!(!check_ceilings(&base, &grown).is_empty());
    assert!(!check_against_base(&dir, &base, &base, &grown, &ver, None).is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn enforces_deny_allow_git_sunsets_and_review_dates() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_ratchet_toml(SAMPLE_CONFIG)?;
    let ok_ver = parse_semver("0.0.1")?;
    let expired_ver = parse_semver("0.2.0")?;

    assert!(check_deny_parity(&cfg, SAMPLE_DENY, &ok_ver, Some("2027-01-01")).is_empty());
    assert!(
        check_deny_parity(&cfg, SAMPLE_DENY, &expired_ver, None)
            .iter()
            .any(|e| e.contains("Expired [[deny_sunsets]]"))
    );
    assert!(
        check_deny_parity(&cfg, SAMPLE_DENY, &ok_ver, Some("2027-07-01"))
            .iter()
            .any(|e| e.contains("Overdue [[deny_sunsets]]"))
    );

    let bad_git = SAMPLE_DENY.replace("allow-git = []", "allow-git = [\"https://example.com/a\"]");
    assert!(
        check_deny_parity(&cfg, &bad_git, &ok_ver, None)
            .iter()
            .any(|e| e.contains("allow-git = []"))
    );
    Ok(())
}

#[test]
fn fails_closed_on_missing_base_and_formats_json() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_ratchet_toml(SAMPLE_CONFIG)?;
    let live = GraphMeasurement {
        runtime_default: GraphCeiling {
            transitive_crates: 95,
            native_build_crates: 8,
        },
        optional: GraphCeiling {
            transitive_crates: 110,
            native_build_crates: 9,
        },
    };
    let json = format_report_json(&cfg, &live, 0);
    assert!(json.contains("\"repo\":\"sharbh\""));
    assert!(json.contains("\"transitive_crates\":95"));
    assert!(json.contains("\"zone2_count\":2"));

    let dir = make_temp_repo("nobase")?;
    fs::write(dir.join("VERSION"), "0.0.1\n")?;
    fs::write(dir.join("deny.toml"), SAMPLE_DENY)?;
    fs::write(dir.join(".srx/ratchet.toml"), SAMPLE_CONFIG)?;
    let err = run(
        &dir,
        &[
            "check".to_owned(),
            "--base".to_owned(),
            "nonexistent-ref".to_owned(),
        ],
    );
    assert!(err.is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn dynamic_check_passes_within_budgets() -> Result<(), Box<dyn std::error::Error>> {
    let budgets = DynamicBudgets {
        shipped_binary_kib: 1024,
        cold_compile_secs: 60,
        srxd_idle_rss_mib: 50,
    };
    let measured = DynamicMeasurement {
        shipped_binary_kib: Some(1024),
        cold_compile_secs: Some(45),
        srxd_idle_rss_mib: Some(40),
    };
    let errs = check_dynamic_budgets(&budgets, &measured);
    assert!(errs.is_empty(), "expected pass, got {errs:?}");

    let cfg = parse_ratchet_toml(SAMPLE_CONFIG)?;
    let json = format_dynamic_json(&cfg, &measured, &errs);
    assert!(json.contains("\"passed\":true"));
    assert!(json.contains("\"srxd_idle_rss_mib\":40"));
    Ok(())
}

#[test]
fn dynamic_check_rejects_binary_compile_and_rss_overruns() {
    let budgets = DynamicBudgets {
        shipped_binary_kib: 100,
        cold_compile_secs: 30,
        srxd_idle_rss_mib: 50,
    };
    let over = DynamicMeasurement {
        shipped_binary_kib: Some(101),
        cold_compile_secs: Some(31),
        srxd_idle_rss_mib: Some(51),
    };
    let errs = check_dynamic_budgets(&budgets, &over);
    assert_eq!(errs.len(), 3);
    assert!(errs.iter().any(|e| e.contains("shipped_binary_kib")));
    assert!(errs.iter().any(|e| e.contains("cold_compile_secs")));
    assert!(errs.iter().any(|e| e.contains("srxd_idle_rss_mib")));

    let missing = DynamicMeasurement::default();
    let missing_errs = check_dynamic_budgets(&budgets, &missing);
    assert_eq!(missing_errs.len(), 3);
    assert!(
        missing_errs
            .iter()
            .all(|e| e.contains("no measurement provided"))
    );
}

#[test]
fn dynamic_check_skips_zero_unconfigured_budgets() {
    let budgets = DynamicBudgets {
        shipped_binary_kib: 0,
        cold_compile_secs: 0,
        srxd_idle_rss_mib: 50,
    };
    let measured = DynamicMeasurement {
        shipped_binary_kib: None,
        cold_compile_secs: None,
        srxd_idle_rss_mib: Some(32),
    };
    assert!(check_dynamic_budgets(&budgets, &measured).is_empty());
}

#[test]
fn parse_lane0_receipt_rss_mib_extracts_and_rounds_up_or_rejects_malformed()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp_repo("lane0")?;
    let exact = dir.join("exact.json");
    fs::write(&exact, r#"{"idle_rss_kib":40960,"passed":true}"#)?;
    assert_eq!(parse_lane0_receipt_rss_mib(&exact)?, 40);

    let rounded = dir.join("rounded.json");
    fs::write(&rounded, r#"{"idle_rss_kib":40961}"#)?;
    assert_eq!(parse_lane0_receipt_rss_mib(&rounded)?, 41);

    let missing_key = dir.join("missing.json");
    fs::write(&missing_key, r#"{"passed":true}"#)?;
    assert!(parse_lane0_receipt_rss_mib(&missing_key).is_err());

    let negative = dir.join("neg.json");
    fs::write(&negative, r#"{"idle_rss_kib":-1}"#)?;
    assert!(parse_lane0_receipt_rss_mib(&negative).is_err());

    let float_val = dir.join("float.json");
    fs::write(&float_val, r#"{"idle_rss_kib":1024.5}"#)?;
    assert!(parse_lane0_receipt_rss_mib(&float_val).is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn measure_bin_dir_kib_sums_regular_binaries_and_rejects_empty_dir()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = make_temp_repo("bindir")?;
    let empty = dir.join("empty");
    fs::create_dir_all(&empty)?;
    assert!(measure_bin_dir_kib(&empty).is_err());

    let bins = dir.join("release");
    fs::create_dir_all(&bins)?;
    fs::write(bins.join("srxd"), vec![0u8; 2048])?;
    fs::write(bins.join("srx"), vec![0u8; 1025])?;
    fs::write(bins.join("libsrx.rlib"), vec![0u8; 8192])?;
    fs::write(bins.join("srxd.d"), vec![0u8; 4096])?;
    fs::write(bins.join("receipt.json"), vec![0u8; 4096])?;
    fs::write(bins.join(".cargo-lock"), vec![0u8; 4096])?;
    fs::create_dir_all(bins.join("deps"))?;

    // 2048 + 1025 = 3073 bytes -> ceil(3073 / 1024) = 4 KiB
    assert_eq!(measure_bin_dir_kib(&bins)?, 4);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
