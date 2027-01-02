use srx_research::model::{
    CATALOG_REL_PATH, Catalog, GradeConfidence, PaperRecord, RejectedRecord, SweptWindow, TrustTier,
};
use srx_research::policy::{
    DueStatus, evaluate_due, find_shallow_prose_issue, find_ste_violation, lookup_source_class,
    validate_grade,
};
use srx_research::sha256::sha256_hex;
use srx_research::{
    BatchObservation, CoverageCheckOptions, ResearchCheckOptions, StoppingRuleConfig,
    audit_repo_citations, audit_repo_coverage, audit_repo_coverage_with_options, check_repo,
    check_repo_with_options, evaluate_stopping_rule, write_rendered_views,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_repo(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-research-{name}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).ok();
    dir
}

fn seed_minimal_repo(root: &Path, catalog_json: &str) {
    fs::create_dir_all(root.join("research")).ok();
    fs::create_dir_all(root.join("specs")).ok();
    fs::create_dir_all(root.join("adr")).ok();
    fs::write(root.join("VERSION"), "0.0.1\n").ok();
    fs::write(root.join("specs/sandbox.md"), "# Sandbox\n").ok();
    fs::write(root.join("adr/0007-sandbox.md"), "# ADR-0007\n").ok();
    fs::write(root.join(CATALOG_REL_PATH), catalog_json).ok();
}

fn valid_catalog_json() -> &'static str {
    r#"{
  "schema": "sharbh.research-catalog/v1",
  "updated": "2026-12-20",
  "domains": [
    {
      "slug": "security",
      "title": "Agent Security and Sandboxing",
      "specs": ["specs/sandbox.md"],
      "adrs": ["adr/0007-sandbox.md"],
      "components": ["srx-sandbox", "srx-policy"],
      "scope": "Covers prompt injection defense and capability sandboxing.",
      "axes": ["foundational", "recent", "threat"]
    }
  ],
  "swept": [
    {
      "from": "2026-12-01",
      "to": "2026-12-20",
      "run": "2026-12-20",
      "battery": "targeted",
      "domains": ["security"],
      "hits_evaluated": 10,
      "admitted": 1,
      "rejected": 1,
      "notes": "Unit test sweep."
    }
  ],
  "papers": [
    {
      "canonical_id": "arxiv:2503.18813",
      "pinned_id": "2503.18813v1",
      "channel": "arxiv",
      "title": "Defeating Prompt Injections by Design",
      "authors": ["Edoardo Debenedetti", "Ilia Shumailov"],
      "published": "2025-03-24",
      "venue": "arXiv",
      "peer_reviewed": false,
      "primary_category": "cs.CR",
      "abs_url": "https://arxiv.org/abs/2503.18813v1",
      "pdf_url": "https://arxiv.org/pdf/2503.18813v1",
      "doi": null,
      "code_url": null,
      "domain": "security",
      "subdomain": "prompt-injection",
      "sharbh_components": ["srx-sandbox", "srx-policy"],
      "target_artifacts": ["specs/sandbox.md", "adr/0007-sandbox.md"],
      "relation": "adopt",
      "trust_tier": "T1",
      "adjudication": "preprint",
      "liveness": "active",
      "grade_confidence": "high",
      "confidence_domains": ["tier-default"],
      "summary": "CaMeL separates privileged planning from quarantined untrusted data reads and enforces capability checks.",
      "claims": [
        {
          "id": "C1",
          "claim": "Dual-LLM isolation with capability policies blocks data-driven control flow.",
          "evidence": "Evaluated on AgentDojo benchmark tasks with strict policy enforcement.",
          "sharbh_implication": "Keep privileged planner and quarantined reader separated behind AgentPolicyGate.",
          "target_artifact": "specs/sandbox.md"
        }
      ],
      "limitations": "Adds orchestration overhead when tasks need repeated untrusted data extraction.",
      "cache_pdf_sha256": null,
      "cache_text_sha256": null,
      "admitted_on": "2026-12-20"
    }
  ],
  "rejected": [
    {
      "canonical_id": "arxiv:2612.26821",
      "title": "Triptych RTL",
      "url": "https://arxiv.org/abs/2612.26821v1",
      "source_domain": "memory",
      "reason_code": "OFF_DOMAIN_HARDWARE_RTL",
      "reason": "Evaluates RTL hardware debugging, outside Sharbh software ADE scope.",
      "evaluated_on": "2026-12-20"
    }
  ]
}
"#
}

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn stopping_rule_covers_all_transitions() {
    let cfg = StoppingRuleConfig::default();
    let mut axes = BTreeMap::new();
    axes.insert("foundational".to_owned(), 1);
    axes.insert("recent".to_owned(), 1);
    axes.insert("threat".to_owned(), 1);

    // Below min_queries -> unexhausted
    let d1 = evaluate_stopping_rule(
        &[BatchObservation {
            candidates_evaluated: 10,
            novel_claims_admitted: 0,
        }],
        &axes,
        &cfg,
        None,
        false,
    )
    .unwrap_or_else(|e| panic!("unexpected err: {e}"));
    assert_eq!(d1.exhaustion, "unexhausted");
    assert!(!d1.should_stop);

    // Marginal yield below threshold after min_queries -> saturated-by-rule
    let low_batches = vec![
        BatchObservation {
            candidates_evaluated: 10,
            novel_claims_admitted: 2,
        },
        BatchObservation {
            candidates_evaluated: 10,
            novel_claims_admitted: 0,
        },
        BatchObservation {
            candidates_evaluated: 10,
            novel_claims_admitted: 0,
        },
    ];
    let d2 = evaluate_stopping_rule(&low_batches, &axes, &cfg, None, false)
        .unwrap_or_else(|e| panic!("unexpected err: {e}"));
    assert_eq!(d2.exhaustion, "saturated-by-rule");
    assert_eq!(
        d2.stop_reason.as_deref(),
        Some("marginal_yield_below_threshold")
    );
    assert!(d2.should_stop);

    // Substrate exhausted -> exhausted with no stop_reason
    let high_batches = vec![
        BatchObservation {
            candidates_evaluated: 5,
            novel_claims_admitted: 3,
        },
        BatchObservation {
            candidates_evaluated: 5,
            novel_claims_admitted: 3,
        },
        BatchObservation {
            candidates_evaluated: 5,
            novel_claims_admitted: 3,
        },
    ];
    let d3 = evaluate_stopping_rule(&high_batches, &axes, &cfg, None, true)
        .unwrap_or_else(|e| panic!("unexpected err: {e}"));
    assert_eq!(d3.exhaustion, "exhausted");
    assert!(d3.stop_reason.is_none());

    // Deferred rate-limited -> unexhausted stop
    let d4 = evaluate_stopping_rule(&high_batches, &axes, &cfg, Some("rate-limited"), false)
        .unwrap_or_else(|e| panic!("unexpected err: {e}"));
    assert_eq!(d4.exhaustion, "unexhausted");
    assert_eq!(d4.stop_reason.as_deref(), Some("rate-limited"));
}

#[test]
fn ttl_reuse_policy_handles_mutable_and_immutable_classes() {
    let imm = lookup_source_class("arxiv-versioned").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(evaluate_due(imm, None, 1000), DueStatus::Due);
    assert_eq!(evaluate_due(imm, Some(100), 10_000_000), DueStatus::Fresh);

    let mut_cls = lookup_source_class("arxiv-listing").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        evaluate_due(mut_cls, Some(1000), 1000 + 3600),
        DueStatus::Fresh
    );
    assert_eq!(
        evaluate_due(mut_cls, Some(1000), 1000 + 90_000),
        DueStatus::Due
    );
}

#[test]
fn grade_and_prose_validators_catch_defects() {
    assert!(
        validate_grade(
            TrustTier::T0,
            GradeConfidence::High,
            &["tier-default".to_owned()]
        )
        .is_err()
    );
    assert!(
        validate_grade(
            TrustTier::T2,
            GradeConfidence::High,
            &["tier-default".to_owned()]
        )
        .is_err()
    );
    assert!(
        validate_grade(
            TrustTier::T2,
            GradeConfidence::High,
            &["replicated".to_owned()]
        )
        .is_ok()
    );

    assert!(
        find_shallow_prose_issue("Real-world coding unfolds as a continuous stream of.").is_some()
    );
    assert!(find_shallow_prose_issue("It can use degrade quality on tasks.").is_some());
    assert!(find_shallow_prose_issue("Sharbh enforces strict OS confinement.").is_none());

    assert_eq!(
        find_ste_violation("We utilize Cedar policies."),
        Some("utilize")
    );
    assert_eq!(
        find_ste_violation("It doesn't or won't fail."),
        Some("won't")
    );
    assert!(find_ste_violation("Use `utilize` in quotes only.").is_none());
}

#[test]
fn render_is_deterministic_and_check_catches_drift_and_pdfs() {
    let dir = temp_repo("render-check");
    seed_minimal_repo(&dir, valid_catalog_json());

    let catalog = srx_research::Catalog::load(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("load failed: {e}"));
    let written = write_rendered_views(&dir, &catalog, "0.0.1")
        .unwrap_or_else(|e| panic!("render failed: {e}"));
    assert_eq!(written.len(), 4);

    let (_, v_ok) = check_repo(&dir, true).unwrap_or_else(|e| panic!("check failed: {e}"));
    assert!(v_ok.is_empty(), "unexpected violations: {v_ok:?}");

    // Second render is a no-op.
    let written2 = write_rendered_views(&dir, &catalog, "0.0.1")
        .unwrap_or_else(|e| panic!("render2 failed: {e}"));
    assert!(written2.is_empty());

    // Introduce drift + forbidden PDF.
    fs::write(dir.join("research/security.md"), "# tampered\n").ok();
    fs::write(dir.join("research/forbidden.pdf"), b"%PDF-1.4\n").ok();
    let (_, v_bad) = check_repo(&dir, true).unwrap_or_else(|e| panic!("check2 failed: {e}"));
    let codes: Vec<&str> = v_bad.iter().map(|v| v.code).collect();
    assert!(
        codes.contains(&"RENDER_DRIFT"),
        "expected RENDER_DRIFT in {codes:?}"
    );
    assert!(
        codes.contains(&"COMMITTED_PDF_FORBIDDEN"),
        "expected COMMITTED_PDF_FORBIDDEN in {codes:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_repo_citations_flags_uncataloged_urls() {
    let dir = temp_repo("audit-citations");
    seed_minimal_repo(&dir, valid_catalog_json());
    fs::write(
        dir.join("specs/sandbox.md"),
        "# Sandbox\n\nKnown: [CaMeL](https://arxiv.org/abs/2503.18813v1).\nUnknown: [Ghost](https://arxiv.org/abs/9999.99999v1).\n",
    )
    .ok();

    let (checked, violations) =
        audit_repo_citations(&dir).unwrap_or_else(|e| panic!("audit failed: {e}"));
    assert_eq!(checked, 2);
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].code, "UNCITED_IN_CATALOG");
    assert!(violations[0].message.contains("9999.99999"));

    fs::write(
        dir.join("specs/sandbox.md"),
        "# Sandbox\n\nKnown: [CaMeL](https://arxiv.org/abs/2503.18813v1).\n",
    )
    .ok();
    let (checked2, violations2) =
        audit_repo_citations(&dir).unwrap_or_else(|e| panic!("audit2 failed: {e}"));
    assert_eq!(checked2, 1);
    assert!(violations2.is_empty());

    // Principles dir, all design/*.md files, OpenAlex, RFC, and parenthesized DOIs.
    fs::create_dir_all(dir.join("principles")).ok();
    fs::create_dir_all(dir.join("design")).ok();
    fs::write(
        dir.join("principles/test.md"),
        "# Test\n\n[OA](https://openalex.org/W9999999999) [RFC](https://www.rfc-editor.org/rfc/rfc9999) [DOI](https://doi.org/10.1016/0005-1098(83)90046-8)\n~~~markdown\nhttps://arxiv.org/abs/8888.88888v1\n~~~\n",
    )
    .ok();
    fs::write(
        dir.join("design/principles.md"),
        "# Brief\n\n[Missing](https://doi.org/10.1234/missing)\n",
    )
    .ok();
    fs::write(
        dir.join("design/architecture.md"),
        "# Arch\n\n[GhostArch](https://arxiv.org/abs/9999.88888v1)\n",
    )
    .ok();
    let (checked3, violations3) =
        audit_repo_citations(&dir).unwrap_or_else(|e| panic!("audit3 failed: {e}"));
    assert_eq!(checked3, 6);
    assert_eq!(violations3.len(), 5);
    assert!(
        violations3
            .iter()
            .any(|v| v.message.contains("openalex:W9999999999"))
    );
    assert!(violations3.iter().any(|v| v.message.contains("rfc:9999")));
    assert!(
        violations3
            .iter()
            .any(|v| v.message.contains("doi:10.1016/0005-1098(83)90046-8"))
    );
    assert!(
        violations3
            .iter()
            .any(|v| v.file == "design/principles.md" && v.message.contains("10.1234/missing"))
    );
    assert!(
        violations3
            .iter()
            .any(|v| v.file == "design/architecture.md" && v.message.contains("9999.88888"))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_workspace_research_catalog_is_valid() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);
    if !root.join(CATALOG_REL_PATH).is_file() {
        return;
    }
    let (catalog, violations) =
        check_repo(root, true).unwrap_or_else(|e| panic!("live check failed: {e}"));
    assert!(violations.is_empty(), "live violations: {violations:?}");
    assert_eq!(catalog.domains.len(), 12);
    assert!(catalog.papers.len() >= 95);
    let (_checked, cit_violations) =
        audit_repo_citations(root).unwrap_or_else(|e| panic!("citation audit failed: {e}"));
    assert!(
        cit_violations.is_empty(),
        "uncataloged repo citations: {cit_violations:?}"
    );
}

#[test]
fn catalog_json_roundtrip_is_lossless() {
    let parsed = srx_research::json::JsonValue::parse(valid_catalog_json())
        .unwrap_or_else(|e| panic!("json parse failed: {e}"));
    let original = Catalog::from_json(&parsed).unwrap_or_else(|e| panic!("from_json failed: {e}"));
    let serialized = original.to_json().to_pretty_string();
    let reparsed = srx_research::json::JsonValue::parse(&serialized)
        .unwrap_or_else(|e| panic!("reparse failed: {e}"));
    let roundtrip =
        Catalog::from_json(&reparsed).unwrap_or_else(|e| panic!("roundtrip from_json failed: {e}"));
    assert_eq!(original, roundtrip);
}

#[test]
fn admit_reject_and_record_sweep_enforce_invariants() {
    let dir = temp_repo("mutations");
    seed_minimal_repo(&dir, valid_catalog_json());
    let mut catalog =
        Catalog::load(&dir.join(CATALOG_REL_PATH)).unwrap_or_else(|e| panic!("load failed: {e}"));

    // Build a valid new paper record by cloning and changing IDs.
    let mut dup = catalog.papers[0].clone();
    assert!(catalog.admit_paper(&dir, dup.clone()).is_err());

    // Collision with rejected ledger fails.
    dup.canonical_id = catalog.rejected[0].canonical_id.clone();
    assert!(catalog.admit_paper(&dir, dup.clone()).is_err());

    // Fresh valid paper admits cleanly.
    dup.canonical_id = "arxiv:2501.00001".to_owned();
    dup.pinned_id = "2501.00001v1".to_owned();
    dup.title = "Fresh Capability Isolation Study".to_owned();
    assert!(catalog.admit_paper(&dir, dup).is_ok());
    assert_eq!(catalog.papers.len(), 2);

    // Rejecting an already admitted ID fails.
    let bad_rej = RejectedRecord {
        canonical_id: "arxiv:2501.00001".to_owned(),
        title: "Dup".to_owned(),
        url: "https://arxiv.org/abs/2501.00001v1".to_owned(),
        source_domain: "security".to_owned(),
        reason_code: "OFF_DOMAIN".to_owned(),
        reason: "Already admitted.".to_owned(),
        evaluated_on: "2026-12-20".to_owned(),
    };
    assert!(catalog.reject_paper(bad_rej).is_err());

    // Valid rejection succeeds.
    let good_rej = RejectedRecord {
        canonical_id: "arxiv:2501.00002".to_owned(),
        title: "Off Topic".to_owned(),
        url: "https://arxiv.org/abs/2501.00002v1".to_owned(),
        source_domain: "security".to_owned(),
        reason_code: "OFF_DOMAIN".to_owned(),
        reason: "Outside Sharbh scope.".to_owned(),
        evaluated_on: "2026-12-20".to_owned(),
    };
    assert!(catalog.reject_paper(good_rej).is_ok());
    assert_eq!(catalog.rejected.len(), 2);

    // Invalid battery rejected.
    let bad_sweep = SweptWindow {
        from: "2026-11-01".to_owned(),
        to: "2026-12-20".to_owned(),
        run: "2026-12-20".to_owned(),
        battery: "partial".to_owned(),
        domains: vec!["all".to_owned()],
        hits_evaluated: 10,
        admitted: 1,
        rejected: 1,
        notes: "Bad battery.".to_owned(),
    };
    assert!(catalog.record_sweep(bad_sweep).is_err());

    // Dates must be real YYYY-MM-DD values with `from` <= `to`, and counts must fit the catalog.
    let sweep_with = |from: &str, to: &str, hits: u64| SweptWindow {
        from: from.to_owned(),
        to: to.to_owned(),
        run: "2026-12-20".to_owned(),
        battery: "full".to_owned(),
        domains: vec!["all".to_owned()],
        hits_evaluated: hits,
        admitted: 1,
        rejected: 1,
        notes: "Range check.".to_owned(),
    };
    assert!(
        catalog
            .record_sweep(sweep_with("foo", "2026-12-20", 10))
            .is_err()
    );
    assert!(
        catalog
            .record_sweep(sweep_with("2026-02-30", "2026-12-20", 10))
            .is_err()
    );
    assert!(
        catalog
            .record_sweep(sweep_with("2026-12-31", "2026-01-01", 10))
            .is_err()
    );
    assert!(
        catalog
            .record_sweep(sweep_with("2026-11-01", "2026-12-20", u64::MAX))
            .is_err()
    );

    // Valid `full` sweep with `all` expands to registered domains.
    let good_sweep = SweptWindow {
        from: "2026-11-01".to_owned(),
        to: "2026-12-20".to_owned(),
        run: "2026-12-20".to_owned(),
        battery: "full".to_owned(),
        domains: vec!["all".to_owned()],
        hits_evaluated: 10,
        admitted: 1,
        rejected: 1,
        notes: "Clean full sweep.".to_owned(),
    };
    assert!(catalog.record_sweep(good_sweep).is_ok());
    assert_eq!(
        catalog.swept.last().map(|w| w.domains.clone()),
        Some(vec!["security".to_owned()])
    );

    let _ = PaperRecord::bibtex_key;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn yaml_roundtrip_handles_research_catalog_fields() {
    use srx_research::json::JsonValue;
    use srx_research::yaml::{parse_yaml, to_yaml_pretty};

    let orig =
        JsonValue::parse(valid_catalog_json()).unwrap_or_else(|e| panic!("json parse failed: {e}"));
    let yaml = to_yaml_pretty(&orig);
    let round = parse_yaml(&yaml).unwrap_or_else(|e| panic!("yaml parse failed: {e}"));
    assert_eq!(round, orig);
}

#[test]
fn strict_check_enforces_domain_paper_floor_and_threat_axis() {
    let dir = temp_repo("strict-domain-check");
    seed_minimal_repo(&dir, valid_catalog_json());
    let catalog = srx_research::Catalog::load(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("load failed: {e}"));
    write_rendered_views(&dir, &catalog, "0.0.1").unwrap_or_else(|e| panic!("render failed: {e}"));

    let (_, violations) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_domain_papers: Some(2),
            min_peer_reviewed_per_domain: None,
            min_recent_per_domain: None,
            min_adopt_per_domain: None,
            min_validate_per_domain: None,
            min_baseline_per_domain: None,
            min_multi_claim_per_domain: None,
            min_cached_pdf_per_domain: None,
            min_threat_per_domain: None,
            min_counterpoint_per_domain: None,
            require_threat_per_domain: true,
            require_counterpoint_per_domain: true,
        },
    )
    .unwrap_or_else(|e| panic!("strict check failed: {e}"));
    let codes: Vec<&str> = violations.iter().map(|v| v.code).collect();
    assert!(
        codes.contains(&"DOMAIN_BELOW_MIN_PAPERS"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"DOMAIN_MISSING_THREAT_AXIS"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"DOMAIN_MISSING_COUNTERPOINT_AXIS"),
        "codes={codes:?}"
    );

    let mut updated = catalog;
    let mut threat_paper = updated.papers[0].clone();
    threat_paper.canonical_id = "arxiv:2501.00099".to_owned();
    threat_paper.pinned_id = "2501.00099v1".to_owned();
    threat_paper.title = "Indirect Injection Threat Evaluation".to_owned();
    threat_paper.relation = srx_research::model::SharbhRelation::Threat;
    updated
        .admit_paper(&dir, threat_paper)
        .unwrap_or_else(|e| panic!("admit failed: {e}"));
    let mut cp_paper = updated.papers[0].clone();
    cp_paper.canonical_id = "arxiv:2501.00100".to_owned();
    cp_paper.pinned_id = "2501.00100v1".to_owned();
    cp_paper.title = "Safe Rust Sandboxing Counterpoint".to_owned();
    cp_paper.relation = srx_research::model::SharbhRelation::Counterpoint;
    updated
        .admit_paper(&dir, cp_paper)
        .unwrap_or_else(|e| panic!("admit counterpoint failed: {e}"));
    updated
        .save(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("save failed: {e}"));
    write_rendered_views(&dir, &updated, "0.0.1").unwrap_or_else(|e| panic!("render2 failed: {e}"));

    let (_, violations_ok) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_domain_papers: Some(2),
            min_peer_reviewed_per_domain: None,
            min_recent_per_domain: None,
            min_adopt_per_domain: None,
            min_validate_per_domain: None,
            min_baseline_per_domain: None,
            min_multi_claim_per_domain: None,
            min_cached_pdf_per_domain: None,
            min_threat_per_domain: None,
            min_counterpoint_per_domain: None,
            require_threat_per_domain: true,
            require_counterpoint_per_domain: true,
        },
    )
    .unwrap_or_else(|e| panic!("strict check2 failed: {e}"));
    assert!(violations_ok.is_empty(), "unexpected: {violations_ok:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn strict_options_enforce_domain_quality_floors() {
    assert_eq!(
        ResearchCheckOptions::strict(),
        ResearchCheckOptions {
            min_domain_papers: Some(54),
            min_peer_reviewed_per_domain: Some(39),
            min_recent_per_domain: Some(40),
            min_adopt_per_domain: Some(14),
            min_validate_per_domain: Some(10),
            min_baseline_per_domain: Some(10),
            min_multi_claim_per_domain: Some(10),
            min_cached_pdf_per_domain: Some(10),
            min_threat_per_domain: Some(10),
            min_counterpoint_per_domain: Some(10),
            require_threat_per_domain: true,
            require_counterpoint_per_domain: true,
        }
    );
}

#[test]
fn duplicate_title_across_channels_is_rejected_by_admit_and_check() {
    let dir = temp_repo("duplicate-title");
    seed_minimal_repo(&dir, valid_catalog_json());
    let mut catalog =
        Catalog::load(&dir.join(CATALOG_REL_PATH)).unwrap_or_else(|e| panic!("load failed: {e}"));

    let mut cross_channel = catalog.papers[0].clone();
    cross_channel.canonical_id = "doi:10.1145/9999999".to_owned();
    cross_channel.pinned_id = "10.1145/9999999".to_owned();
    cross_channel.channel = srx_research::model::SourceChannel::Doi;
    cross_channel.title = "  defeating prompt-injections, by design! ".to_owned();

    let err = catalog
        .admit_paper(&dir, cross_channel.clone())
        .err()
        .unwrap_or_default();
    assert!(err.contains("duplicates normalized title"), "err={err}");

    catalog.papers.push(cross_channel);
    catalog
        .save(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("save failed: {e}"));
    write_rendered_views(&dir, &catalog, "0.0.1").unwrap_or_else(|e| panic!("render failed: {e}"));

    let (_, violations) = check_repo(&dir, true).unwrap_or_else(|e| panic!("check failed: {e}"));
    assert!(
        violations.iter().any(|v| v.code == "DUPLICATE_TITLE"),
        "violations={violations:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn strict_check_enforces_peer_reviewed_and_recent_floors() {
    let dir = temp_repo("strict-quality-floors");
    seed_minimal_repo(&dir, valid_catalog_json());
    let mut catalog = srx_research::Catalog::load(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("load failed: {e}"));
    catalog.papers[0].peer_reviewed = false;
    catalog.papers[0].published = "2023-05-01".to_owned();
    catalog.papers[0].relation = srx_research::model::SharbhRelation::Baseline;
    catalog
        .save(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("save failed: {e}"));
    write_rendered_views(&dir, &catalog, "0.0.1").unwrap_or_else(|e| panic!("render failed: {e}"));

    let (_, violations) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_domain_papers: None,
            min_peer_reviewed_per_domain: Some(1),
            min_recent_per_domain: Some(1),
            min_adopt_per_domain: Some(1),
            min_validate_per_domain: None,
            min_baseline_per_domain: None,
            min_multi_claim_per_domain: Some(1),
            min_cached_pdf_per_domain: Some(1),
            min_threat_per_domain: None,
            min_counterpoint_per_domain: None,
            require_threat_per_domain: false,
            require_counterpoint_per_domain: false,
        },
    )
    .unwrap_or_else(|e| panic!("check failed: {e}"));
    let codes: Vec<&str> = violations.iter().map(|v| v.code).collect();
    assert!(
        codes.contains(&"DOMAIN_BELOW_MIN_PEER_REVIEWED"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"DOMAIN_BELOW_MIN_RECENT"),
        "codes={codes:?}"
    );
    assert!(codes.contains(&"DOMAIN_BELOW_MIN_ADOPT"), "codes={codes:?}");
    assert!(
        codes.contains(&"DOMAIN_BELOW_MIN_MULTI_CLAIM"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"DOMAIN_BELOW_MIN_CACHED_PDF"),
        "codes={codes:?}"
    );

    // Standalone flag guards must fire even when all other fields are None/false.
    let (_, mc_only) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_multi_claim_per_domain: Some(1),
            ..ResearchCheckOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("standalone mc check failed: {e}"));
    assert!(
        mc_only
            .iter()
            .any(|v| v.code == "DOMAIN_BELOW_MIN_MULTI_CLAIM"),
        "mc_only={mc_only:?}"
    );
    let (_, pdf_only) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_cached_pdf_per_domain: Some(1),
            ..ResearchCheckOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("standalone pdf check failed: {e}"));
    assert!(
        pdf_only
            .iter()
            .any(|v| v.code == "DOMAIN_BELOW_MIN_CACHED_PDF"),
        "pdf_only={pdf_only:?}"
    );
    let (_, threat_only) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_threat_per_domain: Some(1),
            ..ResearchCheckOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("standalone threat check failed: {e}"));
    assert!(
        threat_only
            .iter()
            .any(|v| v.code == "DOMAIN_BELOW_MIN_THREAT"),
        "threat_only={threat_only:?}"
    );
    let (_, cp_only) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_counterpoint_per_domain: Some(1),
            ..ResearchCheckOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("standalone counterpoint check failed: {e}"));
    assert!(
        cp_only
            .iter()
            .any(|v| v.code == "DOMAIN_BELOW_MIN_COUNTERPOINT"),
        "cp_only={cp_only:?}"
    );
    let (_, validate_only) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_validate_per_domain: Some(1),
            ..ResearchCheckOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("standalone validate check failed: {e}"));
    assert!(
        validate_only
            .iter()
            .any(|v| v.code == "DOMAIN_BELOW_MIN_VALIDATE"),
        "validate_only={validate_only:?}"
    );
    let (_, baseline_only) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_baseline_per_domain: Some(2),
            ..ResearchCheckOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("standalone baseline check failed: {e}"));
    assert!(
        baseline_only
            .iter()
            .any(|v| v.code == "DOMAIN_BELOW_MIN_BASELINE"),
        "baseline_only={baseline_only:?}"
    );

    catalog.papers[0].peer_reviewed = true;
    catalog.papers[0].published = "2025-02-01".to_owned();
    catalog.papers[0].relation = srx_research::model::SharbhRelation::Adopt;
    catalog.papers[0].cache_pdf_sha256 = Some("0".repeat(64));
    catalog.papers[0]
        .claims
        .push(srx_research::model::ClaimCard {
        id: "C2".to_owned(),
        claim:
            "Structured capability separation restricts untrusted inputs from steering tool calls."
                .to_owned(),
        evidence: "Verified across benchmark tasks with strict policy mediation.".to_owned(),
        sharbh_implication: "Keep untrusted context quarantined behind `AgentPolicyGate`."
            .to_owned(),
        target_artifact: "specs/sandbox.md".to_owned(),
    });
    catalog
        .save(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("save2 failed: {e}"));
    write_rendered_views(&dir, &catalog, "0.0.1").unwrap_or_else(|e| panic!("render2 failed: {e}"));

    let (_, violations_ok) = check_repo_with_options(
        &dir,
        true,
        ResearchCheckOptions {
            min_domain_papers: None,
            min_peer_reviewed_per_domain: Some(1),
            min_recent_per_domain: Some(1),
            min_adopt_per_domain: Some(1),
            min_validate_per_domain: None,
            min_baseline_per_domain: None,
            min_multi_claim_per_domain: Some(1),
            min_cached_pdf_per_domain: Some(1),
            min_threat_per_domain: None,
            min_counterpoint_per_domain: None,
            require_threat_per_domain: false,
            require_counterpoint_per_domain: false,
        },
    )
    .unwrap_or_else(|e| panic!("check2 failed: {e}"));
    assert!(violations_ok.is_empty(), "unexpected: {violations_ok:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_repo_coverage_checks_specs_and_skips_pointer_stubs() {
    let dir = temp_repo("audit-coverage");
    seed_minimal_repo(&dir, valid_catalog_json());
    fs::write(
        dir.join("specs/sn.md"),
        "# Shulni Spec\n\n**Status:** Active Pointer to Tantrh/shulni\n",
    )
    .unwrap_or_else(|e| panic!("write stub failed: {e}"));

    let (report, violations) =
        audit_repo_coverage(&dir, true).unwrap_or_else(|e| panic!("coverage failed: {e}"));
    assert_eq!(report.total_papers, 1);
    assert_eq!(report.cited_papers, 0);
    assert_eq!(report.uncited_papers, 1);
    assert_eq!(report.active_specs, 1);
    assert_eq!(report.specs_with_evidence, 0);
    assert_eq!(report.specs_missing_evidence, vec!["specs/sandbox.md"]);
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].code, "SPEC_MISSING_EVIDENCE_BASE");

    fs::write(
        dir.join("specs/sandbox.md"),
        "# Sandbox Spec\n\n## Research Evidence Base\n\nSee [Paper](https://arxiv.org/abs/2503.18813v1).\n",
    )
    .unwrap_or_else(|e| panic!("write sandbox spec failed: {e}"));
    let (report_ok, violations_ok) =
        audit_repo_coverage(&dir, true).unwrap_or_else(|e| panic!("coverage2 failed: {e}"));
    assert_eq!(report_ok.cited_papers, 1);
    assert_eq!(report_ok.uncited_papers, 0);
    assert_eq!(report_ok.active_specs, 1);
    assert_eq!(report_ok.specs_with_evidence, 1);
    assert!(violations_ok.is_empty(), "unexpected: {violations_ok:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn coverage_strict_options_enforce_features_and_pct_floors() {
    assert_eq!(
        CoverageCheckOptions::strict(),
        CoverageCheckOptions {
            require_spec_evidence: true,
            require_feature_evidence: true,
            require_adr_evidence: true,
            require_principle_evidence: true,
            require_design_evidence: true,
            min_cited_pct: Some(95),
            min_domain_cited_pct: Some(90),
        }
    );

    let dir = temp_repo("coverage-strict-floors");
    seed_minimal_repo(&dir, valid_catalog_json());
    fs::create_dir_all(dir.join("features")).ok();
    fs::create_dir_all(dir.join("principles")).ok();
    fs::write(dir.join("features/collaboration.md"), "# Collab\n")
        .unwrap_or_else(|e| panic!("write feature failed: {e}"));
    fs::write(dir.join("features/matrix.md"), "# Matrix\n")
        .unwrap_or_else(|e| panic!("write matrix failed: {e}"));
    fs::write(dir.join("principles/README.md"), "# Principles\n")
        .unwrap_or_else(|e| panic!("write principles readme failed: {e}"));
    fs::write(dir.join("principles/cleanroom.md"), "# Cleanroom\n")
        .unwrap_or_else(|e| panic!("write principle failed: {e}"));
    fs::write(
        dir.join("adr/0099-pointer.md"),
        "# ADR-0099: Pointer\n\n* **Status:** Active Pointer\n",
    )
    .unwrap_or_else(|e| panic!("write pointer adr failed: {e}"));
    fs::create_dir_all(dir.join("design")).ok();
    fs::write(dir.join("design/README.md"), "# Design\n")
        .unwrap_or_else(|e| panic!("write design readme failed: {e}"));
    fs::write(
        dir.join("design/pointer.md"),
        "# Pointer\n\n* **Status:** Active Pointer\n",
    )
    .unwrap_or_else(|e| panic!("write design pointer failed: {e}"));
    fs::write(dir.join("design/roadmap.md"), "# Roadmap\n")
        .unwrap_or_else(|e| panic!("write design roadmap failed: {e}"));

    let (report, violations) =
        audit_repo_coverage_with_options(&dir, CoverageCheckOptions::strict())
            .unwrap_or_else(|e| panic!("strict coverage failed: {e}"));
    let codes: Vec<&str> = violations.iter().map(|v| v.code).collect();
    assert_eq!(report.subsystem_features, 1);
    assert_eq!(report.features_with_evidence, 0);
    assert_eq!(
        report.features_missing_evidence,
        vec!["features/collaboration.md"]
    );
    assert_eq!(report.active_adrs, 1);
    assert_eq!(report.adrs_with_evidence, 0);
    assert_eq!(report.adrs_missing_evidence, vec!["adr/0007-sandbox.md"]);
    assert_eq!(report.active_principles, 1);
    assert_eq!(report.principles_with_evidence, 0);
    assert_eq!(
        report.principles_missing_evidence,
        vec!["principles/cleanroom.md"]
    );
    assert_eq!(report.active_design, 1);
    assert_eq!(report.design_with_evidence, 0);
    assert_eq!(report.design_missing_evidence, vec!["design/roadmap.md"]);
    assert!(codes.contains(&"SPEC_MISSING_EVIDENCE_BASE"), "{codes:?}");
    assert!(
        codes.contains(&"FEATURE_MISSING_EVIDENCE_BASE"),
        "{codes:?}"
    );
    assert!(codes.contains(&"ADR_MISSING_EVIDENCE_BASE"), "{codes:?}");
    assert!(
        codes.contains(&"PRINCIPLE_MISSING_EVIDENCE_BASE"),
        "{codes:?}"
    );
    assert!(codes.contains(&"DESIGN_MISSING_EVIDENCE_BASE"), "{codes:?}");
    assert!(codes.contains(&"CATALOG_BELOW_MIN_CITED_PCT"), "{codes:?}");
    assert!(codes.contains(&"DOMAIN_BELOW_MIN_CITED_PCT"), "{codes:?}");

    fs::write(
        dir.join("specs/sandbox.md"),
        "# Sandbox\n\n## Research Evidence Base\n\n[P](https://arxiv.org/abs/2503.18813v1)\n",
    )
    .unwrap_or_else(|e| panic!("write sandbox failed: {e}"));
    fs::write(
        dir.join("features/collaboration.md"),
        "# Collab\n\n## Research Evidence Base\n\n[P](https://arxiv.org/abs/2503.18813v1)\n",
    )
    .unwrap_or_else(|e| panic!("write collab failed: {e}"));
    fs::write(
        dir.join("adr/0007-sandbox.md"),
        "# ADR-0007\n\n## Research Evidence Base\n\n[P](https://arxiv.org/abs/2503.18813v1)\n",
    )
    .unwrap_or_else(|e| panic!("write adr2 failed: {e}"));
    fs::write(
        dir.join("principles/cleanroom.md"),
        "# Cleanroom\n\n## 6. Evidence Base\n\n[P](https://arxiv.org/abs/2503.18813v1)\n",
    )
    .unwrap_or_else(|e| panic!("write principle2 failed: {e}"));
    fs::write(
        dir.join("design/roadmap.md"),
        "# Roadmap\n\n## Research Evidence Base\n\n[P](https://arxiv.org/abs/2503.18813v1)\n",
    )
    .unwrap_or_else(|e| panic!("write design roadmap2 failed: {e}"));

    let (report_ok, violations_ok) =
        audit_repo_coverage_with_options(&dir, CoverageCheckOptions::strict())
            .unwrap_or_else(|e| panic!("strict coverage2 failed: {e}"));
    assert_eq!(report_ok.features_with_evidence, 1);
    assert_eq!(report_ok.specs_with_evidence, 1);
    assert_eq!(report_ok.adrs_with_evidence, 1);
    assert_eq!(report_ok.principles_with_evidence, 1);
    assert_eq!(report_ok.design_with_evidence, 1);
    assert!(violations_ok.is_empty(), "unexpected: {violations_ok:?}");

    let _ = fs::remove_dir_all(&dir);
}
