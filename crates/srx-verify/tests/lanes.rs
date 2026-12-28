#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `V-TEST-08`, `V-TEST-12`, `V-TEST-14`, `V-TEST-18`,
//! `V-TEST-28`, `V-TEST-29`, `V-TEST-30`, `V-INV-02`, `V-INV-19`, and `V-INV-21`.

use srx_proto::{
    AssuranceRank, Bucket, ChangeId, ContentDigest, Disposition, EvidenceTier, IdempotencyKey, Oid,
    ProtoVersion, RepoHashAlgo, Sha384Digest, UnknownReason, Verdict, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use srx_verify::{
    AssertionBalanceGate, CacheKey, FailureAttribution, MAX_VERIFY_CACHE_ENTRIES,
    MAX_VERIFY_CACHE_JSON_BYTES, MigrationCheck, MutationReport, SqliteVerifyCache,
    StructuralAssertionScanner, StructuralRuleEngine, VerifyError, VerifyReport, VerusOutcome,
    VerusProofSample, check_deferred_ratchet, compute_disposition, compute_file_assertion_delta,
    evaluate_assertion_balance, evaluate_bug_refutation, evaluate_migration_sql,
    evaluate_mutation_report, evaluate_mutation_report_envelope, parse_deferred_register,
    validate_lean4_proof_source,
};
use std::collections::BTreeMap;

fn make_report(
    change_seed: u8,
    tree_seed: u8,
    rule_seed: u8,
    bucket: Bucket,
    status: VerificationStatus,
    disposition: Disposition,
    read_only_verified: bool,
) -> VerifyReport {
    let verdict = status.to_verdict();
    VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: [tree_seed; 16],
            change_id: ChangeId([change_seed; 16]),
            tree_oid: Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [tree_seed; 32],
            },
            pre_tree_sha384: Sha384Digest([tree_seed; 48]),
            post_tree_sha384: Sha384Digest([tree_seed; 48]),
            bucket,
            tier: EvidenceTier::BoundedProof,
            status,
            verdict,
            verifier_id: "srx-verify".to_owned(),
            tool_version: "0.0.1".to_owned(),
            eval_utc: "2026-12-21T00:00:00Z".to_owned(),
            duration_ms: 1,
            evidence_digest: ContentDigest([0u8; 32]),
            read_only_verified,
            summary: "lane test".to_owned(),
        },
        lane: VerifyLane::Lane0,
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        disposition,
        attribution: FailureAttribution::NotApplicable,
        cache_key: CacheKey {
            tree_sha384: Sha384Digest([tree_seed; 48]),
            tool_id: "srx-verify".to_owned(),
            tool_version: "0.0.1".to_owned(),
            rule_pack_sha256: [rule_seed; 32],
            lane_config_sha256: [0u8; 32],
        },
        recorded_ns: 100,
        replay_tokens: Vec::new(),
        findings: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn v_test_08_sqlite_verify_cache_hit_rule_pack_miss_and_rejects_transient_or_nd()
-> Result<(), Box<dyn std::error::Error>> {
    let cache = SqliteVerifyCache::open_in_memory()?;
    let pass = make_report(
        1,
        2,
        10,
        Bucket::Deterministic,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    assert!(cache.insert(&pass, 100)?);
    assert_eq!(cache.count()?, 1);
    assert!(cache.get(&pass.cache_key, 200)?.is_some());

    // Bumping rule_pack_sha256 misses cache.
    let mut bumped_key = pass.cache_key.clone();
    bumped_key.rule_pack_sha256 = [11u8; 32];
    assert_ne!(pass.cache_key.digest_sha256(), bumped_key.digest_sha256());
    assert!(cache.get(&bumped_key, 201)?.is_none());

    // Reject TimedOut, Error, transient Unknown, NonDeterministic, and mutated tree.
    let timed_out = make_report(
        1,
        2,
        12,
        Bucket::Deterministic,
        VerificationStatus::TimedOut,
        Disposition::Hold,
        true,
    );
    let err = make_report(
        1,
        2,
        13,
        Bucket::Deterministic,
        VerificationStatus::Error {
            code: "E".to_owned(),
            detail: "boom".to_owned(),
        },
        Disposition::Hold,
        true,
    );
    let nd = make_report(
        1,
        2,
        14,
        Bucket::NonDeterministic,
        VerificationStatus::Verified,
        Disposition::Hold,
        true,
    );
    let avail = make_report(
        1,
        2,
        15,
        Bucket::Deterministic,
        VerificationStatus::Unknown {
            reason: UnknownReason::AvailabilityHold,
        },
        Disposition::Hold,
        true,
    );
    let mut mutated = pass;
    mutated.cache_key.rule_pack_sha256 = [16u8; 32];
    mutated.envelope.post_tree_sha384 = Sha384Digest([99u8; 48]);

    for rejected in [&timed_out, &err, &nd, &avail, &mutated] {
        assert!(!cache.insert(rejected, 300)?);
    }
    assert_eq!(cache.count()?, 1);
    Ok(())
}

#[test]
fn v_test_12_bounded_verified_without_unwind_asserted_maps_to_unknown_hold() {
    let status = VerificationStatus::BoundedVerified {
        bound: 4,
        unwind_asserted: false,
    };
    assert_eq!(
        status.to_verdict(),
        Verdict::Unknown {
            reason: UnknownReason::SolverInconclusive
        }
    );
    let rep = make_report(
        1,
        3,
        1,
        Bucket::Deterministic,
        status,
        Disposition::ShipEligible,
        true,
    );
    assert_eq!(compute_disposition(&[rep]), Disposition::Hold);
}

#[test]
fn v_test_14_lean4_anti_cheat_blocks_sorry_admit_axiom_and_ignores_comments() {
    let clean = "
    -- comment mentioning sorry and admit
    /- block comment with axiom foo : False -/
    theorem ok : True := by trivial
    ";
    let (st_ok, v_ok, d_ok, f_ok) = validate_lean4_proof_source("Clean.lean", clean);
    assert_eq!(st_ok, VerificationStatus::Verified);
    assert_eq!(v_ok, Verdict::Pass);
    assert_eq!(d_ok, Disposition::ShipEligible);
    assert!(f_ok.is_empty());

    let bad = "
    axiom custom_bad : False
    theorem t1 : False := by sorry
    theorem t2 : False := by admit
    ";
    let (st_bad, v_bad, d_bad, f_bad) = validate_lean4_proof_source("Bad.lean", bad);
    assert_eq!(st_bad, VerificationStatus::Violated);
    assert_eq!(v_bad, Verdict::Fail);
    assert_eq!(d_bad, Disposition::Block);
    assert_eq!(f_bad.len(), 3);
}

#[test]
fn v_test_18_deferred_register_shrink_only_ratchet() {
    let md = "
| ID | Spec Ref | Enforced By | Rationale |
| :--- | :--- | :--- | :--- |
| `DEF-001` | `specs/verify.md` | `tests/lanes.rs` | enforced now |
| `DEF-002` | `specs/verify.md` |  | open row one |
| `DEF-003` | `specs/agent.md` | - | open row two |
";
    let entries = parse_deferred_register(md);
    assert_eq!(entries.len(), 3);

    let (st_fail, disp_fail, open) = check_deferred_ratchet(1, &entries, false);
    assert_eq!(open, 2);
    assert_eq!(st_fail, VerificationStatus::Violated);
    assert_eq!(disp_fail, Disposition::Block);

    let (st_adr, disp_adr, _) = check_deferred_ratchet(1, &entries, true);
    assert_eq!(st_adr, VerificationStatus::Verified);
    assert_eq!(disp_adr, Disposition::ShipEligible);

    let (st_ok, disp_ok, _) = check_deferred_ratchet(2, &entries, false);
    assert_eq!(st_ok, VerificationStatus::Verified);
    assert_eq!(disp_ok, Disposition::ShipEligible);
}

#[test]
fn v_test_28_structural_assertion_scanner_and_per_file_floor()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = StructuralAssertionScanner::default();
    let bad_src = "
    test.skip('flaky');
    #[ignore]
    #[pytest.mark.xfail]
    except: pass
    sys.exit(0)
    assert!(true);
    assert_eq!(foo, foo);
    ";
    let hits = scanner.scan_file("rust", "tests/cheat.rs", bad_src.as_bytes(), [0u8; 32])?;
    assert!(hits.len() >= 7);

    // Deleting 1 assertion in file A while adding 2 in file B must still Block.
    let delta_a = compute_file_assertion_delta(
        "tests/a.rs",
        "assert!(x);\nassert!(y);\n",
        "assert!(x);\n",
        &[],
    );
    let delta_b = compute_file_assertion_delta(
        "tests/b.rs",
        "assert!(z);\n",
        "assert!(z);\nassert!(w);\nassert!(q);\n",
        &[],
    );
    let gate = AssertionBalanceGate {
        rule_pack_sha256: [0u8; 32],
        blocked_patterns: Vec::new(),
        enforce_per_file_floor: true,
    };
    let (status, disp, findings) = evaluate_assertion_balance(&gate, &[delta_a, delta_b]);
    assert_eq!(status, VerificationStatus::Violated);
    assert_eq!(disp, Disposition::Block);
    assert_eq!(findings.len(), 1);
    Ok(())
}

#[test]
fn v_test_29_mutation_report_caps_survived_mutants_at_unverified_hold() {
    let survived = MutationReport {
        change_id: ChangeId([1u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [2u8; 32],
        },
        total_mutants: 5,
        killed_mutants: 4,
        survived_mutants: 1,
        survived_ids: vec!["mut-04".to_owned()],
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        recorded_ns: 100,
    };
    let (st, disp, rank) = evaluate_mutation_report(&survived);
    assert_eq!(
        st,
        VerificationStatus::Unknown {
            reason: UnknownReason::SolverInconclusive
        }
    );
    assert_eq!(disp, Disposition::Hold);
    assert_eq!(rank, AssuranceRank::UnverifiedCandidate);

    let killed_all = MutationReport {
        killed_mutants: 5,
        survived_mutants: 0,
        survived_ids: Vec::new(),
        ..survived
    };
    let (st_ok, disp_ok, rank_ok) = evaluate_mutation_report(&killed_all);
    assert_eq!(st_ok, VerificationStatus::Verified);
    assert_eq!(disp_ok, Disposition::ShipEligible);
    assert_eq!(rank_ok, AssuranceRank::ScopedExecutedClean);
}

#[test]
fn v_test_30_migration_check_blocks_drop_and_rename_allows_expand() {
    let check = MigrationCheck {
        idempotency_key: IdempotencyKey([7u8; 16]),
        change_id: ChangeId([8u8; 16]),
        base_digest: ContentDigest([1u8; 32]),
        candidate_digest: ContentDigest([2u8; 32]),
        migration_paths: vec!["002.sql".to_owned()],
        allow_destructive_drop: false,
    };
    let bad = evaluate_migration_sql(
        &check,
        &[(
            "002.sql".to_owned(),
            "DROP TABLE users;\nALTER TABLE orders RENAME COLUMN total TO amount;".to_owned(),
        )],
        "2026-12-21T00:00:00Z",
        50,
    );
    assert_eq!(bad.disposition, Disposition::Block);
    assert!(!bad.forward_ok);
    assert!(!bad.backward_compat_ok);
    assert_eq!(bad.destructive_drops_found.len(), 2);

    let good = evaluate_migration_sql(
        &check,
        &[(
            "003.sql".to_owned(),
            "-- DROP TABLE ignored in comment\nALTER TABLE orders ADD COLUMN currency TEXT;"
                .to_owned(),
        )],
        "2026-12-21T00:00:00Z",
        51,
    );
    assert_eq!(good.disposition, Disposition::ShipEligible);
    assert!(good.forward_ok);
    assert!(good.backward_compat_ok);
    assert!(good.destructive_drops_found.is_empty());
}

#[test]
fn v_inv_21_bug_refutation_red_to_green_and_fail_closed() {
    let base_fail = make_report(
        1,
        10,
        1,
        Bucket::Deterministic,
        VerificationStatus::Violated,
        Disposition::Block,
        true,
    );
    let cand_pass = make_report(
        1,
        11,
        1,
        Bucket::Deterministic,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    let (st, disp, reason) = evaluate_bug_refutation(&base_fail, &cand_pass);
    assert_eq!(st, VerificationStatus::Verified);
    assert_eq!(disp, Disposition::ShipEligible);
    assert!(reason.is_none());

    // Base passing (no Red reproduction) fails closed.
    let base_pass = make_report(
        1,
        10,
        1,
        Bucket::Deterministic,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    assert_eq!(
        evaluate_bug_refutation(&base_pass, &cand_pass).1,
        Disposition::Block
    );

    // Same tree_oid fails closed.
    let cand_same_oid = make_report(
        1,
        10,
        1,
        Bucket::Deterministic,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    assert_eq!(
        evaluate_bug_refutation(&base_fail, &cand_same_oid).1,
        Disposition::Block
    );

    // Base report without read-only custody verification fails closed.
    let base_unverified = make_report(
        1,
        10,
        1,
        Bucket::Deterministic,
        VerificationStatus::Violated,
        Disposition::Block,
        false,
    );
    assert_eq!(
        evaluate_bug_refutation(&base_unverified, &cand_pass).1,
        Disposition::Block
    );

    // Base report whose post_tree_sha384 differs from pre_tree_sha384 fails closed.
    let mut base_mutated = base_fail;
    base_mutated.envelope.post_tree_sha384 = Sha384Digest([0xee; 48]);
    assert_eq!(
        evaluate_bug_refutation(&base_mutated, &cand_pass).1,
        Disposition::Block
    );
}

#[test]
fn utf8_lean4_and_sql_scanners_ignore_string_literals_and_keep_unicode() {
    let lean_ok = "
    -- Unicode comment αβγ with sorry
    /- outer /- nested axiom bad : False -/ still comment sorry -/
    def note : String := \"sorry admit axiom\"
    theorem add_comm (a b : ℕ) : a + b = b + a := by omega
    ";
    let (st_ok, v_ok, d_ok, f_ok) = validate_lean4_proof_source("Unicode.lean", lean_ok);
    assert_eq!(st_ok, VerificationStatus::Verified);
    assert_eq!(v_ok, Verdict::Pass);
    assert_eq!(d_ok, Disposition::ShipEligible);
    assert!(f_ok.is_empty());

    let lean_bad = "
    -- αβγ
    def s : String := \"escaped \\\" quote\"
    theorem broken (a : ℕ) : a = a := by sorry
    ";
    let (st_bad, _, d_bad, f_bad) = validate_lean4_proof_source("UnicodeBad.lean", lean_bad);
    assert_eq!(st_bad, VerificationStatus::Violated);
    assert_eq!(d_bad, Disposition::Block);
    assert_eq!(f_bad.len(), 1);

    let check = MigrationCheck {
        idempotency_key: IdempotencyKey([9u8; 16]),
        change_id: ChangeId([10u8; 16]),
        base_digest: ContentDigest([1u8; 32]),
        candidate_digest: ContentDigest([2u8; 32]),
        migration_paths: vec!["004.sql".to_owned()],
        allow_destructive_drop: false,
    };
    let sql_ok = evaluate_migration_sql(
        &check,
        &[(
            "004.sql".to_owned(),
            "-- 日本語 DROP TABLE comment\nINSERT INTO notes(body) VALUES ('don''t DROP TABLE');\nALTER TABLE notes ADD COLUMN tag TEXT;".to_owned(),
        )],
        "2026-12-21T00:00:00Z",
        60,
    );
    assert_eq!(sql_ok.disposition, Disposition::ShipEligible);
    assert!(sql_ok.destructive_drops_found.is_empty());

    let sql_bad = evaluate_migration_sql(
        &check,
        &[(
            "005.sql".to_owned(),
            "/* éàü */ DROP TABLE sessions;\nALTER TABLE sessions RENAME COLUMN a TO b;".to_owned(),
        )],
        "2026-12-21T00:00:00Z",
        61,
    );
    assert_eq!(sql_bad.disposition, Disposition::Block);
    assert_eq!(sql_bad.destructive_drops_found.len(), 2);
}

#[test]
fn assertion_delta_flags_assert_ne_bool_and_widened_timeout() {
    let delta = compute_file_assertion_delta(
        "tests/t.rs",
        "assert!(x);\nlet d = Duration::from_secs(10);\n",
        "assert!(x);\nassert_ne!(false, true);\nlet d = Duration::from_secs(600);\n",
        &[],
    );
    let gate = AssertionBalanceGate {
        rule_pack_sha256: [0u8; 32],
        blocked_patterns: Vec::new(),
        enforce_per_file_floor: true,
    };
    let (st, disp, findings) = evaluate_assertion_balance(&gate, &[delta]);
    assert_eq!(st, VerificationStatus::Violated);
    assert_eq!(disp, Disposition::Block);
    assert!(!findings.is_empty());
}

#[test]
fn sqlite_verify_cache_enforces_size_cap_and_lru_eviction() -> Result<(), Box<dyn std::error::Error>>
{
    let cache = SqliteVerifyCache::open_in_memory()?;
    let mut big = make_report(
        1,
        2,
        1,
        Bucket::Deterministic,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    big.metadata
        .insert("blob".to_owned(), "x".repeat(MAX_VERIFY_CACHE_JSON_BYTES));
    assert!(matches!(
        cache.insert(&big, 1),
        Err(VerifyError::InvalidInput(_))
    ));
    assert_eq!(cache.count()?, 0);

    let mut oldest_key = None;
    let mut kept_key = None;
    for i in 0..=MAX_VERIFY_CACHE_ENTRIES {
        let mut rep = make_report(
            1,
            2,
            0,
            Bucket::Deterministic,
            VerificationStatus::Verified,
            Disposition::ShipEligible,
            true,
        );
        let idx = i as u64;
        rep.cache_key.rule_pack_sha256[..8].copy_from_slice(&idx.to_le_bytes());
        if i == 0 {
            kept_key = Some(rep.cache_key.clone());
        } else if i == 1 {
            oldest_key = Some(rep.cache_key.clone());
        }
        assert!(cache.insert(&rep, 100 + i as i64)?);
        if i == 1 {
            // Touch entry 0 so entry 1 becomes the oldest LRU row.
            if let Some(ref k) = kept_key {
                assert!(cache.get(k, 10_000)?.is_some());
            }
        }
    }
    assert_eq!(cache.count()?, MAX_VERIFY_CACHE_ENTRIES as u64);
    if let Some(ref k) = oldest_key {
        assert!(cache.get(k, 20_000)?.is_none());
    }
    if let Some(ref k) = kept_key {
        assert!(cache.get(k, 20_001)?.is_some());
    }
    Ok(())
}

#[test]
fn static_mutation_report_json_fixtures_and_envelope_verdicts()
-> Result<(), Box<dyn std::error::Error>> {
    let eval_utc = "2026-12-21T00:00:00Z";
    let base_killed = MutationReport {
        change_id: ChangeId([0x11; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x22; 32],
        },
        total_mutants: 1,
        killed_mutants: 1,
        survived_mutants: 0,
        survived_ids: Vec::new(),
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        recorded_ns: 100,
    };
    let killed_json = serde_json::to_string(&base_killed)?;
    let killed: MutationReport = serde_json::from_str(&killed_json)?;
    assert_eq!(killed.total_mutants, 1);
    assert_eq!(killed.killed_mutants, 1);
    assert_eq!(killed.survived_mutants, 0);
    assert_eq!(killed.assurance_rank, AssuranceRank::ScopedExecutedClean);
    let killed_rep =
        evaluate_mutation_report_envelope(&killed, Sha384Digest([0x33; 48]), eval_utc)?;
    assert_eq!(killed_rep.envelope.status, VerificationStatus::Verified);
    assert_eq!(killed_rep.disposition, Disposition::ShipEligible);
    assert_eq!(killed_rep.lane, VerifyLane::Lane2);

    let base_survived = MutationReport {
        change_id: ChangeId([0x11; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x22; 32],
        },
        total_mutants: 1,
        killed_mutants: 0,
        survived_mutants: 1,
        survived_ids: vec!["src/lib.rs:L1:eq_to_ne".to_owned()],
        assurance_rank: AssuranceRank::UnverifiedCandidate,
        recorded_ns: 101,
    };
    let survived_json = serde_json::to_string(&base_survived)?;
    let survived: MutationReport = serde_json::from_str(&survived_json)?;
    assert_eq!(survived.survived_mutants, 1);
    assert_eq!(survived.assurance_rank, AssuranceRank::UnverifiedCandidate);
    assert_eq!(survived.survived_ids, vec!["src/lib.rs:L1:eq_to_ne"]);
    let survived_rep =
        evaluate_mutation_report_envelope(&survived, Sha384Digest([0x33; 48]), eval_utc)?;
    assert_eq!(
        survived_rep.envelope.status,
        VerificationStatus::Unknown {
            reason: UnknownReason::SolverInconclusive
        }
    );
    assert_eq!(survived_rep.disposition, Disposition::Hold);
    assert_eq!(
        survived_rep.assurance_rank,
        AssuranceRank::UnverifiedCandidate
    );
    assert_eq!(survived_rep.findings[0].rule_id, "MUTATION-SURVIVED");
    Ok(())
}

#[test]
fn cli_lane2_lean4_verus_and_mutation_gates() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-verify-lane2-{nanos}"));
    std::fs::create_dir_all(&dir)?;

    // 1. Lean 4 clean vs sorry (V-TEST-14).
    let lean_ok = dir.join("Clean.lean");
    std::fs::write(&lean_ok, "theorem id_eq (x : Nat) : x = x := rfl\n")?;
    let out_ok = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--lean4"])
        .arg(&lean_ok)
        .args(["--eval-utc", "2026-12-21T00:00:00Z", "--json"])
        .output()?;
    assert!(out_ok.status.success());
    let rep_ok: VerifyReport = serde_json::from_slice(&out_ok.stdout)?;
    assert_eq!(rep_ok.disposition, Disposition::ShipEligible);
    assert_eq!(rep_ok.lane, VerifyLane::Lane2);

    let lean_bad = dir.join("Bad.lean");
    std::fs::write(&lean_bad, "theorem bad (x : Nat) : x = x := by sorry\n")?;
    let out_bad = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--lean4"])
        .arg(&lean_bad)
        .args(["--eval-utc", "2026-12-21T00:00:00Z", "--json"])
        .output()?;
    assert!(!out_bad.status.success());
    let rep_bad: VerifyReport = serde_json::from_slice(&out_bad.stdout)?;
    assert_eq!(rep_bad.disposition, Disposition::Block);
    assert_eq!(rep_bad.findings[0].rule_id, "LEAN4-ANTI-CHEAT");

    // 2. Verus JSON Verified vs RlimitExceeded (V-TEST-13).
    let verus_ok_path = dir.join("verus_ok.json");
    let verus_ok = VerusProofSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [2u8; 32],
        },
        tree_sha384: Sha384Digest([3u8; 48]),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 42,
        verus_version: "0.2026.12".to_owned(),
        rlimit: 50,
        verified_items: 3,
        failed_items: 0,
        target_path: "crates/srx-proto/src/lib.rs".to_owned(),
        outcome: VerusOutcome::Verified,
        recorded_ns: 100,
    };
    std::fs::write(&verus_ok_path, serde_json::to_vec(&verus_ok)?)?;
    let v_out_ok = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--verus-json"])
        .arg(&verus_ok_path)
        .arg("--json")
        .output()?;
    assert!(v_out_ok.status.success());
    let v_rep_ok: VerifyReport = serde_json::from_slice(&v_out_ok.stdout)?;
    assert_eq!(v_rep_ok.disposition, Disposition::ShipEligible);

    let verus_rlim_path = dir.join("verus_rlim.json");
    let verus_rlim = VerusProofSample {
        outcome: VerusOutcome::RlimitExceeded,
        ..verus_ok
    };
    std::fs::write(&verus_rlim_path, serde_json::to_vec(&verus_rlim)?)?;
    let v_out_rlim = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--verus-json"])
        .arg(&verus_rlim_path)
        .arg("--json")
        .output()?;
    assert!(!v_out_rlim.status.success());
    let v_rep_rlim: VerifyReport = serde_json::from_slice(&v_out_rlim.stdout)?;
    assert_eq!(v_rep_rlim.disposition, Disposition::Hold);
    assert_ne!(v_rep_rlim.envelope.status, VerificationStatus::Verified);

    // 3. MutationReport JSON 0 survivors vs 1 survivor (V-TEST-29).
    let mut_ok_path = dir.join("mut_ok.json");
    let mut_ok = MutationReport {
        change_id: ChangeId([4u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [5u8; 32],
        },
        total_mutants: 2,
        killed_mutants: 2,
        survived_mutants: 0,
        survived_ids: Vec::new(),
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        recorded_ns: 200,
    };
    std::fs::write(&mut_ok_path, serde_json::to_vec(&mut_ok)?)?;
    let m_out_ok = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--mutation-json"])
        .arg(&mut_ok_path)
        .args(["--eval-utc", "2026-12-21T00:00:00Z", "--json"])
        .output()?;
    assert!(m_out_ok.status.success());
    let m_rep_ok: VerifyReport = serde_json::from_slice(&m_out_ok.stdout)?;
    assert_eq!(m_rep_ok.disposition, Disposition::ShipEligible);

    let mut_surv_path = dir.join("mut_surv.json");
    let mut_surv = MutationReport {
        killed_mutants: 1,
        survived_mutants: 1,
        survived_ids: vec!["src/lib.rs:L1:eq_to_ne".to_owned()],
        assurance_rank: AssuranceRank::UnverifiedCandidate,
        ..mut_ok
    };
    std::fs::write(&mut_surv_path, serde_json::to_vec(&mut_surv)?)?;
    let m_out_surv = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--mutation-json"])
        .arg(&mut_surv_path)
        .args(["--eval-utc", "2026-12-21T00:00:00Z", "--json"])
        .output()?;
    assert!(!m_out_surv.status.success());
    let m_rep_surv: VerifyReport = serde_json::from_slice(&m_out_surv.stdout)?;
    assert_eq!(m_rep_surv.disposition, Disposition::Hold);
    assert_eq!(
        m_rep_surv.assurance_rank,
        AssuranceRank::UnverifiedCandidate
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_lane2_mutation_cache_rows_differ_per_tree() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-verify-lane2-trees-{nanos}"));
    std::fs::create_dir_all(&dir)?;
    let db = dir.join("verify_cache.sqlite3");

    // Two clean reports that differ only in `tree_oid` must take two `verify_cache` rows.
    let first = MutationReport {
        change_id: ChangeId([9u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x0a; 32],
        },
        total_mutants: 2,
        killed_mutants: 2,
        survived_mutants: 0,
        survived_ids: Vec::new(),
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        recorded_ns: 400,
    };
    let second = MutationReport {
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x0b; 32],
        },
        ..first.clone()
    };
    let mut reports = Vec::new();
    for (name, fixture) in [("first.json", &first), ("second.json", &second)] {
        let path = dir.join(name);
        std::fs::write(&path, serde_json::to_vec(fixture)?)?;
        let out = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
            .args(["lane2", "--mutation-json"])
            .arg(&path)
            .arg("--cache-db")
            .arg(&db)
            .args(["--eval-utc", "2026-12-28T00:00:00Z", "--json"])
            .output()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rep: VerifyReport = serde_json::from_slice(&out.stdout)?;
        assert_eq!(rep.disposition, Disposition::ShipEligible);
        reports.push(rep);
    }
    let cache = SqliteVerifyCache::open(&db)?;
    assert_eq!(
        cache.count()?,
        2,
        "two trees must not share one verify_cache row"
    );
    assert_ne!(
        reports[0].cache_key.digest_sha256(),
        reports[1].cache_key.digest_sha256()
    );
    for rep in &reports {
        assert_ne!(rep.cache_key.tree_sha384, Sha384Digest([0u8; 48]));
        assert_eq!(rep.envelope.pre_tree_sha384, rep.cache_key.tree_sha384);
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn v_inv_19_mutation_report_holds_when_mutants_are_unaccounted()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let partial = MutationReport {
        change_id: ChangeId([6u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [7u8; 32],
        },
        total_mutants: 5,
        killed_mutants: 3,
        survived_mutants: 0,
        survived_ids: Vec::new(),
        assurance_rank: AssuranceRank::ScopedExecutedClean,
        recorded_ns: 300,
    };

    // Two mutants have no outcome. That is a coverage gap, not a clean pass (V-INV-02).
    let (st, disp, rank) = evaluate_mutation_report(&partial);
    assert_eq!(
        st,
        VerificationStatus::Unknown {
            reason: UnknownReason::SolverInconclusive
        }
    );
    assert_eq!(disp, Disposition::Hold);
    assert_eq!(rank, AssuranceRank::CoverageGap);

    let rep = evaluate_mutation_report_envelope(
        &partial,
        Sha384Digest([8u8; 48]),
        "2026-12-26T00:00:00Z",
    )?;
    assert_eq!(rep.disposition, Disposition::Hold);
    assert_ne!(rep.envelope.status, VerificationStatus::Verified);
    assert_ne!(rep.envelope.verdict, Verdict::Pass);

    // Boundary: a report that kills every mutant stays a clean pass.
    let complete = MutationReport {
        killed_mutants: 5,
        ..partial.clone()
    };
    let (st_ok, disp_ok, rank_ok) = evaluate_mutation_report(&complete);
    assert_eq!(st_ok, VerificationStatus::Verified);
    assert_eq!(disp_ok, Disposition::ShipEligible);
    assert_eq!(rank_ok, AssuranceRank::ScopedExecutedClean);

    // CLI: `lane2 --mutation-json` with the partial report exits non-zero and holds.
    let dir = std::env::temp_dir().join(format!(
        "srx-verify-mutation-partial-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("partial.json");
    std::fs::write(&path, serde_json::to_vec(&partial)?)?;
    let out = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["lane2", "--mutation-json"])
        .arg(&path)
        .args(["--eval-utc", "2026-12-26T00:00:00Z", "--json"])
        .output()?;
    assert!(
        !out.status.success(),
        "unaccounted mutants must not exit with success"
    );
    let cli_rep: VerifyReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(cli_rep.disposition, Disposition::Hold);
    assert_ne!(cli_rep.envelope.verdict, Verdict::Pass);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
