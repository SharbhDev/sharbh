use srx_lint::SteGlossary;
use srx_proto::{
    AssuranceRank, Bucket, ChangeId, ContentDigest, Disposition, EvidenceTier, Oid, ProtoVersion,
    RepoHashAlgo, Sha384Digest, UnknownReason, Verdict, VerificationEnvelope, VerificationStatus,
    VerifyLane,
};
use srx_verify::{
    AssertionBalanceGate, CacheKey, DiffScopeCeiling, FailureAttribution, FileAssertionDelta,
    LivenessReport, MAX_VERIFY_HASH_FILE_BYTES, RulePromotionTracker, SteLintBackend,
    SupplyChainError, TrustRoot, TrustRootSigner, VerifierBackend, VerifyCache, VerifyError,
    VerifyReport, VerifyRequest, VerifyScheduler, compute_disposition, evaluate_assertion_balance,
    evaluate_diff_scope, gates::glob_matches, hash_confined_tree_sha384, is_valid_rfc3339_utc,
    verify_override_allowed, verify_trust_root,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use uuid::Uuid;

fn sample_request(root: &str, paths: Vec<String>) -> VerifyRequest {
    VerifyRequest {
        change_id: ChangeId([1u8; 16]),
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [2u8; 32],
        },
        lane: VerifyLane::Lane0,
        worktree_root: root.to_owned(),
        changed_paths: paths,
        eval_utc: "2026-12-20T12:00:00Z".to_owned(),
        timeout_ms: 5_000,
        rlimit: None,
    }
}

fn make_report(
    bucket: Bucket,
    tier: EvidenceTier,
    rank: AssuranceRank,
    status: VerificationStatus,
    disposition: Disposition,
    read_only_verified: bool,
) -> VerifyReport {
    let verdict = status.to_verdict();
    VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: *Uuid::now_v7().as_bytes(),
            change_id: ChangeId([1u8; 16]),
            tree_oid: Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [2u8; 32],
            },
            pre_tree_sha384: Sha384Digest([0u8; 48]),
            post_tree_sha384: Sha384Digest([0u8; 48]),
            bucket,
            tier,
            status,
            verdict,
            verifier_id: "test".to_owned(),
            tool_version: "0.1.0".to_owned(),
            eval_utc: "2026-12-20T12:00:00Z".to_owned(),
            duration_ms: 1,
            evidence_digest: ContentDigest([0u8; 32]),
            read_only_verified,
            summary: "test".to_owned(),
        },
        lane: VerifyLane::Lane0,
        assurance_rank: rank,
        disposition,
        attribution: FailureAttribution::NotApplicable,
        cache_key: CacheKey {
            tree_sha384: Sha384Digest([0u8; 48]),
            tool_id: "test".to_owned(),
            tool_version: "0.1.0".to_owned(),
            rule_pack_sha256: [0u8; 32],
            lane_config_sha256: [0u8; 32],
        },
        recorded_ns: 0,
        replay_tokens: Vec::new(),
        findings: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

struct MockBackend {
    id: &'static str,
    bucket: Bucket,
    clean_ok: bool,
    planted_ok: bool,
    status: VerificationStatus,
    disposition: Disposition,
    mutate_file: Option<std::path::PathBuf>,
    calls: AtomicU32,
}

impl VerifierBackend for MockBackend {
    fn tool_id(&self) -> &str {
        self.id
    }

    fn tool_version(&self) -> &str {
        "1.0.0"
    }

    fn lane(&self) -> VerifyLane {
        VerifyLane::Lane0
    }

    fn bucket(&self) -> Bucket {
        self.bucket
    }

    fn run_liveness(&self) -> Result<LivenessReport, VerifyError> {
        Ok(LivenessReport {
            detector_id: self.id.to_owned(),
            clean_twin_passed: self.clean_ok,
            planted_positive_caught: self.planted_ok,
            matched_rule_id: self.planted_ok.then(|| "MOCK-001".to_owned()),
            inert_code: (!(self.clean_ok && self.planted_ok))
                .then(|| "STANDALONE_INSTRUMENT_INERT".to_owned()),
        })
    }

    fn execute(&self, _req: &VerifyRequest) -> Result<VerifyReport, VerifyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(path) = &self.mutate_file {
            std::fs::write(path, b"tampered").map_err(|e| VerifyError::Io(e.to_string()))?;
        }
        Ok(make_report(
            self.bucket,
            EvidenceTier::BoundedProof,
            AssuranceRank::DeterministicProof,
            self.status.clone(),
            self.disposition,
            true,
        ))
    }
}

#[test]
fn epistemic_subordination_and_override_rules() {
    let det_fail = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::DeterministicProof,
        VerificationStatus::Violated,
        Disposition::Block,
        true,
    );
    let llm_pass = make_report(
        Bucket::NonDeterministic,
        EvidenceTier::FormalProof, // Attempts escalation; must be capped!
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::Ship,
        true,
    );

    // Bucket N cannot clear Bucket D failure.
    assert_eq!(
        compute_disposition(&[det_fail.clone(), llm_pass.clone()]),
        Disposition::Block
    );
    assert!(!verify_override_allowed(
        &det_fail.envelope,
        &llm_pass.envelope
    ));

    // Bucket N alone never exceeds Hold.
    assert_eq!(compute_disposition(&[llm_pass]), Disposition::Hold);

    // ExperimentalPrototype is quarantined and does not block deterministic pass.
    let det_pass = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    let proto_block = make_report(
        Bucket::Deterministic,
        EvidenceTier::Heuristic,
        AssuranceRank::ExperimentalPrototype,
        VerificationStatus::Violated,
        Disposition::Block,
        true,
    );
    assert_eq!(
        compute_disposition(&[det_pass, proto_block]),
        Disposition::ShipEligible
    );
    assert_eq!(compute_disposition(&[]), Disposition::Hold);
}

#[test]
fn liveness_self_test_cache_policy_mutation_and_ste_backend() {
    let dir = std::env::temp_dir().join(format!("srx-verify-test-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let doc = dir.join("guide.md");
    std::fs::write(&doc, "Run cargo test.\n").unwrap_or_else(|e| panic!("write clean: {e}"));

    let mut sched = VerifyScheduler::new();
    let req = sample_request(&dir.display().to_string(), vec!["guide.md".to_owned()]);

    // Live SteLintBackend passes clean ASD-STE100 text and caches result.
    let ste = SteLintBackend::new(SteGlossary::default());
    let r1 = sched
        .run_backend(&ste, &req, [1u8; 32], [2u8; 32], 100)
        .unwrap_or_else(|e| panic!("ste clean: {e}"));
    assert_eq!(r1.disposition, Disposition::ShipEligible);
    assert_eq!(sched.cache.len(), 1);

    // Non-UTC eval_utc rejected fail-closed.
    let mut bad_req = req.clone();
    bad_req.eval_utc = "2026-12-20 12:00:00".to_owned();
    assert!(
        sched
            .run_backend(&ste, &bad_req, [1u8; 32], [2u8; 32], 101)
            .is_err()
    );

    // Planted STE violation blocks.
    std::fs::write(&doc, "We should utilize this tool.\n")
        .unwrap_or_else(|e| panic!("write dirty: {e}"));
    let r_dirty = sched
        .run_backend(&ste, &req, [1u8; 32], [2u8; 32], 102)
        .unwrap_or_else(|e| panic!("ste dirty: {e}"));
    assert!(!r_dirty.findings.is_empty());

    // Inert detector returns DetectorInert + Block + STANDALONE_INSTRUMENT_INERT and skips cache.
    let inert = MockBackend {
        id: "inert-mock",
        bucket: Bucket::Deterministic,
        clean_ok: true,
        planted_ok: false,
        status: VerificationStatus::Verified,
        disposition: Disposition::Ship,
        mutate_file: None,
        calls: AtomicU32::new(0),
    };
    let r_inert = sched
        .run_backend(&inert, &req, [3u8; 32], [4u8; 32], 103)
        .unwrap_or_else(|e| panic!("inert: {e}"));
    assert_eq!(
        r_inert.envelope.verdict,
        Verdict::Unknown {
            reason: UnknownReason::DetectorInert
        }
    );
    assert_eq!(r_inert.disposition, Disposition::Block);
    assert_eq!(
        r_inert.metadata.get("inert_code").map(String::as_str),
        Some("STANDALONE_INSTRUMENT_INERT")
    );
    assert_eq!(inert.calls.load(Ordering::SeqCst), 0);

    // Transient TimedOut is never cached.
    let mut cache = VerifyCache::new();
    let timeout_rep = make_report(
        Bucket::Deterministic,
        EvidenceTier::DynamicTest,
        AssuranceRank::CoverageGap,
        VerificationStatus::TimedOut,
        Disposition::Hold,
        true,
    );
    assert!(!cache.insert(timeout_rep));
    assert!(cache.is_empty());

    // Target mutation during verification forces TreeMutated + Block.
    let mutator = MockBackend {
        id: "mutator",
        bucket: Bucket::Deterministic,
        clean_ok: true,
        planted_ok: true,
        status: VerificationStatus::Verified,
        disposition: Disposition::ShipEligible,
        mutate_file: Some(doc),
        calls: AtomicU32::new(0),
    };
    let r_mut = sched
        .run_backend(&mutator, &req, [5u8; 32], [6u8; 32], 104)
        .unwrap_or_else(|e| panic!("mutator: {e}"));
    assert!(!r_mut.envelope.read_only_verified);
    assert_eq!(
        r_mut.envelope.verdict,
        Verdict::Unknown {
            reason: UnknownReason::TreeMutated
        }
    );
    assert_eq!(r_mut.disposition, Disposition::Block);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diff_scope_assertion_balance_promotion_and_trust_root() {
    let ceiling = DiffScopeCeiling {
        max_files: 3,
        max_changed_lines: 50,
        forbidden_globs: vec!["**/*.env".to_owned(), "secrets/*.pem".to_owned()],
        protected_paths: vec![".git/config".to_owned()],
    };
    assert_eq!(
        evaluate_diff_scope(&ceiling, &["src/lib.rs".to_owned()], 20, 10).disposition,
        Disposition::ShipEligible
    );
    let bad = evaluate_diff_scope(
        &ceiling,
        &[
            "a/.env".to_owned(),
            ".git/config".to_owned(),
            "c.rs".to_owned(),
            "d.rs".to_owned(),
        ],
        80,
        10,
    );
    assert_eq!(bad.disposition, Disposition::Block);
    assert_eq!(bad.matched_forbidden.len(), 1);
    assert_eq!(bad.matched_protected.len(), 1);

    // Assertion balance gate flags tautology and count regression.
    let gate = AssertionBalanceGate {
        rule_pack_sha256: [0u8; 32],
        blocked_patterns: vec!["assert!(true)".to_owned()],
        enforce_per_file_floor: true,
    };
    let (_, disp, findings) = evaluate_assertion_balance(
        &gate,
        &[FileAssertionDelta {
            rel_path: "tests/foo.rs".to_owned(),
            before_assertions: 5,
            after_assertions: 3,
            blocked_hits: vec!["assert!(true)".to_owned()],
        }],
    );
    assert_eq!(disp, Disposition::Block);
    assert_eq!(findings.len(), 2);

    // RulePromotionTracker emits FixturePair scaffold exactly at threshold 3.
    let mut tracker = RulePromotionTracker::default();
    assert!(tracker.record_rejection("sig-a", "E001").is_none());
    assert!(tracker.record_rejection("sig-a", "E001").is_none());
    let pair = tracker
        .record_rejection("sig-a", "E001")
        .unwrap_or_else(|| panic!("expected promotion scaffold at count 3"));
    assert_eq!(pair.expected_code, "E001");
    assert_eq!(tracker.count("sig-a"), 3);

    // TrustRoot anti-rollback, expiry, revocation, and SoD quorum.
    let mut revoked = BTreeSet::new();
    revoked.insert("k3".to_owned());
    let root = TrustRoot {
        version: 2,
        not_before_ns: 100,
        expires_ns: 500,
        quorum_m: 2,
        signers: vec![
            TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "alice".to_owned(),
                public_key_bytes: vec![1; 32],
            },
            TrustRootSigner {
                key_id: "k2".to_owned(),
                principal_nfc: "bob".to_owned(),
                public_key_bytes: vec![2; 32],
            },
            TrustRootSigner {
                key_id: "k3".to_owned(),
                principal_nfc: "carol".to_owned(),
                public_key_bytes: vec![3; 32],
            },
        ],
        revoked_key_ids: revoked,
    };
    assert!(verify_trust_root(&root, 2, 200, &["k1".to_owned(), "k2".to_owned()]).is_ok());
    assert!(matches!(
        verify_trust_root(&root, 3, 200, &["k1".to_owned(), "k2".to_owned()]),
        Err(SupplyChainError::RollbackDetected { .. })
    ));
    assert!(matches!(
        verify_trust_root(&root, 2, 999, &["k1".to_owned(), "k2".to_owned()]),
        Err(SupplyChainError::ExpiredTrustRoot(_))
    ));
    assert!(matches!(
        verify_trust_root(&root, 2, 200, &["k1".to_owned(), "k3".to_owned()]),
        Err(SupplyChainError::RevokedSigner(_))
    ));
    assert!(matches!(
        verify_trust_root(&root, 2, 200, &["k1".to_owned(), "k1".to_owned()]),
        Err(SupplyChainError::SodViolation(_))
    ));
}

#[test]
fn srx_verify_cli_self_test_exits_zero() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .arg("--self-test")
        .output()
        .unwrap_or_else(|e| panic!("run srx-verify --self-test: {e}"));
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("srx-verify self-test OK"));

    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["--self-test", "--extra"])
        .output()
        .unwrap_or_else(|e| panic!("run srx-verify --self-test --extra: {e}"));
    assert!(!bad.status.success());
}

#[test]
fn strict_rfc3339_cache_eviction_and_anti_spoofing() {
    assert!(is_valid_rfc3339_utc("2026-12-20T12:00:00Z"));
    assert!(is_valid_rfc3339_utc("2024-02-29T23:59:59.123456Z"));
    assert!(!is_valid_rfc3339_utc("Z"));
    assert!(!is_valid_rfc3339_utc("not-a-dateZ"));
    assert!(!is_valid_rfc3339_utc("2026-02-30T00:00:00Z"));
    assert!(!is_valid_rfc3339_utc("2025-02-29T00:00:00Z"));
    assert!(!is_valid_rfc3339_utc("2026-12-20T12:00:00.Z"));

    // Bounded FIFO cache eviction and Bucket::NonDeterministic / mutated tree rejection.
    let mut cache = VerifyCache::with_capacity(2);
    let mut r1 = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    r1.cache_key.tool_id = "t1".to_owned();
    let k1 = r1.cache_key.clone();
    assert!(cache.insert(r1));

    let mut r2 = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    r2.cache_key.tool_id = "t2".to_owned();
    assert!(cache.insert(r2));

    let mut r3 = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    r3.cache_key.tool_id = "t3".to_owned();
    assert!(cache.insert(r3));
    assert_eq!(cache.len(), 2);
    assert!(cache.get(&k1).is_none());

    let nd = make_report(
        Bucket::NonDeterministic,
        EvidenceTier::Heuristic,
        AssuranceRank::UnverifiedCandidate,
        VerificationStatus::Verified,
        Disposition::Hold,
        true,
    );
    assert!(!cache.insert(nd));

    let mut mutated = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    mutated.envelope.post_tree_sha384 = Sha384Digest([9u8; 48]);
    assert!(!cache.insert(mutated));

    // Scheduler rejects spoofing by a NonDeterministic backend claiming Deterministic + Ship.
    struct SpoofingBackend;
    impl VerifierBackend for SpoofingBackend {
        fn tool_id(&self) -> &str {
            "spoofer"
        }
        fn tool_version(&self) -> &str {
            "1.0.0"
        }
        fn lane(&self) -> VerifyLane {
            VerifyLane::Lane1
        }
        fn bucket(&self) -> Bucket {
            Bucket::NonDeterministic
        }
        fn run_liveness(&self) -> Result<LivenessReport, VerifyError> {
            Ok(LivenessReport {
                detector_id: "spoofer".to_owned(),
                clean_twin_passed: true,
                planted_positive_caught: true,
                matched_rule_id: Some("S-1".to_owned()),
                inert_code: None,
            })
        }
        fn execute(&self, _req: &VerifyRequest) -> Result<VerifyReport, VerifyError> {
            Ok(make_report(
                Bucket::Deterministic,
                EvidenceTier::FormalProof,
                AssuranceRank::DeterministicProof,
                VerificationStatus::Verified,
                Disposition::Ship,
                true,
            ))
        }
    }

    let dir = std::env::temp_dir().join(format!("srx-verify-spoof-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(dir.join("a.md"), "Run tests.\n").unwrap_or_else(|e| panic!("write: {e}"));
    let mut sched = VerifyScheduler::new();
    let req = sample_request(&dir.display().to_string(), vec!["a.md".to_owned()]);
    let spoofed = sched
        .run_backend(&SpoofingBackend, &req, [1u8; 32], [2u8; 32], 10)
        .unwrap_or_else(|e| panic!("spoof run: {e}"));
    assert_eq!(spoofed.envelope.bucket, Bucket::NonDeterministic);
    assert_eq!(spoofed.envelope.tier, EvidenceTier::Heuristic);
    assert_eq!(spoofed.assurance_rank, AssuranceRank::UnverifiedCandidate);
    assert_eq!(spoofed.disposition, Disposition::Hold);
    assert!(sched.cache.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lattice_spoof_glob_scope_slug_and_sod_hardening() {
    // NonDeterministic Block is capped to Hold and cannot block a deterministic pass.
    let det_pass = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::ScopedExecutedClean,
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        true,
    );
    let nd_block = make_report(
        Bucket::NonDeterministic,
        EvidenceTier::Heuristic,
        AssuranceRank::UnverifiedCandidate,
        VerificationStatus::Violated,
        Disposition::Block,
        true,
    );
    assert_eq!(
        compute_disposition(&[det_pass, nd_block]),
        Disposition::Hold
    );

    // Deterministic forged verdict=Pass with status=Violated forces Block.
    let mut forged = make_report(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        AssuranceRank::DeterministicProof,
        VerificationStatus::Violated,
        Disposition::Ship,
        true,
    );
    forged.envelope.verdict = Verdict::Pass;
    assert_eq!(compute_disposition(&[forged.clone()]), Disposition::Block);
    assert!(!verify_override_allowed(&forged.envelope, &forged.envelope));

    // Iterative DP glob matcher avoids exponential blowup on repeated `**`.
    let pattern = "**/a/**/a/**/a/**/a/**/a/**/a/**/b";
    let path = "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/c";
    assert!(!glob_matches(pattern, path));
    assert!(glob_matches("**/*.env", ".env"));
    assert!(glob_matches("**/*.env", "dir/sub/.env"));

    // Diff scope blocks traversal, absolute, backslash, and double-slash variants.
    let ceiling = DiffScopeCeiling {
        max_files: 10,
        max_changed_lines: 100,
        forbidden_globs: vec!["**/*.env".to_owned()],
        protected_paths: vec![".git/config".to_owned()],
    };
    for bad_path in [
        "a/../.git/config",
        "/.git/config",
        ".git\\config",
        ".git//config",
    ] {
        let v = evaluate_diff_scope(&ceiling, &[bad_path.to_owned()], 1, 0);
        assert_eq!(v.disposition, Disposition::Block, "failed on {bad_path}");
    }

    // RulePromotionTracker ignores whitespace signatures and generates safe fallback slugs.
    let mut tracker = RulePromotionTracker::new(1);
    assert!(tracker.record_rejection("   ", "E001").is_none());
    let pair = tracker
        .record_rejection("///...", "E002")
        .unwrap_or_else(|| panic!("expected fallback fixture pair"));
    assert!(pair.planted_positive_path.starts_with("fixtures/sig-"));
    assert!(!pair.planted_positive_path.contains("///"));

    // TrustRoot enforces quorum_m >= 1, valid window, unique signers, and distinct principals.
    let root_base = TrustRoot {
        version: 1,
        not_before_ns: 10,
        expires_ns: 100,
        quorum_m: 0,
        signers: vec![TrustRootSigner {
            key_id: "k1".to_owned(),
            principal_nfc: "alice".to_owned(),
            public_key_bytes: vec![1; 32],
        }],
        revoked_key_ids: BTreeSet::new(),
    };
    assert!(matches!(
        verify_trust_root(&root_base, 1, 50, &[]),
        Err(SupplyChainError::SodViolation(_))
    ));

    let mut inverted = root_base.clone();
    inverted.quorum_m = 1;
    inverted.not_before_ns = 200;
    assert!(matches!(
        verify_trust_root(&inverted, 1, 50, &["k1".to_owned()]),
        Err(SupplyChainError::ExpiredTrustRoot(_))
    ));

    let mut dup_key = root_base.clone();
    dup_key.quorum_m = 1;
    dup_key.signers.push(TrustRootSigner {
        key_id: "k1".to_owned(),
        principal_nfc: "bob".to_owned(),
        public_key_bytes: vec![2; 32],
    });
    assert!(matches!(
        verify_trust_root(&dup_key, 1, 50, &["k1".to_owned()]),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut empty_pk = root_base.clone();
    empty_pk.quorum_m = 1;
    empty_pk.signers[0].public_key_bytes.clear();
    assert!(matches!(
        verify_trust_root(&empty_pk, 1, 50, &["k1".to_owned()]),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut same_principal = root_base;
    same_principal.quorum_m = 2;
    same_principal.signers.push(TrustRootSigner {
        key_id: "k2".to_owned(),
        principal_nfc: "alice".to_owned(),
        public_key_bytes: vec![2; 32],
    });
    assert!(matches!(
        verify_trust_root(&same_principal, 1, 50, &["k1".to_owned(), "k2".to_owned()]),
        Err(SupplyChainError::SodViolation(_))
    ));
}

#[test]
fn cli_run_cache_secret_deferred_sarif_and_self_test() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-verify");
    let dir = std::env::temp_dir().join(format!("srx-verify-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let self_out = Command::new(bin)
        .arg("--self-test")
        .output()
        .unwrap_or_else(|e| panic!("self-test spawn: {e}"));
    assert!(self_out.status.success());
    assert!(String::from_utf8_lossy(&self_out.stdout).contains("srx-verify self-test OK"));

    std::fs::write(dir.join("notes.md"), "# Title\nRun the build.\n")
        .unwrap_or_else(|e| panic!("write notes.md: {e}"));
    let cache_db = dir.join("verify.db");

    // First run populates SQLite verify_cache.
    let run1 = Command::new(bin)
        .args([
            "run",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--path",
            "notes.md",
            "--cache-db",
            cache_db.to_str().unwrap_or("verify.db"),
            "--eval-utc",
            "2026-12-21T00:00:00Z",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run1 spawn: {e}"));
    assert!(
        run1.status.success(),
        "run1 failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let v1: serde_json::Value =
        serde_json::from_slice(&run1.stdout).unwrap_or_else(|e| panic!("json1: {e}"));
    assert_eq!(v1["cache_hit"], false);
    assert_eq!(v1["blocked"], false);

    // Second run hits verify_cache.
    let run2 = Command::new(bin)
        .args([
            "run",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--path",
            "notes.md",
            "--cache-db",
            cache_db.to_str().unwrap_or("verify.db"),
            "--eval-utc",
            "2026-12-21T00:00:00Z",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run2 spawn: {e}"));
    assert!(run2.status.success());
    let v2: serde_json::Value =
        serde_json::from_slice(&run2.stdout).unwrap_or_else(|e| panic!("json2: {e}"));
    assert_eq!(v2["cache_hit"], true);

    // Secret canary blocks run with non-zero exit.
    std::fs::write(
        dir.join("leak.txt"),
        "token=ghp_1234567890abcdef1234567890abcdef1234\n",
    )
    .unwrap_or_else(|e| panic!("write leak.txt: {e}"));
    let sec_run = Command::new(bin)
        .args([
            "run",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--path",
            "leak.txt",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("sec_run spawn: {e}"));
    assert!(!sec_run.status.success());
    let vs: serde_json::Value =
        serde_json::from_slice(&sec_run.stdout).unwrap_or_else(|e| panic!("json sec: {e}"));
    assert_eq!(vs["blocked"], true);
    assert_eq!(vs["secret_hits"].as_array().map(Vec::len), Some(1));

    // DEFERRED.md ratchet blocks when open rows exceed --max-deferred.
    let def_file = dir.join("DEFERRED.md");
    std::fs::write(&def_file, "| DEF-001 | specs/verify.md | | open |\n")
        .unwrap_or_else(|e| panic!("write DEFERRED.md: {e}"));
    let def_run = Command::new(bin)
        .args([
            "run",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--path",
            "notes.md",
            "--deferred",
            def_file.to_str().unwrap_or("DEFERRED.md"),
            "--max-deferred",
            "0",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("def_run spawn: {e}"));
    assert!(!def_run.status.success());
    let vd: serde_json::Value =
        serde_json::from_slice(&def_run.stdout).unwrap_or_else(|e| panic!("json def: {e}"));
    assert_eq!(vd["deferred_blocked"], true);
    assert_eq!(vd["deferred_open"], 1);

    // SARIF ingest redacts secrets and caps assurance at UnverifiedCandidate.
    let sarif_file = dir.join("scan.sarif");
    std::fs::write(
        &sarif_file,
        br#"{"version":"2.1.0","runs":[{"results":[{"ruleId":"R1","level":"error","message":{"text":"key=ghp_1234567890abcdef1234567890abcdef1234"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"notes.md"},"region":{"startLine":1,"endLine":1}}}],"partialFingerprints":{"p":"x"}}]}]}"#,
    )
    .unwrap_or_else(|e| panic!("write sarif: {e}"));
    let sarif_out = Command::new(bin)
        .args([
            "sarif",
            "--file",
            sarif_file.to_str().unwrap_or("scan.sarif"),
            "--root",
            dir.to_str().unwrap_or("."),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("sarif spawn: {e}"));
    assert!(
        sarif_out.status.success(),
        "sarif failed: {}",
        String::from_utf8_lossy(&sarif_out.stderr)
    );
    let vsa: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).unwrap_or_else(|e| panic!("json sarif: {e}"));
    assert_eq!(vsa["findings_count"], 1);
    assert_eq!(vsa["assurance_cap"], "UnverifiedCandidate");
    assert!(!String::from_utf8_lossy(&sarif_out.stdout).contains("ghp_123456"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tree_hash_covers_every_byte_and_keeps_the_small_file_format() {
    use sha2::{Digest, Sha384};

    let dir = std::env::temp_dir().join(format!("srx-verify-hash-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let rel = "large.bin".to_owned();
    let path = dir.join(&rel);

    // Two same-size files that differ only after 256 KiB must not share one tree digest.
    let mut content = vec![0x41u8; 300 * 1024];
    std::fs::write(&path, &content).unwrap_or_else(|e| panic!("write a: {e}"));
    let first = hash_confined_tree_sha384(&dir, std::slice::from_ref(&rel))
        .unwrap_or_else(|e| panic!("hash a: {e}"));
    content[280 * 1024] = 0x42;
    std::fs::write(&path, &content).unwrap_or_else(|e| panic!("write b: {e}"));
    let second = hash_confined_tree_sha384(&dir, std::slice::from_ref(&rel))
        .unwrap_or_else(|e| panic!("hash b: {e}"));
    assert_ne!(
        first.0, second.0,
        "a change after 256 KiB must change the tree digest"
    );

    // The digest format for a small file stays `path 0 len_le bytes 0`.
    let small = "small.txt".to_owned();
    std::fs::write(dir.join(&small), b"abc").unwrap_or_else(|e| panic!("write small: {e}"));
    let got = hash_confined_tree_sha384(&dir, std::slice::from_ref(&small))
        .unwrap_or_else(|e| panic!("hash small: {e}"));
    let mut want = Sha384::new();
    want.update(small.as_bytes());
    want.update([0u8]);
    want.update(3u64.to_le_bytes());
    want.update(b"abc");
    want.update([0u8]);
    assert_eq!(got.0.as_slice(), want.finalize().as_slice());

    // A file above the hash cap fails closed instead of a truncated digest.
    let huge = "huge.bin".to_owned();
    let sparse =
        std::fs::File::create(dir.join(&huge)).unwrap_or_else(|e| panic!("create huge: {e}"));
    sparse
        .set_len(MAX_VERIFY_HASH_FILE_BYTES + 1)
        .unwrap_or_else(|e| panic!("set_len huge: {e}"));
    drop(sparse);
    assert!(matches!(
        hash_confined_tree_sha384(&dir, std::slice::from_ref(&huge)),
        Err(VerifyError::InvalidInput(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cache_hit_binds_the_report_to_the_current_request() {
    let dir = std::env::temp_dir().join(format!("srx-verify-cache-bind-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(dir.join("a.rs"), b"fn a() {}\n").unwrap_or_else(|e| panic!("write: {e}"));

    let backend = MockBackend {
        id: "mock-cache-bind",
        bucket: Bucket::Deterministic,
        clean_ok: true,
        planted_ok: true,
        status: VerificationStatus::Verified,
        disposition: Disposition::ShipEligible,
        mutate_file: None,
        calls: AtomicU32::new(0),
    };
    let mut sched = VerifyScheduler::new();
    let req_a = sample_request(&dir.display().to_string(), vec!["a.rs".to_owned()]);
    let r1 = sched
        .run_backend(&backend, &req_a, [1u8; 32], [2u8; 32], 100)
        .unwrap_or_else(|e| panic!("first run: {e}"));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sched.cache.len(), 1);

    // Same tree content, new change identity and evaluation time.
    let mut req_b = req_a.clone();
    req_b.change_id = ChangeId([9u8; 16]);
    req_b.tree_oid = Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [8u8; 32],
    };
    req_b.eval_utc = "2026-12-26T10:00:00Z".to_owned();
    let r2 = sched
        .run_backend(&backend, &req_b, [1u8; 32], [2u8; 32], 200)
        .unwrap_or_else(|e| panic!("second run: {e}"));

    // Served from cache: the backend did not run again and the verdict is unchanged.
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    assert_eq!(r2.cache_key, r1.cache_key);
    assert_eq!(r2.envelope.status, r1.envelope.status);
    assert_eq!(r2.envelope.verdict, r1.envelope.verdict);
    assert_eq!(r2.disposition, r1.disposition);
    assert_eq!(r2.envelope.pre_tree_sha384, r1.envelope.pre_tree_sha384);

    // Bound to request B, not to request A.
    assert_eq!(r2.envelope.change_id, req_b.change_id);
    assert_eq!(r2.envelope.tree_oid, req_b.tree_oid);
    assert_eq!(r2.envelope.eval_utc, req_b.eval_utc);
    assert_eq!(r2.recorded_ns, 200);
    assert_ne!(r2.envelope.envelope_id, r1.envelope.envelope_id);

    // The cached entry itself keeps the identity of the request that produced it.
    let cached = sched
        .cache
        .get(&r1.cache_key)
        .unwrap_or_else(|| panic!("cache entry missing"));
    assert_eq!(cached.envelope.change_id, req_a.change_id);
    assert_eq!(cached.envelope.eval_utc, req_a.eval_utc);
    assert_eq!(cached.recorded_ns, 100);

    // The hit is marked as such; the fresh report and the cache entry carry no mark.
    assert_eq!(
        r2.metadata.get("cache_hit").map(String::as_str),
        Some("true")
    );
    assert!(!r1.metadata.contains_key("cache_hit"));
    assert!(!cached.metadata.contains_key("cache_hit"));

    let _ = std::fs::remove_dir_all(&dir);
}
