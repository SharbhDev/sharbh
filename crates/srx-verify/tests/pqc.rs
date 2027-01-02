use ed25519_dalek::{Signer, SigningKey};
use srx_proto::{
    AssuranceRank, Bucket, ChangeId, Disposition, Oid, RepoHashAlgo, Sha384Digest,
    VerificationStatus, VerifyLane,
};
use srx_verify::{
    COMPSIG_MLDSA65_ED25519_LABEL, DetachedSlhDsaSig, FailureAttribution, HybridManifestArtifact,
    HybridReleaseManifest, HybridSignerKey, MLDSA65_SIG_BYTES, MLDSA65_VK_BYTES, MlDsa65Verifier,
    NonceReplayStore, OID_MLDSA65_ED25519_SHA512, PQC_RELEASE_MANIFEST_SCHEMA_V1,
    PqcConstantTimeSample, Rp2350BudgetSample, Rp2350Isa, Rp2350PqcRole, SLH_DSA_MIN_SIG_BYTES,
    SlhDsaVerifier, SqliteVerifyCache, SupplyChainError, TrustRoot, TrustRootSigner,
    canonical_manifest_signing_bytes, composite_mldsa65_ed25519_prehash, encode_base64,
    evaluate_pqc_constant_time, evaluate_rp2350_pqc_budget, verify_hybrid_release_manifest,
};
use std::collections::BTreeSet;

struct StubMlDsa(bool);

impl MlDsa65Verifier for StubMlDsa {
    fn verify_mldsa65(
        &self,
        _vk: &[u8; MLDSA65_VK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA65_SIG_BYTES],
    ) -> bool {
        self.0
    }
}

struct StubSlhDsa(bool);

impl SlhDsaVerifier for StubSlhDsa {
    fn verify_slh_dsa(&self, _vk: &[u8], _msg: &[u8], _sig: &[u8]) -> bool {
        self.0
    }
}

fn fixture(
    nonce: &str,
) -> (
    HybridReleaseManifest,
    HybridSignerKey,
    TrustRoot,
    SigningKey,
) {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let ed_vk = sk.verifying_key().to_bytes();
    let trust_root = TrustRoot {
        version: 2,
        not_before_ns: 0,
        expires_ns: 10_000,
        quorum_m: 1,
        signers: vec![TrustRootSigner {
            key_id: "rel-k1".to_owned(),
            principal_nfc: "maintainer".to_owned(),
            public_key_bytes: ed_vk.to_vec(),
        }],
        revoked_key_ids: BTreeSet::new(),
    };
    let mut manifest = HybridReleaseManifest {
        schema_version: PQC_RELEASE_MANIFEST_SCHEMA_V1.to_owned(),
        release_version: "0.0.1".to_owned(),
        composite_oid: OID_MLDSA65_ED25519_SHA512.to_owned(),
        composite_label: COMPSIG_MLDSA65_ED25519_LABEL.to_owned(),
        min_envelope_version: 2,
        eval_utc: "2026-12-21T08:00:00Z".to_owned(),
        nonce: nonce.to_owned(),
        context: "srx-release-v1".to_owned(),
        key_id: "rel-k1".to_owned(),
        artifacts: vec![HybridManifestArtifact {
            rel_path: "bin/srx".to_owned(),
            sha256: [1u8; 32],
            sha384: Sha384Digest([2u8; 48]),
            size_bytes: 4_096,
        }],
        ed25519_sig_b64: String::new(),
        mldsa65_sig_b64: encode_base64(&[0x55u8; MLDSA65_SIG_BYTES]),
        slh_dsa: None,
    };
    sign_ed25519(&mut manifest, &sk);
    let key = HybridSignerKey {
        key_id: "rel-k1".to_owned(),
        ed25519_vk: ed_vk,
        mldsa65_vk: vec![0x77u8; MLDSA65_VK_BYTES],
        slh_dsa_vk: None,
    };
    (manifest, key, trust_root, sk)
}

fn sign_ed25519(manifest: &mut HybridReleaseManifest, sk: &SigningKey) {
    let canonical =
        canonical_manifest_signing_bytes(manifest).unwrap_or_else(|e| panic!("canonical: {e}"));
    let m_prime = composite_mldsa65_ed25519_prehash(manifest.context.as_bytes(), &canonical)
        .unwrap_or_else(|e| panic!("prehash: {e}"));
    manifest.ed25519_sig_b64 = encode_base64(&sk.sign(&m_prime).to_bytes());
}

fn sample_oid(seed: u8) -> Oid {
    Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [seed; 32],
    }
}

#[test]
fn valid_hybrid_manifest_passes_and_blocks_replay() {
    let (manifest, key, root, _) = fixture("nonce-valid-1");
    let mut replay = NonceReplayStore::new(16);

    verify_hybrid_release_manifest(
        &manifest,
        &key,
        "0.0.1",
        500,
        &root,
        2,
        false,
        &StubMlDsa(true),
        None,
        &mut replay,
    )
    .unwrap_or_else(|e| panic!("expected valid manifest: {e}"));

    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::ReplayDetected(_))
    ));
}

#[test]
fn strict_and_combiner_fails_closed_without_poisoning_nonce_store() {
    let (mut manifest, key, root, _) = fixture("nonce-and-1");
    let mut replay = NonceReplayStore::new(16);

    // Valid Ed25519 + invalid ML-DSA-65.
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(false),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));
    assert!(!replay.contains("nonce-and-1"));

    // Invalid Ed25519 + valid ML-DSA-65.
    manifest.ed25519_sig_b64 = encode_base64(&[0xAAu8; 64]);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));
    assert!(!replay.contains("nonce-and-1"));
}

#[test]
fn g17_5_anti_downgrade_rejects_v1_wrong_oid_label_and_stripped_mldsa() {
    let (base, key, root, sk) = fixture("nonce-g17-5");
    let mut replay = NonceReplayStore::new(16);

    let mut v1 = base.clone();
    v1.min_envelope_version = 1;
    sign_ed25519(&mut v1, &sk);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &v1,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut bad_oid = base.clone();
    bad_oid.composite_oid = "1.2.3.4".to_owned();
    sign_ed25519(&mut bad_oid, &sk);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &bad_oid,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut bad_label = base.clone();
    bad_label.composite_label = "LEGACY".to_owned();
    sign_ed25519(&mut bad_label, &sk);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &bad_label,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut stripped = base;
    stripped.mldsa65_sig_b64 = String::new();
    assert!(matches!(
        verify_hybrid_release_manifest(
            &stripped,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));
}

#[test]
fn detached_slh_dsa_slot_enforced_when_required_or_present() {
    let (mut manifest, mut key, root, _) = fixture("nonce-slh-1");
    let mut replay = NonceReplayStore::new(16);

    // Required but missing.
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Unpinned signer key (slh_dsa_vk: None) must reject detached SLH-DSA even if verifier returns true.
    manifest.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        vk_b64: encode_base64(&[0x11u8; 32]),
        sig_b64: encode_base64(&vec![0x22u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Pin SLH-DSA key on signer key.
    key.slh_dsa_vk = Some(vec![0x11u8; 32]);

    // Unrecognized parameter set fails closed.
    manifest.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-FAKE-128s".to_owned(),
        vk_b64: encode_base64(&[0x11u8; 32]),
        sig_b64: encode_base64(&vec![0x22u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Substituted verification key fails closed even if verifier returns true.
    manifest.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        vk_b64: encode_base64(&[0x99u8; 32]),
        sig_b64: encode_base64(&vec![0x22u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Present but truncated.
    manifest.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        vk_b64: encode_base64(&[0x11u8; 32]),
        sig_b64: encode_base64(&[0x22u8; 128]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Valid length but failing verifier.
    manifest.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        vk_b64: encode_base64(&[0x11u8; 32]),
        sig_b64: encode_base64(&vec![0x22u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(false)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Valid length and passing verifier.
    verify_hybrid_release_manifest(
        &manifest,
        &key,
        "0.0.1",
        500,
        &root,
        2,
        true,
        &StubMlDsa(true),
        Some(&StubSlhDsa(true)),
        &mut replay,
    )
    .unwrap_or_else(|e| panic!("expected SLH-DSA pass: {e}"));
}

#[test]
fn g17_2_constant_time_and_g17_4_rp2350_evaluators_and_cache() {
    let ct_clean = PqcConstantTimeSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: sample_oid(1),
        tree_sha384: Sha384Digest([3u8; 48]),
        eval_utc: "2026-12-21T08:05:00Z".to_owned(),
        duration_ms: 400,
        target_arch: "x86_64-unknown-linux-gnu".to_owned(),
        ctgrind_secret_branches: 0,
        binsec_secret_branches: 0,
        dudect_traces: 1_000_000,
        dudect_abs_t_milli: 2_300,
        dwt_cyccnt_parity_ok: true,
        recorded_ns: 100,
    };
    let ct_pass = evaluate_pqc_constant_time(&ct_clean).unwrap_or_else(|e| panic!("ct pass: {e}"));
    assert_eq!(ct_pass.envelope.bucket, Bucket::Deterministic);
    assert_eq!(ct_pass.lane, VerifyLane::Lane2);
    assert_eq!(ct_pass.assurance_rank, AssuranceRank::DeterministicProof);
    assert_eq!(ct_pass.disposition, Disposition::ShipEligible);

    let mut ct_bad = ct_clean;
    ct_bad.ctgrind_secret_branches = 1;
    ct_bad.binsec_secret_branches = 2;
    ct_bad.dudect_traces = 100;
    ct_bad.dudect_abs_t_milli = 4_500;
    ct_bad.dwt_cyccnt_parity_ok = false;
    let ct_fail = evaluate_pqc_constant_time(&ct_bad).unwrap_or_else(|e| panic!("ct fail: {e}"));
    assert_eq!(ct_fail.envelope.status, VerificationStatus::Violated);
    assert_eq!(ct_fail.disposition, Disposition::Block);
    assert_eq!(ct_fail.findings.len(), 5);

    let rp_m33 = Rp2350BudgetSample {
        change_id: ChangeId([2u8; 16]),
        tree_oid: sample_oid(2),
        tree_sha384: Sha384Digest([4u8; 48]),
        eval_utc: "2026-12-21T08:06:00Z".to_owned(),
        duration_ms: 90,
        isa: Rp2350Isa::CortexM33Thumb2,
        role: Rp2350PqcRole::FullSigner,
        crypto_arena_sram_bytes: 24 * 1024,
        flash_bytes: 64 * 1024,
        slh_dsa_sign_symbol_count: 0,
        trng_fault_fail_closed: true,
        soak_secs: 3_600,
        isolation_locks_active: true,
        rv32imac_ct_kernel_verified: false,
        latency_ms: 14,
        energy_mj: 3,
        recorded_ns: 200,
    };
    let m33_pass = evaluate_rp2350_pqc_budget(&rp_m33).unwrap_or_else(|e| panic!("m33: {e}"));
    assert_eq!(m33_pass.disposition, Disposition::ShipEligible);

    let mut rv_verify = rp_m33.clone();
    rv_verify.isa = Rp2350Isa::Hazard3Rv32imac;
    rv_verify.role = Rp2350PqcRole::VerifyOnlyNonSecret;
    assert_eq!(
        evaluate_rp2350_pqc_budget(&rv_verify)
            .unwrap_or_else(|e| panic!("rv verify: {e}"))
            .disposition,
        Disposition::ShipEligible
    );

    let mut rv_waiver = rp_m33.clone();
    rv_waiver.isa = Rp2350Isa::Hazard3Rv32imac;
    rv_waiver.role = Rp2350PqcRole::FullSigner;
    let waiver_rep = evaluate_rp2350_pqc_budget(&rv_waiver).unwrap_or_else(|e| panic!("rv: {e}"));
    assert_eq!(waiver_rep.disposition, Disposition::Block);
    assert_eq!(waiver_rep.attribution, FailureAttribution::PolicyDenied);
    assert_eq!(waiver_rep.findings[0].rule_id, "PQC-G17-4-RV32IMAC-WAIVER");

    let mut rp_bad = rp_m33;
    rp_bad.crypto_arena_sram_bytes = 24 * 1024 + 1;
    rp_bad.flash_bytes = 64 * 1024 + 1;
    rp_bad.slh_dsa_sign_symbol_count = 1;
    rp_bad.trng_fault_fail_closed = false;
    rp_bad.soak_secs = 60;
    rp_bad.isolation_locks_active = false;
    let bad_rep = evaluate_rp2350_pqc_budget(&rp_bad).unwrap_or_else(|e| panic!("rp bad: {e}"));
    assert_eq!(bad_rep.disposition, Disposition::Block);
    assert_eq!(bad_rep.findings.len(), 6);

    let cache = SqliteVerifyCache::open_in_memory().unwrap_or_else(|e| panic!("cache: {e}"));
    assert!(cache.insert(&ct_pass, 1).unwrap_or(false));
    assert!(cache.insert(&m33_pass, 2).unwrap_or(false));
    assert_eq!(cache.count().unwrap_or(0), 2);
}

#[test]
fn hybrid_manifest_rejects_duplicate_paths_drive_prefix_control_chars_and_zero_keys() {
    let (base, key, root, sk) = fixture("nonce-hardening-1");
    let mut replay = NonceReplayStore::new(16);

    // Duplicate artifact paths (after normalization) rejected.
    let mut dup_norm = base.clone();
    dup_norm.artifacts.push(HybridManifestArtifact {
        rel_path: "./bin\\srx".to_owned(),
        sha256: [9u8; 32],
        sha384: Sha384Digest([8u8; 48]),
        size_bytes: 128,
    });
    assert!(matches!(
        canonical_manifest_signing_bytes(&dup_norm),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Windows drive prefix rejected.
    let mut drive_prefix = base.clone();
    drive_prefix.artifacts[0].rel_path = "C:bin/srx".to_owned();
    assert!(matches!(
        canonical_manifest_signing_bytes(&drive_prefix),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Empty nonce rejected.
    let mut empty_nonce = base.clone();
    empty_nonce.nonce = String::new();
    assert!(matches!(
        canonical_manifest_signing_bytes(&empty_nonce),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Control characters in release_version and context rejected.
    let mut ctrl_ver = base.clone();
    ctrl_ver.release_version = "0.0.1\n".to_owned();
    assert!(matches!(
        canonical_manifest_signing_bytes(&ctrl_ver),
        Err(SupplyChainError::SignatureInvalid(_))
    ));
    let mut ctrl_ctx = base.clone();
    ctrl_ctx.context = "ctx\x07bad".to_owned();
    assert!(matches!(
        canonical_manifest_signing_bytes(&ctrl_ctx),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // All-zero ML-DSA-65 verification key rejected.
    let mut zero_mldsa_key = key.clone();
    zero_mldsa_key.mldsa65_vk.fill(0);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &base,
            &zero_mldsa_key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // All-zero ML-DSA-65 signature rejected even with permissive stub verifier.
    let mut zero_mldsa_sig = base.clone();
    zero_mldsa_sig.mldsa65_sig_b64 = encode_base64(&vec![0u8; MLDSA65_SIG_BYTES]);
    sign_ed25519(&mut zero_mldsa_sig, &sk);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &zero_mldsa_sig,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // All-zero SLH-DSA vk, all-zero SLH-DSA sig, and control-char parameter_set rejected.
    let mut zero_slh_vk = base.clone();
    zero_slh_vk.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        vk_b64: encode_base64(&[0u8; 32]),
        sig_b64: encode_base64(&vec![0x22u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &zero_slh_vk,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut zero_slh_sig = base.clone();
    zero_slh_sig.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s".to_owned(),
        vk_b64: encode_base64(&[0x11u8; 32]),
        sig_b64: encode_base64(&vec![0u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &zero_slh_sig,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    let mut ctrl_slh_param = base;
    ctrl_slh_param.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHA2-128s\x1b".to_owned(),
        vk_b64: encode_base64(&[0x11u8; 32]),
        sig_b64: encode_base64(&vec![0x22u8; SLH_DSA_MIN_SIG_BYTES]),
    });
    assert!(matches!(
        verify_hybrid_release_manifest(
            &ctrl_slh_param,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &StubMlDsa(true),
            Some(&StubSlhDsa(true)),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));
}

#[test]
fn pqc_cli_evaluates_g17_2_ct_and_g17_4_rp2350_reports() {
    use srx_proto::Verdict;
    use std::process::Command;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp =
        std::env::temp_dir().join(format!("srx-verify-pqc-cli-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir tmp: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-verify");
    let cache_db = tmp.join("pqc_verify.db");

    let ct_ok = PqcConstantTimeSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: sample_oid(1),
        tree_sha384: Sha384Digest([3u8; 48]),
        eval_utc: "2026-12-21T08:05:00Z".to_owned(),
        duration_ms: 400,
        target_arch: "x86_64-unknown-linux-gnu".to_owned(),
        ctgrind_secret_branches: 0,
        binsec_secret_branches: 0,
        dudect_traces: 1_000_000,
        dudect_abs_t_milli: 2_300,
        dwt_cyccnt_parity_ok: true,
        recorded_ns: 100,
    };
    let mut ct_bad = ct_ok.clone();
    ct_bad.ctgrind_secret_branches = 1;

    let ct_ok_path = tmp.join("ct_ok.json");
    let ct_bad_path = tmp.join("ct_bad.json");
    std::fs::write(&ct_ok_path, serde_json::to_vec(&ct_ok).unwrap_or_default())
        .unwrap_or_else(|e| panic!("write ct_ok: {e}"));
    std::fs::write(
        &ct_bad_path,
        serde_json::to_vec(&ct_bad).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write ct_bad: {e}"));

    let ct_pass_out = Command::new(bin)
        .args(["pqc", "--ct-json"])
        .arg(&ct_ok_path)
        .arg("--cache-db")
        .arg(&cache_db)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("spawn ct ok: {e}"));
    assert!(
        ct_pass_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ct_pass_out.stderr)
    );
    let ct_pass_rep: srx_verify::VerifyReport =
        serde_json::from_slice(&ct_pass_out.stdout).unwrap_or_else(|e| panic!("parse ct ok: {e}"));
    assert_eq!(ct_pass_rep.envelope.verdict, Verdict::Pass);
    assert_eq!(ct_pass_rep.disposition, Disposition::ShipEligible);

    let ct_fail_out = Command::new(bin)
        .args(["pqc", "--ct-json"])
        .arg(&ct_bad_path)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("spawn ct bad: {e}"));
    assert!(!ct_fail_out.status.success());
    let ct_fail_rep: srx_verify::VerifyReport =
        serde_json::from_slice(&ct_fail_out.stdout).unwrap_or_else(|e| panic!("parse ct bad: {e}"));
    assert_eq!(ct_fail_rep.disposition, Disposition::Block);

    let rp_ok = Rp2350BudgetSample {
        change_id: ChangeId([2u8; 16]),
        tree_oid: sample_oid(2),
        tree_sha384: Sha384Digest([4u8; 48]),
        eval_utc: "2026-12-21T08:06:00Z".to_owned(),
        duration_ms: 90,
        isa: Rp2350Isa::CortexM33Thumb2,
        role: Rp2350PqcRole::FullSigner,
        crypto_arena_sram_bytes: 24 * 1024,
        flash_bytes: 64 * 1024,
        slh_dsa_sign_symbol_count: 0,
        trng_fault_fail_closed: true,
        soak_secs: 3_600,
        isolation_locks_active: true,
        rv32imac_ct_kernel_verified: false,
        latency_ms: 14,
        energy_mj: 3,
        recorded_ns: 200,
    };
    let mut rp_bad = rp_ok.clone();
    rp_bad.isa = Rp2350Isa::Hazard3Rv32imac;
    rp_bad.role = Rp2350PqcRole::FullSigner;
    rp_bad.rv32imac_ct_kernel_verified = false;

    let rp_ok_path = tmp.join("rp_ok.json");
    let rp_bad_path = tmp.join("rp_bad.json");
    std::fs::write(&rp_ok_path, serde_json::to_vec(&rp_ok).unwrap_or_default())
        .unwrap_or_else(|e| panic!("write rp_ok: {e}"));
    std::fs::write(
        &rp_bad_path,
        serde_json::to_vec(&rp_bad).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write rp_bad: {e}"));

    let rp_pass_out = Command::new(bin)
        .args(["pqc", "--rp2350-json"])
        .arg(&rp_ok_path)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("spawn rp ok: {e}"));
    assert!(
        rp_pass_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rp_pass_out.stderr)
    );
    let rp_pass_rep: srx_verify::VerifyReport =
        serde_json::from_slice(&rp_pass_out.stdout).unwrap_or_else(|e| panic!("parse rp ok: {e}"));
    assert_eq!(rp_pass_rep.envelope.verdict, Verdict::Pass);
    assert_eq!(rp_pass_rep.disposition, Disposition::ShipEligible);

    let rp_fail_out = Command::new(bin)
        .args(["pqc", "--rp2350-json"])
        .arg(&rp_bad_path)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("spawn rp bad: {e}"));
    assert!(!rp_fail_out.status.success());
    let rp_fail_rep: srx_verify::VerifyReport =
        serde_json::from_slice(&rp_fail_out.stdout).unwrap_or_else(|e| panic!("parse rp bad: {e}"));
    assert_eq!(rp_fail_rep.disposition, Disposition::Block);

    let dual_mode = Command::new(bin)
        .args(["pqc", "--ct-json"])
        .arg(&ct_ok_path)
        .arg("--rp2350-json")
        .arg(&rp_ok_path)
        .output()
        .unwrap_or_else(|e| panic!("spawn pqc dual: {e}"));
    assert!(!dual_mode.status.success());

    let missing_manifest_args = Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&ct_ok_path)
        .output()
        .unwrap_or_else(|e| panic!("spawn pqc manifest missing args: {e}"));
    assert!(!missing_manifest_args.status.success());

    let manifest_dual_mode = Command::new(bin)
        .args(["pqc", "--ct-json"])
        .arg(&ct_ok_path)
        .arg("--manifest-json")
        .arg(&rp_ok_path)
        .output()
        .unwrap_or_else(|e| panic!("spawn pqc manifest dual: {e}"));
    assert!(!manifest_dual_mode.status.success());

    let replay_in_ct_mode = Command::new(bin)
        .args(["pqc", "--ct-json"])
        .arg(&ct_ok_path)
        .arg("--replay-db")
        .arg(tmp.join("bad-replay.db"))
        .output()
        .unwrap_or_else(|e| panic!("spawn pqc replay in ct mode: {e}"));
    assert!(!replay_in_ct_mode.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(feature = "pqc-archive")]
fn pqc_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + b - b'a'),
        b'A'..=b'F' => Ok(10 + b - b'A'),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

#[cfg(feature = "pqc-archive")]
fn pqc_decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("hex string length must be even".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = pqc_hex_nibble(bytes[i])?;
        let lo = pqc_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

#[cfg(feature = "pqc-archive")]
fn load_slhdsa_fips205_oracle() -> Result<(Vec<u8>, Vec<u8>), String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/srx-pqc-sys/tests/vectors/slhdsa_192s_vec.rs");
    let src = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let mut pk_hex = String::new();
    let mut sig_hex = String::new();
    let mut in_sig = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub const SLHDSA_PK_HEX: &str = \"")
            && let Some(val) = rest.strip_suffix("\";")
        {
            pk_hex.push_str(val);
        } else if trimmed.starts_with("pub const SLHDSA_SIG_CTX_HEX:") {
            in_sig = true;
        } else if in_sig {
            if trimmed == ");" {
                in_sig = false;
            } else if let Some(rest) = trimmed.strip_prefix('"')
                && let Some(val) = rest.strip_suffix("\",")
            {
                sig_hex.push_str(val);
            }
        }
    }
    let pk = pqc_decode_hex(&pk_hex)?;
    let sig = pqc_decode_hex(&sig_hex)?;
    if pk.len() != srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_PK_BYTES
        || sig.len() != srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_SIG_BYTES
    {
        return Err(format!(
            "unexpected SLH-DSA oracle lengths: pk={} sig={}",
            pk.len(),
            sig.len()
        ));
    }
    Ok((pk, sig))
}

#[cfg(feature = "pqc-archive")]
fn sign_hybrid_manifest_live(
    manifest: &mut HybridReleaseManifest,
    ed_sk: &SigningKey,
    mldsa_sk: &[u8],
    rand32: &[u8; srx_sandbox_sys::pqc::PQC_MLDSA65_SIGN_RAND_BYTES],
) -> Result<([u8; 64], Vec<u8>), String> {
    let canonical =
        canonical_manifest_signing_bytes(manifest).map_err(|e| format!("canonical: {e}"))?;
    let m_prime = composite_mldsa65_ed25519_prehash(manifest.context.as_bytes(), &canonical)
        .map_err(|e| format!("prehash: {e}"))?;
    let ed_sig = ed_sk.sign(&m_prime).to_bytes();
    let mldsa_sig =
        srx_sandbox_sys::pqc::mldsa65_sign(mldsa_sk, &m_prime, manifest.context.as_bytes(), rand32)
            .map_err(|e| format!("mldsa65_sign: {e}"))?;
    manifest.ed25519_sig_b64 = encode_base64(&ed_sig);
    manifest.mldsa65_sig_b64 = encode_base64(&mldsa_sig);
    Ok((ed_sig, mldsa_sig))
}

#[cfg(feature = "pqc-archive")]
#[test]
fn live_archive_hybrid_release_manifest_end_to_end() -> Result<(), String> {
    use srx_verify::{ArchiveMlDsa65Verifier, ArchiveSlhDsaShake192sVerifier};

    let mut replay = NonceReplayStore::new(32);

    let bin = env!("CARGO_BIN_EXE_srx-verify");
    let cli_tmp = std::env::temp_dir().join(format!("srx-verify-pqc-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cli_tmp);
    std::fs::create_dir_all(&cli_tmp).map_err(|e| format!("create cli_tmp: {e}"))?;
    let manifest_path = cli_tmp.join("manifest.json");
    let signer_path = cli_tmp.join("signer_key.json");
    let trust_path = cli_tmp.join("trust_root.json");

    if !srx_sandbox_sys::pqc::is_pqc_archive_linked() {
        let (manifest, key, root, _) = fixture("nonce-unlinked-1");
        let res = verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &ArchiveMlDsa65Verifier,
            None,
            &mut replay,
        );
        assert!(matches!(res, Err(SupplyChainError::SignatureInvalid(_))));
        assert!(!ArchiveSlhDsaShake192sVerifier::default().verify_slh_dsa(
            &[0x11u8; srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_PK_BYTES],
            b"msg",
            &[0x22u8; srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_SIG_BYTES],
        ));

        std::fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).map_err(|e| format!("ser manifest: {e}"))?,
        )
        .map_err(|e| format!("write manifest: {e}"))?;
        std::fs::write(
            &signer_path,
            serde_json::to_vec(&key).map_err(|e| format!("ser key: {e}"))?,
        )
        .map_err(|e| format!("write key: {e}"))?;
        std::fs::write(
            &trust_path,
            serde_json::to_vec(&root).map_err(|e| format!("ser root: {e}"))?,
        )
        .map_err(|e| format!("write root: {e}"))?;
        let out = std::process::Command::new(bin)
            .args(["pqc", "--manifest-json"])
            .arg(&manifest_path)
            .arg("--signer-key-json")
            .arg(&signer_path)
            .arg("--trust-root-json")
            .arg(&trust_path)
            .args([
                "--release-version",
                "0.0.1",
                "--min-trust-root-version",
                "2",
                "--eval-now-ns",
                "500",
                "--json",
            ])
            .output()
            .map_err(|e| format!("spawn unlinked pqc manifest cli: {e}"))?;
        assert!(!out.status.success());
        let self_out = std::process::Command::new(bin)
            .arg("--self-test")
            .output()
            .map_err(|e| format!("spawn unlinked self-test: {e}"))?;
        assert!(self_out.status.success());
        let self_stdout = String::from_utf8_lossy(&self_out.stdout);
        assert!(self_stdout.contains("pqc_manifest=pass"));
        assert!(!self_stdout.contains("pqc_archive=live"));

        let emit_dir = cli_tmp.join("emit_unlinked");
        std::fs::create_dir_all(emit_dir.join("bin"))
            .map_err(|e| format!("mkdir emit_unlinked: {e}"))?;
        std::fs::write(emit_dir.join("bin/srx"), b"hello")
            .map_err(|e| format!("write emit_unlinked artifact: {e}"))?;
        let sums = emit_dir.join("SHA256SUMS");
        std::fs::write(
            &sums,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  bin/srx\n",
        )
        .map_err(|e| format!("write emit_unlinked sums: {e}"))?;
        let em_m = emit_dir.join("manifest.json");
        let em_k = emit_dir.join("signer_key.json");
        let em_t = emit_dir.join("trust_root.json");
        let emit_out = std::process::Command::new(bin)
            .args([
                "pqc",
                "--emit-manifest",
                "--release-version",
                "0.0.1",
                "--artifacts-dir",
            ])
            .arg(&emit_dir)
            .arg("--sha256sums")
            .arg(&sums)
            .arg("--out-manifest")
            .arg(&em_m)
            .arg("--out-signer-key")
            .arg(&em_k)
            .arg("--out-trust-root")
            .arg(&em_t)
            .arg("--ephemeral-test-key")
            .output()
            .map_err(|e| format!("spawn unlinked emit-manifest: {e}"))?;
        assert!(!emit_out.status.success());
        assert!(!em_m.exists() && !em_k.exists() && !em_t.exists());

        let _ = std::fs::remove_dir_all(&cli_tmp);
        return Ok(());
    }

    let seed32 = [0x42u8; srx_sandbox_sys::pqc::PQC_MLDSA65_KEYGEN_SEED_BYTES];
    let rand32 = [0x77u8; srx_sandbox_sys::pqc::PQC_MLDSA65_SIGN_RAND_BYTES];
    let (mldsa_vk, mldsa_sk) = srx_sandbox_sys::pqc::mldsa65_keypair(&seed32)
        .map_err(|e| format!("mldsa65_keypair: {e}"))?;

    let (mut manifest, mut key, root, ed_sk) = fixture("nonce-live-pqc-1");
    key.mldsa65_vk = mldsa_vk;
    let _ = sign_hybrid_manifest_live(&mut manifest, &ed_sk, &mldsa_sk, &rand32)?;

    verify_hybrid_release_manifest(
        &manifest,
        &key,
        "0.0.1",
        500,
        &root,
        2,
        false,
        &ArchiveMlDsa65Verifier,
        None,
        &mut replay,
    )
    .map_err(|e| format!("live hybrid manifest verification failed: {e}"))?;

    // Replay with identical nonce must fail closed.
    let replay_res = verify_hybrid_release_manifest(
        &manifest,
        &key,
        "0.0.1",
        500,
        &root,
        2,
        false,
        &ArchiveMlDsa65Verifier,
        None,
        &mut replay,
    );
    assert!(replay_res.is_err());

    // Fresh nonce: 1-bit ML-DSA-65 signature tamper must fail closed.
    manifest.nonce = "nonce-live-pqc-2".to_owned();
    let (ed_sig, mldsa_sig) = sign_hybrid_manifest_live(&mut manifest, &ed_sk, &mldsa_sk, &rand32)?;
    let mut bad_mldsa = mldsa_sig.clone();
    bad_mldsa[0] ^= 0x01;
    manifest.mldsa65_sig_b64 = encode_base64(&bad_mldsa);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &ArchiveMlDsa65Verifier,
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Restore ML-DSA-65 signature, flip 1 bit in Ed25519 signature -> fail closed.
    manifest.mldsa65_sig_b64 = encode_base64(&mldsa_sig);
    let mut bad_ed = ed_sig;
    bad_ed[0] ^= 0x01;
    manifest.ed25519_sig_b64 = encode_base64(&bad_ed);
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &ArchiveMlDsa65Verifier,
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Restore Ed25519 signature, downgrade min_envelope_version to 1 -> G17.5 fail closed.
    manifest.min_envelope_version = 1;
    let _ = sign_hybrid_manifest_live(&mut manifest, &ed_sk, &mldsa_sk, &rand32)?;
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &ArchiveMlDsa65Verifier,
            None,
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Restore min_envelope_version = 2 and attach forged detached SLH-DSA signature -> fail closed.
    manifest.min_envelope_version = 2;
    manifest.nonce = "nonce-live-pqc-3".to_owned();
    let _ = sign_hybrid_manifest_live(&mut manifest, &ed_sk, &mldsa_sk, &rand32)?;
    key.slh_dsa_vk = Some(vec![
        0xA5u8;
        srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_PK_BYTES
    ]);
    manifest.slh_dsa = Some(DetachedSlhDsaSig {
        parameter_set: "SLH-DSA-SHAKE-192s".to_owned(),
        vk_b64: encode_base64(&[0xA5u8; srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_PK_BYTES]),
        sig_b64: encode_base64(&[0x5Au8; srx_sandbox_sys::pqc::PQC_SLHDSA_SHAKE_192S_SIG_BYTES]),
    });
    let slh_verifier = ArchiveSlhDsaShake192sVerifier::new(b"srx.firmware".to_vec());
    assert!(matches!(
        verify_hybrid_release_manifest(
            &manifest,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            true,
            &ArchiveMlDsa65Verifier,
            Some(&slh_verifier),
            &mut replay,
        ),
        Err(SupplyChainError::SignatureInvalid(_))
    ));

    // Real OpenSSL 4.1.1 FIPS 205 SLH-DSA-SHAKE-192s oracle verifies cleanly and rejects tamper.
    let (slh_pk, slh_sig) = load_slhdsa_fips205_oracle()?;
    assert!(slh_verifier.verify_slh_dsa(&slh_pk, b"shulni-fips205-release-manifest", &slh_sig));
    let mut bad_slh_sig = slh_sig;
    bad_slh_sig[0] ^= 0x01;
    assert!(!slh_verifier.verify_slh_dsa(
        &slh_pk,
        b"shulni-fips205-release-manifest",
        &bad_slh_sig
    ));

    // CLI live verification via `srx-verify pqc --manifest-json`.
    let (mut cli_manifest, mut cli_key, cli_root, cli_ed_sk) = fixture("nonce-live-cli-1");
    cli_key.mldsa65_vk = key.mldsa65_vk.clone();
    let (_, cli_mldsa_sig) =
        sign_hybrid_manifest_live(&mut cli_manifest, &cli_ed_sk, &mldsa_sk, &rand32)?;
    std::fs::write(
        &signer_path,
        serde_json::to_vec(&cli_key).map_err(|e| format!("ser cli key: {e}"))?,
    )
    .map_err(|e| format!("write cli key: {e}"))?;
    std::fs::write(
        &trust_path,
        serde_json::to_vec(&cli_root).map_err(|e| format!("ser cli root: {e}"))?,
    )
    .map_err(|e| format!("write cli root: {e}"))?;
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&cli_manifest).map_err(|e| format!("ser cli manifest: {e}"))?,
    )
    .map_err(|e| format!("write cli manifest: {e}"))?;

    let ok_out = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
            "--json",
        ])
        .output()
        .map_err(|e| format!("spawn live pqc manifest cli: {e}"))?;
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).map_err(|e| format!("parse cli json: {e}"))?;
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["release_version"], "0.0.1");
    assert_eq!(parsed["key_id"], "rel-k1");
    assert_eq!(parsed["min_envelope_version"], 2);
    assert_eq!(parsed["slh_dsa_verified"], false);

    // Missing required detached SLH-DSA slot must fail closed.
    let req_slh_out = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
            "--require-slh-dsa",
        ])
        .output()
        .map_err(|e| format!("spawn require-slh cli: {e}"))?;
    assert!(!req_slh_out.status.success());

    // Tampered ML-DSA-65 signature must fail closed via CLI.
    let mut bad_cli_mldsa = cli_mldsa_sig;
    bad_cli_mldsa[0] ^= 0x01;
    let mut tampered = cli_manifest.clone();
    tampered.mldsa65_sig_b64 = encode_base64(&bad_cli_mldsa);
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&tampered).map_err(|e| format!("ser tampered: {e}"))?,
    )
    .map_err(|e| format!("write tampered: {e}"))?;
    let tamper_out = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
        ])
        .output()
        .map_err(|e| format!("spawn tampered cli: {e}"))?;
    assert!(!tamper_out.status.success());

    // Downgraded min_envelope_version = 1 (re-signed) must fail closed via CLI.
    let mut downgraded = cli_manifest;
    downgraded.min_envelope_version = 1;
    let _ = sign_hybrid_manifest_live(&mut downgraded, &cli_ed_sk, &mldsa_sk, &rand32)?;
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&downgraded).map_err(|e| format!("ser downgraded: {e}"))?,
    )
    .map_err(|e| format!("write downgraded: {e}"))?;
    let down_out = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
        ])
        .output()
        .map_err(|e| format!("spawn downgraded cli: {e}"))?;
    assert!(!down_out.status.success());

    // Persistent cross-process replay store via `--replay-db`.
    let replay_db = cli_tmp.join("replay.db");
    let (mut rp_manifest, mut rp_key, rp_root, rp_ed_sk) = fixture("nonce-live-replay-cli-1");
    rp_key.mldsa65_vk = key.mldsa65_vk;
    let (_, rp_mldsa_sig) =
        sign_hybrid_manifest_live(&mut rp_manifest, &rp_ed_sk, &mldsa_sk, &rand32)?;
    std::fs::write(
        &signer_path,
        serde_json::to_vec(&rp_key).map_err(|e| format!("ser rp key: {e}"))?,
    )
    .map_err(|e| format!("write rp key: {e}"))?;
    std::fs::write(
        &trust_path,
        serde_json::to_vec(&rp_root).map_err(|e| format!("ser rp root: {e}"))?,
    )
    .map_err(|e| format!("write rp root: {e}"))?;

    // Tampered manifest with --replay-db must fail and NOT poison the nonce.
    let mut rp_bad_mldsa = rp_mldsa_sig;
    rp_bad_mldsa[0] ^= 0x01;
    let mut rp_tampered = rp_manifest.clone();
    rp_tampered.mldsa65_sig_b64 = encode_base64(&rp_bad_mldsa);
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&rp_tampered).map_err(|e| format!("ser rp tampered: {e}"))?,
    )
    .map_err(|e| format!("write rp tampered: {e}"))?;
    let rp_fail_first = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .arg("--replay-db")
        .arg(&replay_db)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
        ])
        .output()
        .map_err(|e| format!("spawn rp tampered cli: {e}"))?;
    assert!(!rp_fail_first.status.success());

    // Valid manifest succeeds and persists its nonce.
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&rp_manifest).map_err(|e| format!("ser rp valid: {e}"))?,
    )
    .map_err(|e| format!("write rp valid: {e}"))?;
    let rp_ok = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .arg("--replay-db")
        .arg(&replay_db)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
            "--json",
        ])
        .output()
        .map_err(|e| format!("spawn rp valid cli: {e}"))?;
    assert!(
        rp_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rp_ok.stderr)
    );
    let rp_parsed: serde_json::Value =
        serde_json::from_slice(&rp_ok.stdout).map_err(|e| format!("parse rp ok json: {e}"))?;
    assert_eq!(rp_parsed["ok"], true);

    // Re-running the exact same manifest in a new process must fail with replay detection.
    let rp_replay = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&manifest_path)
        .arg("--signer-key-json")
        .arg(&signer_path)
        .arg("--trust-root-json")
        .arg(&trust_path)
        .arg("--replay-db")
        .arg(&replay_db)
        .args([
            "--release-version",
            "0.0.1",
            "--min-trust-root-version",
            "2",
            "--eval-now-ns",
            "500",
        ])
        .output()
        .map_err(|e| format!("spawn rp replay cli: {e}"))?;
    assert!(!rp_replay.status.success());
    let rp_stderr = String::from_utf8_lossy(&rp_replay.stderr).to_lowercase();
    assert!(
        rp_stderr.contains("replay"),
        "expected replay error in stderr, got: {rp_stderr}"
    );

    let self_out = std::process::Command::new(bin)
        .arg("--self-test")
        .output()
        .map_err(|e| format!("spawn live self-test: {e}"))?;
    assert!(
        self_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&self_out.stderr)
    );
    let self_stdout = String::from_utf8_lossy(&self_out.stdout);
    assert!(self_stdout.contains("pqc_manifest=pass"));
    assert!(self_stdout.contains("pqc_archive=live"));

    // Live `srx-verify pqc --emit-manifest` -> verify -> replay-reject -> env-var -> SHA mismatch.
    let emit_dir = cli_tmp.join("emit_live");
    std::fs::create_dir_all(emit_dir.join("bin")).map_err(|e| format!("mkdir emit bin: {e}"))?;
    std::fs::create_dir_all(emit_dir.join("share"))
        .map_err(|e| format!("mkdir emit share: {e}"))?;
    let bin_bytes = b"sharbh-binary-payload";
    let note_bytes = b"release-notes-payload";
    std::fs::write(emit_dir.join("bin/srx"), bin_bytes)
        .map_err(|e| format!("write emit bin: {e}"))?;
    std::fs::write(emit_dir.join("share/notes.txt"), note_bytes)
        .map_err(|e| format!("write emit note: {e}"))?;
    let sha_hex = |data: &[u8]| -> String {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(data);
        let mut s = String::with_capacity(64);
        for b in d {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    let sums_path = emit_dir.join("SHA256SUMS");
    let sums_text = format!(
        "{}  bin/srx\n{}  share/notes.txt\n",
        sha_hex(bin_bytes),
        sha_hex(note_bytes)
    );
    std::fs::write(&sums_path, sums_text).map_err(|e| format!("write sums: {e}"))?;
    let em_m = emit_dir.join("manifest.json");
    let em_k = emit_dir.join("signer_key.json");
    let em_t = emit_dir.join("trust_root.json");
    let emit_out = std::process::Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&emit_dir)
        .arg("--sha256sums")
        .arg(&sums_path)
        .arg("--out-manifest")
        .arg(&em_m)
        .arg("--out-signer-key")
        .arg(&em_k)
        .arg("--out-trust-root")
        .arg(&em_t)
        .args(["--ephemeral-test-key", "--eval-now-ns", "500", "--json"])
        .output()
        .map_err(|e| format!("spawn live emit-manifest: {e}"))?;
    assert!(
        emit_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&emit_out.stderr)
    );
    let emit_json: serde_json::Value =
        serde_json::from_slice(&emit_out.stdout).map_err(|e| format!("parse emit json: {e}"))?;
    assert_eq!(emit_json["ok"], true);
    assert_eq!(emit_json["artifacts"], 2);

    let emit_replay_db = emit_dir.join("emit_replay.db");
    let verify_em_ok = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&em_m)
        .arg("--signer-key-json")
        .arg(&em_k)
        .arg("--trust-root-json")
        .arg(&em_t)
        .arg("--replay-db")
        .arg(&emit_replay_db)
        .args([
            "--release-version",
            "0.0.1",
            "--eval-now-ns",
            "500",
            "--json",
        ])
        .output()
        .map_err(|e| format!("spawn verify emitted manifest: {e}"))?;
    assert!(
        verify_em_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_em_ok.stderr)
    );
    let verify_em_json: serde_json::Value = serde_json::from_slice(&verify_em_ok.stdout)
        .map_err(|e| format!("parse verify emit json: {e}"))?;
    assert_eq!(verify_em_json["ok"], true);

    let verify_em_replay = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&em_m)
        .arg("--signer-key-json")
        .arg(&em_k)
        .arg("--trust-root-json")
        .arg(&em_t)
        .arg("--replay-db")
        .arg(&emit_replay_db)
        .args(["--release-version", "0.0.1", "--eval-now-ns", "500"])
        .output()
        .map_err(|e| format!("spawn replay emitted manifest: {e}"))?;
    assert!(!verify_em_replay.status.success());

    // Env-var signing mode roundtrip.
    let env_m = emit_dir.join("env_manifest.json");
    let env_k = emit_dir.join("env_signer_key.json");
    let env_t = emit_dir.join("env_trust_root.json");
    let env_emit = std::process::Command::new(bin)
        .env("SRX_TEST_ED_SEED", "11".repeat(32))
        .env("SRX_TEST_MLDSA_SEED", "22".repeat(32))
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&emit_dir)
        .arg("--sha256sums")
        .arg(&sums_path)
        .arg("--out-manifest")
        .arg(&env_m)
        .arg("--out-signer-key")
        .arg(&env_k)
        .arg("--out-trust-root")
        .arg(&env_t)
        .args([
            "--ed25519-seed-env",
            "SRX_TEST_ED_SEED",
            "--mldsa65-seed-env",
            "SRX_TEST_MLDSA_SEED",
            "--eval-now-ns",
            "600",
            "--json",
        ])
        .output()
        .map_err(|e| format!("spawn env emit-manifest: {e}"))?;
    assert!(
        env_emit.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&env_emit.stderr)
    );
    let env_verify = std::process::Command::new(bin)
        .args(["pqc", "--manifest-json"])
        .arg(&env_m)
        .arg("--signer-key-json")
        .arg(&env_k)
        .arg("--trust-root-json")
        .arg(&env_t)
        .args(["--release-version", "0.0.1", "--eval-now-ns", "600"])
        .output()
        .map_err(|e| format!("spawn env verify emitted manifest: {e}"))?;
    assert!(
        env_verify.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&env_verify.stderr)
    );

    // Corrupt artifact must fail SHA-256 verification and emit zero files.
    std::fs::write(emit_dir.join("bin/srx"), b"tampered-binary-payload")
        .map_err(|e| format!("corrupt emit bin: {e}"))?;
    let bad_m = emit_dir.join("bad_manifest.json");
    let bad_k = emit_dir.join("bad_signer_key.json");
    let bad_t = emit_dir.join("bad_trust_root.json");
    let bad_emit = std::process::Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&emit_dir)
        .arg("--sha256sums")
        .arg(&sums_path)
        .arg("--out-manifest")
        .arg(&bad_m)
        .arg("--out-signer-key")
        .arg(&bad_k)
        .arg("--out-trust-root")
        .arg(&bad_t)
        .args(["--ephemeral-test-key", "--eval-now-ns", "700"])
        .output()
        .map_err(|e| format!("spawn corrupt emit-manifest: {e}"))?;
    assert!(!bad_emit.status.success());
    assert!(!bad_m.exists() && !bad_k.exists() && !bad_t.exists());

    let _ = std::fs::remove_dir_all(&cli_tmp);
    Ok(())
}

#[test]
fn sqlite_nonce_replay_store_persists_across_reopen_and_rejects_poisoning() -> Result<(), String> {
    use srx_verify::{SqliteNonceReplayStore, verify_hybrid_release_manifest_persistent};

    let tmp = std::env::temp_dir().join(format!("srx-verify-replay-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| format!("create tmp: {e}"))?;
    let db_path = tmp.join("nonces.db");

    let (manifest1, key, root, _) = fixture("nonce-sqlite-1");
    let (manifest2, _, _, _) = fixture("nonce-sqlite-2");

    {
        let mut store =
            SqliteNonceReplayStore::open(&db_path).map_err(|e| format!("open db: {e}"))?;
        assert!(matches!(
            verify_hybrid_release_manifest_persistent(
                &manifest1,
                &key,
                "0.0.1",
                500,
                &root,
                2,
                false,
                &StubMlDsa(false),
                None,
                &mut store,
            ),
            Err(SupplyChainError::SignatureInvalid(_))
        ));
        assert_eq!(store.count().map_err(|e| format!("count 0: {e}"))?, 0);

        verify_hybrid_release_manifest_persistent(
            &manifest1,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut store,
        )
        .map_err(|e| format!("first valid failed: {e}"))?;
        assert_eq!(store.count().map_err(|e| format!("count 1: {e}"))?, 1);
    }

    let mut reopened =
        SqliteNonceReplayStore::open(&db_path).map_err(|e| format!("reopen db: {e}"))?;
    assert!(matches!(
        verify_hybrid_release_manifest_persistent(
            &manifest1,
            &key,
            "0.0.1",
            500,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut reopened,
        ),
        Err(SupplyChainError::ReplayDetected(_))
    ));
    assert_eq!(
        reopened.count().map_err(|e| format!("count reopen: {e}"))?,
        1
    );

    verify_hybrid_release_manifest_persistent(
        &manifest2,
        &key,
        "0.0.1",
        500,
        &root,
        2,
        false,
        &StubMlDsa(true),
        None,
        &mut reopened,
    )
    .map_err(|e| format!("second valid failed: {e}"))?;
    assert_eq!(reopened.count().map_err(|e| format!("count 2: {e}"))?, 2);

    #[cfg(unix)]
    {
        let dummy = tmp.join("dummy.db");
        let link = tmp.join("link.db");
        std::fs::write(&dummy, b"").map_err(|e| format!("write dummy: {e}"))?;
        std::os::unix::fs::symlink(&dummy, &link).map_err(|e| format!("symlink: {e}"))?;
        assert!(SqliteNonceReplayStore::open(&link).is_err());
    }

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn pqc_hardening_rejects_unpinned_slh_bidi_noncanonical_paths_and_rollback() {
    use srx_verify::verify_trust_root;

    let (base, key, root, _) = fixture("nonce-harden-all");
    let mut replay = NonceReplayStore::new(16);

    // TrustRoot version 0 and negative timestamps rejected.
    let mut root_v0 = root.clone();
    root_v0.version = 0;
    assert!(matches!(
        verify_trust_root(&root_v0, 0, 500, &["rel-k1".to_owned()]),
        Err(SupplyChainError::RollbackDetected { seen: 1, got: 0 })
    ));
    assert!(matches!(
        verify_trust_root(&root, 1, -1, &["rel-k1".to_owned()]),
        Err(SupplyChainError::ExpiredTrustRoot(_))
    ));
    let mut root_neg = root.clone();
    root_neg.not_before_ns = -10;
    assert!(matches!(
        verify_trust_root(&root_neg, 1, 500, &["rel-k1".to_owned()]),
        Err(SupplyChainError::ExpiredTrustRoot(_))
    ));

    // verify_hybrid_release_manifest rejects min_trust_root_version == 0 and negative eval_now_ns.
    assert!(matches!(
        verify_hybrid_release_manifest(
            &base,
            &key,
            "0.0.1",
            500,
            &root,
            0,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::RollbackDetected { seen: 1, got: 0 })
    ));
    assert!(matches!(
        verify_hybrid_release_manifest(
            &base,
            &key,
            "0.0.1",
            -1,
            &root,
            2,
            false,
            &StubMlDsa(true),
            None,
            &mut replay,
        ),
        Err(SupplyChainError::ExpiredTrustRoot(_))
    ));

    // Non-canonical artifact paths rejected.
    for bad_path in ["a//b", "./bin/srx", "bin\\srx", "bin/srx/"] {
        let mut m = base.clone();
        m.artifacts[0].rel_path = bad_path.to_owned();
        assert!(
            matches!(
                canonical_manifest_signing_bytes(&m),
                Err(SupplyChainError::SignatureInvalid(_))
            ),
            "expected rejection for path '{bad_path}'"
        );
    }

    // BiDi / Trojan-Source invisible Unicode rejected across manifest fields.
    let mut bad_ver = base.clone();
    bad_ver.release_version = "0.0.\u{202E}1".to_owned();
    assert!(canonical_manifest_signing_bytes(&bad_ver).is_err());

    let mut bad_key_id = base.clone();
    bad_key_id.key_id = "rel\u{200B}k1".to_owned();
    assert!(canonical_manifest_signing_bytes(&bad_key_id).is_err());

    let mut bad_rel = base.clone();
    bad_rel.artifacts[0].rel_path = "bin/sr\u{202E}x".to_owned();
    assert!(canonical_manifest_signing_bytes(&bad_rel).is_err());

    // Whitespace in release_version and nonce rejected.
    let mut ws_ver = base.clone();
    ws_ver.release_version = "0.0.1 beta".to_owned();
    assert!(canonical_manifest_signing_bytes(&ws_ver).is_err());

    let mut ws_nonce = base.clone();
    ws_nonce.nonce = "nonce with space".to_owned();
    assert!(canonical_manifest_signing_bytes(&ws_nonce).is_err());

    // Negative recorded_ns and BiDi target_arch rejected in G17.2 / G17.4 evaluators.
    let ct_neg = PqcConstantTimeSample {
        change_id: ChangeId([1u8; 16]),
        tree_oid: sample_oid(1),
        tree_sha384: Sha384Digest([3u8; 48]),
        eval_utc: "2026-12-21T08:05:00Z".to_owned(),
        duration_ms: 100,
        target_arch: "aarch64".to_owned(),
        ctgrind_secret_branches: 0,
        binsec_secret_branches: 0,
        dudect_traces: 1_000_000,
        dudect_abs_t_milli: 1_000,
        dwt_cyccnt_parity_ok: true,
        recorded_ns: -1,
    };
    assert!(evaluate_pqc_constant_time(&ct_neg).is_err());
    let mut ct_bidi = ct_neg;
    ct_bidi.recorded_ns = 1;
    ct_bidi.target_arch = "arm\u{202E}64".to_owned();
    assert!(evaluate_pqc_constant_time(&ct_bidi).is_err());

    let rp_neg = Rp2350BudgetSample {
        change_id: ChangeId([2u8; 16]),
        tree_oid: sample_oid(2),
        tree_sha384: Sha384Digest([4u8; 48]),
        eval_utc: "2026-12-21T08:06:00Z".to_owned(),
        duration_ms: 90,
        isa: Rp2350Isa::CortexM33Thumb2,
        role: Rp2350PqcRole::FullSigner,
        crypto_arena_sram_bytes: 16 * 1024,
        flash_bytes: 32 * 1024,
        slh_dsa_sign_symbol_count: 0,
        trng_fault_fail_closed: true,
        soak_secs: 3_600,
        isolation_locks_active: true,
        rv32imac_ct_kernel_verified: false,
        latency_ms: 10,
        energy_mj: 2,
        recorded_ns: -5,
    };
    assert!(evaluate_rp2350_pqc_budget(&rp_neg).is_err());

    // CLI rejects --min-trust-root-version 0, --eval-now-ns -1, and BiDi --slh-ctx.
    let bin = env!("CARGO_BIN_EXE_srx-verify");
    let tmp = std::env::temp_dir().join(format!("srx-verify-pqc-harden-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(std::fs::create_dir_all(&tmp).is_ok());
    let mf = tmp.join("m.json");
    let kf = tmp.join("k.json");
    let tf = tmp.join("t.json");
    assert!(std::fs::write(&mf, serde_json::to_vec(&base).unwrap_or_default()).is_ok());
    assert!(std::fs::write(&kf, serde_json::to_vec(&key).unwrap_or_default()).is_ok());
    assert!(std::fs::write(&tf, serde_json::to_vec(&root).unwrap_or_default()).is_ok());

    for extra in [
        vec!["--min-trust-root-version", "0"],
        vec!["--eval-now-ns", "-1"],
        vec!["--slh-ctx", "bad\u{202E}ctx"],
    ] {
        let out = std::process::Command::new(bin)
            .args(["pqc", "--manifest-json"])
            .arg(&mf)
            .arg("--signer-key-json")
            .arg(&kf)
            .arg("--trust-root-json")
            .arg(&tf)
            .args(["--release-version", "0.0.1"])
            .args(&extra)
            .output()
            .unwrap_or_else(|e| panic!("spawn srx-verify: {e}"));
        assert!(
            !out.status.success(),
            "expected CLI rejection for {:?}",
            extra
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn sqlite_nonce_replay_store_rejects_bad_paths_symlink_parent_journal_and_uses_full_sync()
-> Result<(), String> {
    use srx_verify::SqliteNonceReplayStore;
    use std::path::Path;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "srx-verify-replay-hardening-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| format!("mkdir tmp: {e}"))?;

    for bad in [
        Path::new(""),
        Path::new("../replay.db"),
        Path::new("bad\0replay.db"),
        Path::new("bad\nreplay.db"),
        Path::new("bad\u{202e}replay.db"),
    ] {
        assert!(
            SqliteNonceReplayStore::open(bad).is_err(),
            "expected open to reject bad path '{}'",
            bad.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let real_dir = tmp.join("real");
        std::fs::create_dir_all(&real_dir).map_err(|e| format!("mkdir real: {e}"))?;
        let sym_dir = tmp.join("sym");
        symlink(&real_dir, &sym_dir).map_err(|e| format!("symlink dir: {e}"))?;
        assert!(SqliteNonceReplayStore::open(&sym_dir.join("replay.db")).is_err());
        let real_sub = real_dir.join("sub");
        std::fs::create_dir_all(&real_sub).map_err(|e| format!("mkdir real_sub: {e}"))?;
        assert!(
            SqliteNonceReplayStore::open(&sym_dir.join("sub").join("replay.db")).is_err(),
            "expected open to reject symlinked ancestor directory"
        );

        let dummy = tmp.join("dummy");
        std::fs::write(&dummy, b"").map_err(|e| format!("write dummy: {e}"))?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let case_dir = tmp.join(format!("sidecar{suffix}"));
            std::fs::create_dir_all(&case_dir).map_err(|e| format!("mkdir case: {e}"))?;
            let sidecar_link = case_dir.join(format!("replay.db{suffix}"));
            symlink(&dummy, &sidecar_link).map_err(|e| format!("symlink sidecar: {e}"))?;
            assert!(
                SqliteNonceReplayStore::open(&case_dir.join("replay.db")).is_err(),
                "expected open to reject symlinked {suffix} sidecar"
            );
        }

        let valid_db = real_dir.join("valid.db");
        {
            let mut store =
                SqliteNonceReplayStore::open(&valid_db).map_err(|e| format!("open valid: {e}"))?;
            store
                .record_once("nonce-1", "0.0.1", "key-1", 100)
                .map_err(|e| format!("record_once: {e}"))?;
            let mode = std::fs::symlink_metadata(&valid_db)
                .map_err(|e| format!("stat valid db: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600 replay db mode, got {mode:o}");
        }
        let mut reopened =
            SqliteNonceReplayStore::open(&valid_db).map_err(|e| format!("reopen valid: {e}"))?;
        assert!(matches!(
            reopened.record_once("nonce-1", "0.0.1", "key-1", 101),
            Err(SupplyChainError::ReplayDetected(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn pqc_cli_emit_manifest_validates_flags_and_fails_closed_when_unlinked() -> Result<(), String> {
    use std::process::Command;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "srx-verify-pqc-emit-flags-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(tmp.join("bin")).map_err(|e| format!("mkdir tmp: {e}"))?;
    std::fs::write(tmp.join("bin/srx"), b"hello").map_err(|e| format!("write bin: {e}"))?;
    let sums = tmp.join("SHA256SUMS");
    std::fs::write(
        &sums,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  bin/srx\n",
    )
    .map_err(|e| format!("write sums: {e}"))?;
    let em_m = tmp.join("manifest.json");
    let em_k = tmp.join("signer_key.json");
    let em_t = tmp.join("trust_root.json");
    let bin = env!("CARGO_BIN_EXE_srx-verify");

    // Missing --artifacts-dir fails closed.
    let missing_dir = Command::new(bin)
        .args(["pqc", "--emit-manifest", "--release-version", "0.0.1"])
        .output()
        .map_err(|e| format!("spawn missing dir: {e}"))?;
    assert!(!missing_dir.status.success());

    // Combining --ephemeral-test-key and --ed25519-seed-env fails closed.
    let conflict_key = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg(&em_m)
        .arg("--out-signer-key")
        .arg(&em_k)
        .arg("--out-trust-root")
        .arg(&em_t)
        .args([
            "--ephemeral-test-key",
            "--ed25519-seed-env",
            "SRX_TEST_ED_SEED",
            "--mldsa65-seed-env",
            "SRX_TEST_MLDSA_SEED",
        ])
        .output()
        .map_err(|e| format!("spawn conflict key: {e}"))?;
    assert!(!conflict_key.status.success());

    // Mixing --emit-manifest with --ct-json fails closed.
    let mix_mode = Command::new(bin)
        .args(["pqc", "--emit-manifest", "--ct-json"])
        .arg(&sums)
        .output()
        .map_err(|e| format!("spawn mix mode: {e}"))?;
    assert!(!mix_mode.status.success());

    // Identical signing env var names fail closed.
    let same_env = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg(&em_m)
        .arg("--out-signer-key")
        .arg(&em_k)
        .arg("--out-trust-root")
        .arg(&em_t)
        .args([
            "--ed25519-seed-env",
            "SAME_VAR",
            "--mldsa65-seed-env",
            "SAME_VAR",
        ])
        .output()
        .map_err(|e| format!("spawn same env: {e}"))?;
    assert!(!same_env.status.success());

    // Aliased output paths (./m.json vs m.json) fail closed.
    let aliased_m = tmp.join(".").join("manifest.json");
    let alias_out = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg(&em_m)
        .arg("--out-signer-key")
        .arg(&aliased_m)
        .arg("--out-trust-root")
        .arg(&em_t)
        .arg("--ephemeral-test-key")
        .output()
        .map_err(|e| format!("spawn alias out: {e}"))?;
    assert!(!alias_out.status.success());

    // Leading/trailing whitespace in --key-id fails closed.
    let bad_kid = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg(&em_m)
        .arg("--out-signer-key")
        .arg(&em_k)
        .arg("--out-trust-root")
        .arg(&em_t)
        .args(["--ephemeral-test-key", "--key-id", " padded-kid "])
        .output()
        .map_err(|e| format!("spawn bad kid: {e}"))?;
    assert!(!bad_kid.status.success());

    // Without pqc-archive feature, a valid invocation fails closed and writes no files.
    #[cfg(not(feature = "pqc-archive"))]
    {
        let unlinked = Command::new(bin)
            .args([
                "pqc",
                "--emit-manifest",
                "--release-version",
                "0.0.1",
                "--artifacts-dir",
            ])
            .arg(&tmp)
            .arg("--sha256sums")
            .arg(&sums)
            .arg("--out-manifest")
            .arg(&em_m)
            .arg("--out-signer-key")
            .arg(&em_k)
            .arg("--out-trust-root")
            .arg(&em_t)
            .arg("--ephemeral-test-key")
            .output()
            .map_err(|e| format!("spawn unlinked emit: {e}"))?;
        assert!(!unlinked.status.success());
        let stderr = String::from_utf8_lossy(&unlinked.stderr);
        assert!(
            stderr.contains("pqc-archive"),
            "expected pqc-archive error message, got: {stderr}"
        );
        assert!(!em_m.exists() && !em_k.exists() && !em_t.exists());
    }

    // Duplicate seed env var names, colliding normalized output paths, and Unicode Tags fail closed.
    let same_env = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg(&em_m)
        .arg("--out-signer-key")
        .arg(&em_k)
        .arg("--out-trust-root")
        .arg(&em_t)
        .args([
            "--ed25519-seed-env",
            "SRX_SAME_SEED",
            "--mldsa65-seed-env",
            "SRX_SAME_SEED",
        ])
        .output()
        .map_err(|e| format!("spawn same env: {e}"))?;
    assert!(!same_env.status.success());

    let collide_out = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg("./m.json")
        .arg("--out-signer-key")
        .arg("m.json")
        .arg("--out-trust-root")
        .arg(&em_t)
        .arg("--ephemeral-test-key")
        .output()
        .map_err(|e| format!("spawn collide out: {e}"))?;
    assert!(!collide_out.status.success());

    let tag_out = Command::new(bin)
        .args([
            "pqc",
            "--emit-manifest",
            "--release-version",
            "0.0.1",
            "--artifacts-dir",
        ])
        .arg(&tmp)
        .arg("--sha256sums")
        .arg(&sums)
        .arg("--out-manifest")
        .arg(tmp.join("m\u{E0041}.json"))
        .arg("--out-signer-key")
        .arg(&em_k)
        .arg("--out-trust-root")
        .arg(&em_t)
        .arg("--ephemeral-test-key")
        .output()
        .map_err(|e| format!("spawn tag out: {e}"))?;
    assert!(!tag_out.status.success());

    // Duplicate artifact names in SHA256SUMS are rejected by attest --emit-release.
    let dup_sums = tmp.join("DUP_SHA256SUMS");
    let fake_hex = "ab".repeat(32);
    std::fs::write(
        &dup_sums,
        format!("{fake_hex}  a.tar.gz\n{fake_hex}  a.tar.gz\n"),
    )
    .map_err(|e| format!("write dup_sums: {e}"))?;
    let sbom = tmp.join("sbom.json");
    std::fs::write(&sbom, b"{}").map_err(|e| format!("write sbom: {e}"))?;
    let dup_attest = Command::new(bin)
        .args(["attest", "--emit-release", "--version", "0.0.1", "--sbom"])
        .arg(&sbom)
        .arg("--sha256sums")
        .arg(&dup_sums)
        .arg("--out")
        .arg(tmp.join("bundle.json"))
        .arg("--ephemeral-test-key")
        .output()
        .map_err(|e| format!("spawn dup attest: {e}"))?;
    assert!(!dup_attest.status.success());
    let dup_stderr = String::from_utf8_lossy(&dup_attest.stderr);
    assert!(
        dup_stderr.contains("duplicate SHA256SUMS"),
        "expected duplicate SHA256SUMS error, got: {dup_stderr}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
