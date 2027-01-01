#![forbid(unsafe_code)]

use srx_kernel::collab::compute_bep52_merkle_root;
use srx_kernel::{AuditCategory, AuditLedger, BlobConfig, BreakerConfig};
use srx_policy::CedarPolicyEngine;
use srx_proto::{
    BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobAuditCounters, BlobDigestSet, BlobError,
    BlobExplainRequest, BlobExportRequest, BlobFetchRequest, BlobHints, BlobImportRequest,
    BlobPointerManifest, BlobSeedRequest, BlobStageState, BlobStatusRequest, BlobStopRequest,
    BlobSwarmSummary, BlobWorkerMode, EXT_TAG_TRACE_CTX, EgressTier, ExtTlvEntry,
    MIN_BLOB_PIECE_LENGTH, StagedBlobFile, StagedBlobReport, WORKER_ID_BLOB_BT_BYTES,
    WORKER_ID_BLOB_IROH_BYTES, encode_ext_tlv,
};
use srx_sandbox_sys::{JailPlan, spawn_confined_process};
use srx_store::AuditStore;
use srxd::blob::{
    BlobRuntime, build_worker_jail_plan, estimate_model_mib, resolve_blob_worker_bin,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "srxd-blob-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn spawn_sleeper(worktree_root: &Path) -> srx_sandbox_sys::ChildProcessHandle {
    let plan = JailPlan {
        worktree_root: worktree_root.to_string_lossy().into_owned(),
        read_only_mounts: Vec::new(),
        writable_dirs: Vec::new(),
        command: vec!["/bin/sleep".to_owned(), "30".to_owned()],
        clean_env: BTreeMap::new(),
        deny_network: true,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: false,
        use_seatbelt_if_available: false,
        inherit_handles: Vec::new(),
        allow_debugger: false,
    };
    match spawn_confined_process(&plan) {
        Ok(h) => h,
        Err(e) => panic!("spawn sleeper: {e}"),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn promote_staged_blob_reaps_worker_verifies_cas_persists_audit_and_rejects_tamper() {
    let dir = unique_temp_dir("promote");
    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };
    let staging_dir = runtime.staging_root().join("slot-1");
    assert!(fs::create_dir_all(&staging_dir).is_ok());

    let payload = b"sharbh-phase4-verified-blob-bytes";
    let slot_path = staging_dir.join("0.part");
    assert!(fs::write(&slot_path, payload).is_ok());

    let b3 = blake3::hash(payload).to_hex().to_string();
    let merkle = hex_lower(&compute_bep52_merkle_root(
        payload,
        MIN_BLOB_PIECE_LENGTH as usize,
    ));
    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "eval-blob".to_owned(),
        private: true,
        total_bytes: payload.len() as u64,
        piece_length: MIN_BLOB_PIECE_LENGTH,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: merkle,
            iroh_blake3: b3.clone(),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let report = StagedBlobReport {
        transfer_id: [7u8; 16],
        manifest: manifest.clone(),
        staging_dir: staging_dir.to_string_lossy().into_owned(),
        files: vec![StagedBlobFile {
            file_idx: 0,
            rel_path: "eval/data.bin".to_owned(),
            byte_len: payload.len() as u64,
            staging_slot: slot_path.to_string_lossy().into_owned(),
        }],
        audit: BlobAuditCounters {
            dht_packets_sent: 0,
            pex_peers_exchanged: 0,
            lsd_packets_sent: 0,
            ssrf_tracker_blocks: 1,
            byzantine_pieces_dropped: 0,
            egress_enforcement: "seatbelt".to_owned(),
            tracker_hosts_sanitized: vec![
                "https://tracker.example/announce?token=secret-value".to_owned(),
            ],
        },
    };

    let audit = match AuditStore::open_in_memory(BreakerConfig::default()) {
        Ok(a) => a,
        Err(e) => panic!("open audit: {e}"),
    };
    let mut worker = spawn_sleeper(&dir);
    let promoted = match runtime.promote_staged_blob(Some(&mut worker), &report, &audit, 1_000) {
        Ok(p) => p,
        Err(e) => panic!("promote_staged_blob failed: {e:?}"),
    };
    // Worker must have been reaped before promotion returned.
    assert!(matches!(worker.try_wait(), Ok(Some(_))));
    assert_eq!(promoted.len(), 1);
    assert_eq!(promoted[0], runtime.blobs_dir().join("blake3").join(&b3));
    assert!(!slot_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&promoted[0])
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }

    let events = match audit.recent_events(10, Some(AuditCategory::BlobTransfer)) {
        Ok(e) => e,
        Err(e) => panic!("recent_events: {e}"),
    };
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, AuditCategory::BlobTransfer);
    assert!(!events[0].payload_jcs.contains("secret-value"));
    assert_eq!(audit.verify_chain(1, None), Ok(1));

    // Tampered staging file must be rejected with PointerEquivocation and unlinked.
    let bad_slot = staging_dir.join("bad.part");
    assert!(fs::write(&bad_slot, b"tampered-bytes-of-different-hash!!").is_ok());
    let mut bad_report = report;
    bad_report.files[0].staging_slot = bad_slot.to_string_lossy().into_owned();
    bad_report.files[0].byte_len = b"tampered-bytes-of-different-hash!!".len() as u64;
    let res = runtime.promote_staged_blob(None, &bad_report, &audit, 2_000);
    assert!(matches!(res, Err(BlobError::PointerEquivocation)));
    assert!(!bad_slot.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preflight_fetch_checks_enabled_quotas_and_model_fit() {
    let dir = unique_temp_dir("preflight");
    let disabled_cfg = BlobConfig {
        enabled: false,
        ..BlobConfig::default()
    };
    let disabled = match BlobRuntime::open(dir.clone(), disabled_cfg) {
        Ok(r) => r,
        Err(e) => panic!("open disabled runtime: {e}"),
    };
    assert!(matches!(
        disabled.preflight_fetch(1024, false, None, None),
        Err(BlobError::PolicyDenied(_))
    ));
    drop(disabled);

    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };
    assert!(runtime.preflight_fetch(1024, false, None, None).is_ok());

    let over_16_gib = 17u64 * 1_073_741_824;
    assert!(matches!(
        runtime.preflight_fetch(over_16_gib, true, Some(16), Some(64 * 1_073_741_824)),
        Err(BlobError::QuotaExceeded { .. })
    ));

    // Fits in 16 GiB weight quota but exceeds 4 GiB host RAM using estimate_model_mib.
    let four_gib_gguf = 4u64 * 1_073_741_824;
    assert!(estimate_model_mib(four_gib_gguf, 8_192) > 4 * 1024);
    assert!(matches!(
        runtime.preflight_fetch(four_gib_gguf, true, Some(16), Some(4 * 1_073_741_824)),
        Err(BlobError::QuotaExceeded { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn egress_tightening_terminates_active_workers_and_clears_fetches() {
    let dir = unique_temp_dir("egress");
    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };
    let probe = spawn_sleeper(&dir);
    #[cfg(unix)]
    let pid = probe.pid;
    assert!(runtime.register_worker(probe).is_ok());

    let summary = BlobSwarmSummary {
        name: "public-ds".to_owned(),
        root_digest: "aa".repeat(32),
        mode: BlobWorkerMode::BtPublic,
        state: BlobStageState::Staging,
        bytes_done: 100,
        total_bytes: 200,
        peers: 2,
    };
    assert_eq!(runtime.begin_fetch_dedup(summary.clone()), Ok(true));
    assert_eq!(runtime.begin_fetch_dedup(summary), Ok(false));

    // Relaxing or unchanged tier must not kill active workers.
    assert_eq!(
        runtime.on_egress_tier_tightened(EgressTier::LanVpnMesh, EgressTier::InternetRelay),
        0
    );
    // Tightening kills registered worker and clears active fetches.
    assert_eq!(
        runtime.on_egress_tier_tightened(EgressTier::InternetRelay, EgressTier::AirgapLocal),
        1
    );
    assert!(
        runtime
            .status(&BlobStatusRequest::default())
            .active
            .is_empty()
    );

    // Confirm OS process exited promptly.
    #[cfg(unix)]
    {
        let alive = std::process::Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "worker pid {pid} should be terminated");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn crash_quarantine_is_independent_per_worker_id() {
    let dir = unique_temp_dir("quarantine");
    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };
    let base_ns = 100 * 1_000_000_000i64;
    for i in 0..4 {
        assert_eq!(
            runtime.record_worker_crash(WORKER_ID_BLOB_BT_BYTES, base_ns + i * 1_000),
            Ok(false)
        );
    }
    assert_eq!(
        runtime.record_worker_crash(WORKER_ID_BLOB_BT_BYTES, base_ns + 5_000),
        Ok(true)
    );
    assert!(runtime.is_quarantined(WORKER_ID_BLOB_BT_BYTES, base_ns + 10_000));
    assert!(!runtime.is_quarantined(WORKER_ID_BLOB_IROH_BYTES, base_ns + 10_000));
    // After 60 seconds, quarantine window expires.
    assert!(!runtime.is_quarantined(WORKER_ID_BLOB_BT_BYTES, base_ns + 70 * 1_000_000_000));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn gc_dedup_stop_import_export_and_explain_round_trip() {
    let dir = unique_temp_dir("roundtrip");
    let orphan_dir = dir.join("blobs").join(".staging").join("stale-run");
    assert!(fs::create_dir_all(&orphan_dir).is_ok());
    assert!(fs::write(orphan_dir.join("0.part"), b"stale").is_ok());

    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };
    // BlobRuntime::open already cleaned up stale-run.
    assert!(!orphan_dir.exists());

    let summary = BlobSwarmSummary {
        name: "ds".to_owned(),
        root_digest: "bb".repeat(32),
        mode: BlobWorkerMode::IrohPrivate,
        state: BlobStageState::Staging,
        bytes_done: 10,
        total_bytes: 20,
        peers: 1,
    };
    assert_eq!(runtime.begin_fetch_dedup(summary.clone()), Ok(true));
    assert_eq!(
        runtime.status(&BlobStatusRequest::default()).active.len(),
        1
    );
    runtime.stop(&BlobStopRequest {
        id: "ds".to_owned(),
    });
    assert!(
        runtime
            .status(&BlobStatusRequest::default())
            .active
            .is_empty()
    );
    assert_eq!(runtime.begin_fetch_dedup(summary), Ok(true));
    runtime.finish_fetch(&"bb".repeat(32));
    assert!(
        runtime
            .status(&BlobStatusRequest::default())
            .active
            .is_empty()
    );

    // Import -> deterministic BEP 52 .torrent export round-trip.
    let src = dir.join("weights.bin");
    assert!(fs::write(&src, b"deterministic-bep52-payload").is_ok());
    let manifest = match runtime.import_local_artifact(&BlobImportRequest {
        source_path: src.to_string_lossy().into_owned(),
        name: "weights.bin".to_owned(),
        private: true,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import_local_artifact: {e}"),
    };
    let out1 = dir.join("out1.torrent");
    let out2 = dir.join("out2.torrent");
    let exp1 = runtime.export_torrent(&BlobExportRequest {
        name: manifest.digests.btmh_sha256.clone(),
        out_path: out1.to_string_lossy().into_owned(),
        public: false,
    });
    let exp2 = runtime.export_torrent(&BlobExportRequest {
        name: manifest.digests.btmh_sha256.clone(),
        out_path: out2.to_string_lossy().into_owned(),
        public: false,
    });
    assert!(exp1.is_ok() && exp2.is_ok());
    assert_eq!(fs::read(&out1).ok(), fs::read(&out2).ok());

    // Explain enforces AirgapLocal forbid and strips tr= hints.
    let policy = match CedarPolicyEngine::new([0u8; 32]) {
        Ok(p) => p,
        Err(e) => panic!("baseline policy: {e}"),
    };
    let explained = match runtime.explain_target(
        &BlobExplainRequest {
            target: format!(
                "magnet:?xt=urn:btmh:1220{}&tr=https://trk.example/ann?tok=leak",
                "de".repeat(32)
            ),
        },
        EgressTier::AirgapLocal,
        &policy,
        1_000,
    ) {
        Ok(r) => r,
        Err(e) => panic!("explain_target: {e}"),
    };
    assert!(!explained.allowed);
    assert_eq!(explained.stripped_hints, 1);
    assert!(!explained.target.contains("leak"));

    let v1_explained = match runtime.explain_target(
        &BlobExplainRequest {
            target: format!("magnet:?xt=urn:btih:{}", "11".repeat(20)),
        },
        EgressTier::InternetRelay,
        &policy,
        1_000,
    ) {
        Ok(r) => r,
        Err(e) => panic!("explain_target v1: {e}"),
    };
    assert!(!v1_explained.allowed);
    assert!(v1_explained.reason.starts_with("invalid_magnet_v2:"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn promote_rejects_escape_hardlink_symlink_partial_multi_file_and_bad_metadata() {
    let dir = unique_temp_dir("promote-hardening");
    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };
    let staging_dir = runtime.staging_root().join("slot-sec");
    assert!(fs::create_dir_all(&staging_dir).is_ok());
    let audit = match AuditStore::open_in_memory(BreakerConfig::default()) {
        Ok(a) => a,
        Err(e) => panic!("open audit: {e}"),
    };

    // 1. Out-of-staging staging_slot must be rejected without touching the external file.
    let outside = dir.join("secret.bin");
    let payload = b"do-not-steal-me";
    assert!(fs::write(&outside, payload).is_ok());
    let b3 = blake3::hash(payload).to_hex().to_string();
    let merkle = hex_lower(&compute_bep52_merkle_root(
        payload,
        MIN_BLOB_PIECE_LENGTH as usize,
    ));
    let base_report = StagedBlobReport {
        transfer_id: [1u8; 16],
        manifest: BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "sec-blob".to_owned(),
            private: true,
            total_bytes: payload.len() as u64,
            piece_length: MIN_BLOB_PIECE_LENGTH,
            file_count: 1,
            artifact_kind: BlobArtifactKind::Dataset,
            digests: BlobDigestSet {
                btmh_sha256: merkle.clone(),
                iroh_blake3: b3.clone(),
                btih_sha1: None,
                file_sha256: None,
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        },
        staging_dir: staging_dir.to_string_lossy().into_owned(),
        files: vec![StagedBlobFile {
            file_idx: 0,
            rel_path: "sec/file.bin".to_owned(),
            byte_len: payload.len() as u64,
            staging_slot: outside.to_string_lossy().into_owned(),
        }],
        audit: BlobAuditCounters::default(),
    };
    assert!(matches!(
        runtime.promote_staged_blob(None, &base_report, &audit, 1_000),
        Err(BlobError::InvalidPath(_))
    ));
    assert!(outside.is_file());
    assert_eq!(fs::read(&outside).ok(), Some(payload.to_vec()));

    // 2. Symlink and hardlink staging slots must be rejected on Unix.
    #[cfg(unix)]
    {
        let sym_slot = staging_dir.join("sym.part");
        assert!(std::os::unix::fs::symlink(&outside, &sym_slot).is_ok());
        let mut sym_report = base_report.clone();
        sym_report.files[0].staging_slot = sym_slot.to_string_lossy().into_owned();
        assert!(matches!(
            runtime.promote_staged_blob(None, &sym_report, &audit, 1_100),
            Err(BlobError::InvalidPath(_))
        ));
        assert!(outside.is_file());

        let hard_slot = staging_dir.join("hard.part");
        assert!(fs::hard_link(&outside, &hard_slot).is_ok());
        let mut hard_report = base_report.clone();
        hard_report.files[0].staging_slot = hard_slot.to_string_lossy().into_owned();
        assert!(matches!(
            runtime.promote_staged_blob(None, &hard_report, &audit, 1_200),
            Err(BlobError::InvalidPath(_))
        ));
        assert!(outside.is_file());
        let _ = fs::remove_file(&sym_slot);
        let _ = fs::remove_file(&hard_slot);
    }

    // 3. Empty files, file_count mismatch, non-power-of-two piece_length, and zero digest rejected.
    let mut empty_report = base_report.clone();
    empty_report.files.clear();
    assert!(matches!(
        runtime.promote_staged_blob(None, &empty_report, &audit, 1_300),
        Err(BlobError::InvalidPath(_))
    ));
    let mut count_mismatch = base_report.clone();
    count_mismatch.manifest.file_count = 2;
    assert!(matches!(
        runtime.promote_staged_blob(None, &count_mismatch, &audit, 1_350),
        Err(BlobError::PointerEquivocation)
    ));
    let mut bad_piece = base_report.clone();
    bad_piece.manifest.piece_length = MIN_BLOB_PIECE_LENGTH + 1;
    assert!(matches!(
        runtime.promote_staged_blob(None, &bad_piece, &audit, 1_400),
        Err(BlobError::InvalidPath(_))
    ));
    let mut zero_digest = base_report.clone();
    zero_digest.manifest.digests.btmh_sha256 = "0".repeat(64);
    assert!(matches!(
        runtime.promote_staged_blob(None, &zero_digest, &audit, 1_450),
        Err(BlobError::InvalidPath(_))
    ));

    // 4. Multi-file promotion is two-phase: failure on file 1 leaves CAS untouched for file 0.
    let f0_bytes = b"file-zero-valid-bytes";
    let f1_bytes = b"file-one-tampered!";
    let f0_slot = staging_dir.join("0.part");
    let f1_slot = staging_dir.join("1.part");
    assert!(fs::write(&f0_slot, f0_bytes).is_ok());
    assert!(fs::write(&f1_slot, f1_bytes).is_ok());
    let f0_b3 = blake3::hash(f0_bytes).to_hex().to_string();
    let mut agg_b3 = blake3::Hasher::new();
    agg_b3.update(f0_bytes);
    agg_b3.update(b"file-one-expected!");
    let multi_report = StagedBlobReport {
        transfer_id: [2u8; 16],
        manifest: BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "multi-blob".to_owned(),
            private: true,
            total_bytes: (f0_bytes.len() + f1_bytes.len()) as u64,
            piece_length: MIN_BLOB_PIECE_LENGTH,
            file_count: 2,
            artifact_kind: BlobArtifactKind::Dataset,
            digests: BlobDigestSet {
                btmh_sha256: "cc".repeat(32),
                iroh_blake3: agg_b3.finalize().to_hex().to_string(),
                btih_sha1: None,
                file_sha256: None,
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        },
        staging_dir: staging_dir.to_string_lossy().into_owned(),
        files: vec![
            StagedBlobFile {
                file_idx: 0,
                rel_path: "multi/a.bin".to_owned(),
                byte_len: f0_bytes.len() as u64,
                staging_slot: f0_slot.to_string_lossy().into_owned(),
            },
            StagedBlobFile {
                file_idx: 1,
                rel_path: "multi/b.bin".to_owned(),
                byte_len: f1_bytes.len() as u64,
                staging_slot: f1_slot.to_string_lossy().into_owned(),
            },
        ],
        audit: BlobAuditCounters::default(),
    };
    assert!(matches!(
        runtime.promote_staged_blob(None, &multi_report, &audit, 1_500),
        Err(BlobError::PointerEquivocation)
    ));
    assert!(!runtime.blobs_dir().join("blake3").join(&f0_b3).exists());
    assert!(!f0_slot.exists());
    assert!(!f1_slot.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn explain_caps_crash_id_import_and_export_hardening() {
    let dir = unique_temp_dir("misc-hardening");
    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open runtime: {e}"),
    };

    // Zero worker_id rejected.
    assert!(runtime.record_worker_crash([0u8; 16], 1_000).is_err());

    // begin_fetch_dedup rejects zero/uppercase digests and invisible names, caps at 64.
    assert!(
        runtime
            .begin_fetch_dedup(BlobSwarmSummary {
                name: "bad\u{200B}name".to_owned(),
                root_digest: "aa".repeat(32),
                mode: BlobWorkerMode::BtPublic,
                state: BlobStageState::Staging,
                bytes_done: 0,
                total_bytes: 1,
                peers: 0,
            })
            .is_err()
    );
    assert!(
        runtime
            .begin_fetch_dedup(BlobSwarmSummary {
                name: "zero".to_owned(),
                root_digest: "0".repeat(64),
                mode: BlobWorkerMode::BtPublic,
                state: BlobStageState::Staging,
                bytes_done: 0,
                total_bytes: 1,
                peers: 0,
            })
            .is_err()
    );
    for i in 1..=64u8 {
        let digest = format!("{i:02x}").repeat(32);
        assert_eq!(
            runtime.begin_fetch_dedup(BlobSwarmSummary {
                name: format!("fetch-{i}"),
                root_digest: digest,
                mode: BlobWorkerMode::BtPublic,
                state: BlobStageState::Staging,
                bytes_done: 0,
                total_bytes: 1,
                peers: 0,
            }),
            Ok(true)
        );
    }
    assert!(
        runtime
            .begin_fetch_dedup(BlobSwarmSummary {
                name: "overflow".to_owned(),
                root_digest: "ff".repeat(32),
                mode: BlobWorkerMode::BtPublic,
                state: BlobStageState::Staging,
                bytes_done: 0,
                total_bytes: 1,
                peers: 0,
            })
            .is_err()
    );

    // Case-insensitive MAGNET:/HTTPS:// and multiple tr=/ws= hints counted accurately.
    let policy = match CedarPolicyEngine::new([0u8; 32]) {
        Ok(p) => p,
        Err(e) => panic!("baseline policy: {e}"),
    };
    let explained = match runtime.explain_target(
        &BlobExplainRequest {
            target: format!(
                "MAGNET:?xt=urn:btmh:1220{}&TR=https://a&ws=https://b&tr=https://c",
                "de".repeat(32)
            ),
        },
        EgressTier::AirgapLocal,
        &policy,
        1_000,
    ) {
        Ok(r) => r,
        Err(e) => panic!("explain_target: {e}"),
    };
    assert!(!explained.allowed);
    assert_eq!(explained.stripped_hints, 3);

    let explained_http = match runtime.explain_target(
        &BlobExplainRequest {
            target: "HTTP://insecure.example/blob.bin?ws=https://cdn.example".to_owned(),
        },
        EgressTier::AirgapLocal,
        &policy,
        1_000,
    ) {
        Ok(r) => r,
        Err(e) => panic!("explain_target http: {e}"),
    };
    assert!(!explained_http.allowed);
    assert_eq!(explained_http.stripped_hints, 1);

    // Nested rel_path import + export succeeds (single-segment basename passed to BEP 52).
    let src = dir.join("nested-src.bin");
    assert!(fs::write(&src, b"nested-payload").is_ok());
    let manifest = match runtime.import_local_artifact(&BlobImportRequest {
        source_path: src.to_string_lossy().into_owned(),
        name: "nested/weights.bin".to_owned(),
        private: true,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import nested: {e}"),
    };
    let nested_out = dir.join("nested.torrent");
    assert!(
        runtime
            .export_torrent(&BlobExportRequest {
                name: manifest.digests.btmh_sha256.clone(),
                out_path: nested_out.to_string_lossy().into_owned(),
                public: false,
            })
            .is_ok()
    );
    assert!(nested_out.is_file());

    // Traversal out_path rejected.
    let bad_out = dir.join("sub").join("..").join("escape.torrent");
    assert!(
        runtime
            .export_torrent(&BlobExportRequest {
                name: manifest.digests.btmh_sha256.clone(),
                out_path: bad_out.to_string_lossy().into_owned(),
                public: false,
            })
            .is_err()
    );

    #[cfg(unix)]
    {
        let target = dir.join("target.txt");
        assert!(fs::write(&target, b"keep-me").is_ok());
        let sym_out = dir.join("sym.torrent");
        assert!(std::os::unix::fs::symlink(&target, &sym_out).is_ok());
        assert!(
            runtime
                .export_torrent(&BlobExportRequest {
                    name: manifest.digests.btmh_sha256.clone(),
                    out_path: sym_out.to_string_lossy().into_owned(),
                    public: false,
                })
                .is_err()
        );
        assert_eq!(fs::read(&target).ok(), Some(b"keep-me".to_vec()));

        let sym_src = dir.join("sym-src.bin");
        assert!(std::os::unix::fs::symlink(&src, &sym_src).is_ok());
        assert!(
            runtime
                .import_local_artifact(&BlobImportRequest {
                    source_path: sym_src.to_string_lossy().into_owned(),
                    name: "sym.bin".to_owned(),
                    private: true,
                    artifact_kind: BlobArtifactKind::Dataset,
                    sign_sshsig: false,
                })
                .is_err()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn build_worker_jail_plan_enforces_egress_and_writable_staging_only() {
    let bin = Path::new("/opt/sharbh/bin/srx-blob");
    let cas = Path::new("/var/sharbh/blobs/blake3");
    let stage = Path::new("/var/sharbh/blobs/.staging/run-1");

    let airgap = build_worker_jail_plan(
        BlobWorkerMode::IrohPrivate,
        bin,
        cas,
        stage,
        EgressTier::AirgapLocal,
        true,
    );
    assert!(airgap.deny_network);
    assert!(!airgap.allow_network_bind);
    assert!(!airgap.allow_network_inbound);
    assert!(!airgap.allow_udp);
    assert!(airgap.use_seatbelt_if_available);
    assert_eq!(
        airgap.writable_dirs,
        vec![stage.to_string_lossy().into_owned()]
    );
    assert!(
        airgap
            .read_only_mounts
            .contains(&cas.to_string_lossy().into_owned())
    );
    assert!(
        airgap
            .read_only_mounts
            .contains(&"/opt/sharbh/bin".to_owned())
    );

    let mesh = build_worker_jail_plan(
        BlobWorkerMode::IrohPrivate,
        bin,
        cas,
        stage,
        EgressTier::LanVpnMesh,
        true,
    );
    assert!(!mesh.deny_network);
    assert!(mesh.allow_network_bind);
    assert!(mesh.allow_network_inbound);
    assert!(mesh.allow_udp);
    assert!(mesh.stdio_piped);
}

#[test]
fn live_srxd_spawns_srx_blob_seed_and_fetch_with_trace_ctx_and_promotion() {
    if resolve_blob_worker_bin().is_err() {
        if std::env::var_os("SRX_BLOB_BIN").is_some() {
            panic!("SRX_BLOB_BIN is set but invalid");
        }
        eprintln!("skipping live_srxd_spawns_srx_blob test (srx-blob not built)");
        return;
    }

    let seed_dir = unique_temp_dir("live-seed");
    let fetch_dir = unique_temp_dir("live-fetch");
    let seeder_rt = match BlobRuntime::open(seed_dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open seeder runtime: {e}"),
    };
    let fetcher_rt = match BlobRuntime::open(fetch_dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open fetcher runtime: {e}"),
    };

    let src = seed_dir.join("model.gguf");
    let mut payload = b"GGUF".to_vec();
    payload.extend_from_slice(&[3u8, 0, 0, 0]);
    payload.extend_from_slice(b"phase4b-live-srxd-worker-pipe-content");
    assert!(fs::write(&src, &payload).is_ok());

    let manifest = match seeder_rt.import_local_artifact(&BlobImportRequest {
        source_path: src.to_string_lossy().into_owned(),
        name: "model.gguf".to_owned(),
        private: true,
        artifact_kind: BlobArtifactKind::ModelGguf,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import_local_artifact: {e}"),
    };

    let trace_val = [0x99u8; 24];
    let trace_hex = hex_lower(&trace_val);
    let ext_bytes = match encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: trace_val.to_vec(),
    }]) {
        Ok(b) => b,
        Err(e) => panic!("encode_ext_tlv: {e}"),
    };

    // Pass use_seatbelt = false for single-host loopback QUIC transfer; production passes true.
    let seed_resp = match seeder_rt.seed_via_worker(
        &BlobSeedRequest {
            name: manifest.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 60,
            public: false,
        },
        EgressTier::LanVpnMesh,
        &ext_bytes,
        1_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("seed_via_worker: {e:?}"),
    };
    assert_eq!(seed_resp.trace_ctx_hex.as_deref(), Some(trace_hex.as_str()));
    assert_eq!(seed_resp.iroh_blake3, manifest.digests.iroh_blake3);

    // 1. Standard CAS fetch with exit-before-verify, chmod 0400, and audit trail.
    let audit_db = Mutex::new(match AuditStore::open_in_memory(BreakerConfig::default()) {
        Ok(a) => a,
        Err(e) => panic!("open audit: {e}"),
    });
    let fetch_resp = match fetcher_rt.fetch_via_worker(
        &BlobFetchRequest {
            target: manifest.name.clone(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(seed_resp.endpoint_addr_json.clone()),
            manifest: Some(manifest.clone()),
        },
        EgressTier::LanVpnMesh,
        &audit_db,
        &ext_bytes,
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("fetch_via_worker (CAS): {e:?}"),
    };
    assert_eq!(
        fetch_resp.trace_ctx_hex.as_deref(),
        Some(trace_hex.as_str())
    );
    assert!(fetch_resp.staged_model_path.is_none());
    assert_eq!(fetch_resp.files.len(), 1);
    let cas_file = Path::new(&fetch_resp.cas_dir).join(&fetch_resp.files[0].cas_digest);
    assert_eq!(fs::read(&cas_file).ok(), Some(payload.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cas_file)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));
    drop(audit_guard);

    // 2. to_model fetch writes verified 0400 staged GGUF for WeightCasStore move_from_staging.
    let model_resp = match fetcher_rt.fetch_via_worker(
        &BlobFetchRequest {
            target: manifest.name.clone(),
            to_model: true,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(seed_resp.endpoint_addr_json),
            manifest: Some(manifest.clone()),
        },
        EgressTier::LanVpnMesh,
        &audit_db,
        &ext_bytes,
        3_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("fetch_via_worker (to_model): {e:?}"),
    };
    let staged_model = PathBuf::from(
        model_resp
            .staged_model_path
            .unwrap_or_else(|| panic!("expected staged_model_path")),
    );
    assert!(staged_model.is_file());
    assert_eq!(fs::read(&staged_model).ok(), Some(payload));

    // 3. Soft unload seeder cleanly within <= 2 seconds.
    let t0 = Instant::now();
    assert!(seeder_rt.soft_unload_seeder(&manifest.digests.btmh_sha256, 2_000, &ext_bytes));
    assert!(t0.elapsed() <= Duration::from_secs(2));

    let _ = fs::remove_dir_all(&seed_dir);
    let _ = fs::remove_dir_all(&fetch_dir);
}

#[test]
fn public_swarm_policy_gate_and_live_bt_public_worker_round_trip() {
    let dir = unique_temp_dir("bt-public-e2e");
    let piece_len = 16_384usize;
    let payload: Vec<u8> = (0..(piece_len * 2))
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    let b3_hex = blake3::hash(&payload).to_hex().to_string();
    let merkle_hex = hex_lower(&compute_bep52_merkle_root(&payload, piece_len));

    let p0_hex = hex_lower(&compute_bep52_merkle_root(&payload[..piece_len], piece_len));
    let p1_hex = hex_lower(&compute_bep52_merkle_root(&payload[piece_len..], piece_len));

    let pub_manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "public-ds.bin".to_owned(),
        private: false,
        total_bytes: payload.len() as u64,
        piece_length: piece_len as u32,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: merkle_hex.clone(),
            iroh_blake3: b3_hex.clone(),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };

    let audit_db = Mutex::new(match AuditStore::open_in_memory(BreakerConfig::default()) {
        Ok(a) => a,
        Err(e) => panic!("open audit: {e}"),
    });

    // 1. enabled = false denies public manifest fetch.
    let disabled_rt = match BlobRuntime::open(
        dir.clone(),
        BlobConfig {
            enabled: false,
            ..BlobConfig::default()
        },
    ) {
        Ok(r) => r,
        Err(e) => panic!("open disabled runtime: {e}"),
    };
    assert!(matches!(
        disabled_rt.fetch_via_worker(
            &BlobFetchRequest {
                target: pub_manifest.name.clone(),
                to_model: false,
                seed_after: false,
                approval_receipt_id: None,
                peer_addr_json: Some("{}".to_owned()),
                manifest: Some(pub_manifest.clone()),
            },
            EgressTier::InternetRelay,
            &audit_db,
            &[],
            1_000,
            false,
        ),
        Err(BlobError::PolicyDenied(_))
    ));
    drop(disabled_rt);

    // 2. enabled = true still denies LanVpnMesh and respects WORKER_ID_BLOB_BT quarantine.
    let rt = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open public runtime: {e}"),
    };
    assert!(matches!(
        rt.fetch_via_worker(
            &BlobFetchRequest {
                target: pub_manifest.name.clone(),
                to_model: false,
                seed_after: false,
                approval_receipt_id: None,
                peer_addr_json: Some("{}".to_owned()),
                manifest: Some(pub_manifest.clone()),
            },
            EgressTier::LanVpnMesh,
            &audit_db,
            &[],
            1_000,
            false,
        ),
        Err(BlobError::PolicyDenied(_))
    ));

    let q_dir = unique_temp_dir("bt-quarantine");
    let q_rt = match BlobRuntime::open(q_dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("open q runtime: {e}"),
    };
    for i in 0..5 {
        let _ = q_rt.record_worker_crash(WORKER_ID_BLOB_BT_BYTES, 10_000 + i);
    }
    assert!(q_rt.is_quarantined(WORKER_ID_BLOB_BT_BYTES, 10_010));
    assert!(!q_rt.is_quarantined(WORKER_ID_BLOB_IROH_BYTES, 10_010));
    assert!(matches!(
        q_rt.fetch_via_worker(
            &BlobFetchRequest {
                target: pub_manifest.name.clone(),
                to_model: false,
                seed_after: false,
                approval_receipt_id: None,
                peer_addr_json: Some("{}".to_owned()),
                manifest: Some(pub_manifest.clone()),
            },
            EgressTier::InternetRelay,
            &audit_db,
            &[],
            10_010,
            false,
        ),
        Err(BlobError::WorkerQuarantined)
    ));
    let _ = fs::remove_dir_all(&q_dir);

    // 3. Live srxd -> srx-blob --mode bt-public round-trip when SRX_BLOB_BIN + SRX_BLOB_BT_ALLOW_LOOPBACK=1 are set.
    if resolve_blob_worker_bin().is_err()
        || std::env::var("SRX_BLOB_BT_ALLOW_LOOPBACK").as_deref() != Ok("1")
    {
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("bind raw bt peer: {e}"));
    let peer_addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("peer local_addr: {e}"));
    let peer_payload = payload.clone();
    let peer_merkle = hex_to_32(&merkle_hex);
    let peer_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let mut hs_in = [0u8; 68];
        if sock.read_exact(&mut hs_in).is_err() {
            return;
        }
        let mut hs_out = [0u8; 68];
        hs_out[0] = 19;
        hs_out[1..20].copy_from_slice(b"BitTorrent protocol");
        hs_out[27] = 0x10;
        hs_out[28..48].copy_from_slice(&peer_merkle[..20]);
        hs_out[48..68].copy_from_slice(b"-SRXTEST012345678901");
        if sock.write_all(&hs_out).is_err() {
            return;
        }
        // Send Unchoke (len=1, id=1).
        if sock.write_all(&[0, 0, 0, 1, 1]).is_err() {
            return;
        }
        let _ = sock.flush();
        loop {
            let mut len_buf = [0u8; 4];
            if sock.read_exact(&mut len_buf).is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 {
                continue;
            }
            let mut body = vec![0u8; len];
            if sock.read_exact(&mut body).is_err() {
                break;
            }
            if body[0] == 6 && body.len() == 13 {
                let index = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
                let begin = u32::from_be_bytes([body[5], body[6], body[7], body[8]]) as usize;
                let req_len = u32::from_be_bytes([body[9], body[10], body[11], body[12]]) as usize;
                let off = index * piece_len + begin;
                let mut frame = Vec::with_capacity(13 + req_len);
                frame.extend_from_slice(&((9 + req_len) as u32).to_be_bytes());
                frame.push(7);
                frame.extend_from_slice(&(index as u32).to_be_bytes());
                frame.extend_from_slice(&(begin as u32).to_be_bytes());
                frame.extend_from_slice(&peer_payload[off..off + req_len]);
                if sock.write_all(&frame).is_err() {
                    break;
                }
                let _ = sock.flush();
            }
        }
    });

    let peer_hint_json = serde_json::json!({
        "peers": [peer_addr.to_string()],
        "piece_hashes_hex": [p0_hex, p1_hex],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();

    let resp = match rt.fetch_via_worker(
        &BlobFetchRequest {
            target: pub_manifest.name.clone(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(peer_hint_json),
            manifest: Some(pub_manifest),
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("bt-public fetch_via_worker: {e:?}"),
    };
    let _ = peer_thread.join();

    let cas_file = Path::new(&resp.cas_dir).join(&b3_hex);
    assert_eq!(fs::read(&cas_file).ok(), Some(payload));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cas_file)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}

fn hex_to_32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

#[test]
fn export_torrent_emits_spec_accurate_bep52_pieces_root_and_piece_layers() {
    use srx_kernel::collab::bencode::{compute_bep52_file_piece_hashes, parse_bep52_torrent};

    let dir = unique_temp_dir("export-bep52-spec");
    let runtime = match BlobRuntime::open(dir.clone(), BlobConfig::default()) {
        Ok(r) => r,
        Err(e) => panic!("BlobRuntime::open: {e:?}"),
    };
    let payload: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 3))
        .map(|i| (i % 251) as u8)
        .collect();
    let src = dir.join("model.bin");
    assert!(fs::write(&src, &payload).is_ok());

    let manifest = match runtime.import_local_artifact(&BlobImportRequest {
        source_path: src.to_string_lossy().into_owned(),
        name: "model.bin".to_owned(),
        private: true,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import_local_artifact: {e}"),
    };

    let out_path = dir.join("model.torrent");
    let exp = match runtime.export_torrent(&BlobExportRequest {
        name: manifest.digests.btmh_sha256.clone(),
        out_path: out_path.to_string_lossy().into_owned(),
        public: false,
    }) {
        Ok(r) => r,
        Err(e) => panic!("export_torrent: {e}"),
    };

    let raw = fs::read(&out_path).unwrap_or_else(|e| panic!("read torrent: {e}"));
    let parsed = parse_bep52_torrent(&raw).unwrap_or_else(|e| panic!("parse_bep52_torrent: {e}"));
    let (expected_root, expected_layers) =
        compute_bep52_file_piece_hashes(&payload, MIN_BLOB_PIECE_LENGTH)
            .unwrap_or_else(|e| panic!("compute_bep52_file_piece_hashes: {e}"));
    let expected_root = expected_root.unwrap_or_else(|| panic!("missing expected root"));
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].pieces_root, Some(expected_root));
    assert_eq!(
        parsed.piece_layers.get(&expected_root),
        Some(&expected_layers)
    );
    assert_eq!(exp.btmh_sha256, {
        let mut s = String::with_capacity(64);
        for b in parsed.btmh_sha256 {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    });
    let _ = fs::remove_dir_all(&dir);
}

fn blob_worker_ready(test_name: &str) -> bool {
    if resolve_blob_worker_bin().is_err() {
        if std::env::var_os("SRX_BLOB_BIN").is_some() {
            panic!("SRX_BLOB_BIN is set but invalid");
        }
        eprintln!("skipping {test_name} (srx-blob not built)");
        return false;
    }
    true
}

fn bt_loopback_worker_ready(test_name: &str) -> bool {
    if !blob_worker_ready(test_name) {
        return false;
    }
    if std::env::var("SRX_BLOB_BT_ALLOW_LOOPBACK").as_deref() != Ok("1") {
        eprintln!("skipping {test_name} (set SRX_BLOB_BT_ALLOW_LOOPBACK=1)");
        return false;
    }
    true
}

#[test]
fn live_srxd_fetches_multi_file_bep52_torrent_and_verifies_every_file_root_on_disk() {
    if !bt_loopback_worker_ready(
        "live_srxd_fetches_multi_file_bep52_torrent_and_verifies_every_file_root_on_disk",
    ) {
        return;
    }
    use srx_kernel::collab::bencode::{
        Bep52FileEntry, compute_bep52_file_piece_hashes, encode_bep52_torrent_v2,
        parse_bep52_torrent,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let dir = unique_temp_dir("live-multi-file-torrent");
    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt = match BlobRuntime::open(dir.clone(), cfg) {
        Ok(r) => r,
        Err(e) => panic!("BlobRuntime::open: {e:?}"),
    };
    let audit_db = Mutex::new(
        AuditStore::open(&dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    let piece_len = MIN_BLOB_PIECE_LENGTH;
    let f0: Vec<u8> = (0..(piece_len as usize * 2))
        .map(|i| ((i * 3 + 5) % 251) as u8)
        .collect();
    let f2: Vec<u8> = (0..(piece_len as usize))
        .map(|i| ((i * 9 + 1) % 241) as u8)
        .collect();
    let (r0_opt, h0) =
        compute_bep52_file_piece_hashes(&f0, piece_len).unwrap_or_else(|e| panic!("h0: {e}"));
    let (r2_opt, h2) =
        compute_bep52_file_piece_hashes(&f2, piece_len).unwrap_or_else(|e| panic!("h2: {e}"));
    let r0 = r0_opt.unwrap_or_else(|| panic!("r0 missing"));
    let r2 = r2_opt.unwrap_or_else(|| panic!("r2 missing"));

    let mut layers = BTreeMap::new();
    layers.insert(r0, h0.clone());
    layers.insert(r2, h2.clone());
    let torrent_bytes = encode_bep52_torrent_v2(
        "bundle",
        false,
        piece_len,
        &[
            Bep52FileEntry {
                rel_path: "a/part1.bin".to_owned(),
                byte_len: f0.len() as u64,
                pieces_root: Some(r0),
            },
            Bep52FileEntry {
                rel_path: "a/empty.txt".to_owned(),
                byte_len: 0,
                pieces_root: None,
            },
            Bep52FileEntry {
                rel_path: "b/part2.bin".to_owned(),
                byte_len: f2.len() as u64,
                pieces_root: Some(r2),
            },
        ],
        &layers,
    )
    .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let parsed = parse_bep52_torrent(&torrent_bytes).unwrap_or_else(|e| panic!("parse: {e}"));
    let info_hash_v2 = parsed.btmh_sha256;
    let torrent_path = dir.join("bundle.torrent");
    assert!(fs::write(&torrent_path, &torrent_bytes).is_ok());

    let to_hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };

    // First verify mismatched inline manifest is rejected with PointerEquivocation.
    let bad_manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "bundle".to_owned(),
        private: false,
        total_bytes: parsed.total_bytes,
        piece_length: piece_len,
        file_count: 3,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: "de".repeat(32),
            iroh_blake3: "aa".repeat(32),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let bad_res = rt.fetch_via_worker(
        &BlobFetchRequest {
            target: torrent_path.to_string_lossy().into_owned(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some("{}".to_owned()),
            manifest: Some(bad_manifest),
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        1_000,
        false,
    );
    assert!(matches!(bad_res, Err(BlobError::PointerEquivocation)));

    // Spawn mock BEP 52 peer serving aligned pieces 0, 1 (f0) and 2 (f2).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind peer: {e}"));
    let peer_addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let f0_clone = f0.clone();
    let f2_clone = f2.clone();
    let peer_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
            let mut hs = [0u8; 68];
            if sock.read_exact(&mut hs).is_err() {
                return;
            }
            let mut reply = [0u8; 68];
            reply[0] = 19;
            reply[1..20].copy_from_slice(b"BitTorrent protocol");
            reply[27] = 0x10;
            reply[28..48].copy_from_slice(&info_hash_v2[..20]);
            reply[48..68].copy_from_slice(b"-PEER01-012345678901");
            if sock.write_all(&reply).is_err() {
                return;
            }
            loop {
                let mut lb = [0u8; 4];
                if sock.read_exact(&mut lb).is_err() {
                    break;
                }
                let len = u32::from_be_bytes(lb) as usize;
                if len == 0 {
                    continue;
                }
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).is_err() {
                    break;
                }
                match body[0] {
                    2 => {
                        let _ = sock.write_all(&1u32.to_be_bytes());
                        let _ = sock.write_all(&[1u8]);
                    }
                    6 if body.len() == 13 => {
                        let idx = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
                        let begin = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
                        let rlen =
                            u32::from_be_bytes([body[9], body[10], body[11], body[12]]) as usize;
                        let block = if idx < 2 {
                            let off = idx as usize * piece_len as usize + begin as usize;
                            &f0_clone[off..off + rlen]
                        } else {
                            let off = (idx - 2) as usize * piece_len as usize + begin as usize;
                            &f2_clone[off..off + rlen]
                        };
                        let mlen = (9 + block.len()) as u32;
                        let _ = sock.write_all(&mlen.to_be_bytes());
                        let _ = sock.write_all(&[7u8]);
                        let _ = sock.write_all(&idx.to_be_bytes());
                        let _ = sock.write_all(&begin.to_be_bytes());
                        let _ = sock.write_all(block);
                    }
                    _ => {}
                }
            }
        }
    });

    let peer_hint_json = serde_json::json!({
        "peers": [peer_addr.to_string()],
        "trackers": [],
        "files": [
            {
                "rel_path": "a/empty.txt",
                "byte_len": 0
            },
            {
                "rel_path": "a/part1.bin",
                "byte_len": f0.len(),
                "pieces_root_hex": to_hex(&r0),
                "piece_hashes_hex": h0.iter().map(|h| to_hex(h)).collect::<Vec<_>>()
            },
            {
                "rel_path": "b/part2.bin",
                "byte_len": f2.len(),
                "pieces_root_hex": to_hex(&r2),
                "piece_hashes_hex": h2.iter().map(|h| to_hex(h)).collect::<Vec<_>>()
            }
        ],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();

    let resp = match rt.fetch_via_worker(
        &BlobFetchRequest {
            target: torrent_path.to_string_lossy().into_owned(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(peer_hint_json),
            manifest: None,
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("multi-file torrent fetch_via_worker: {e:?}"),
    };
    let _ = peer_thread.join();

    assert_eq!(resp.files.len(), 3);
    let expected_payloads = [Vec::new(), f0, f2];
    for (cf, exp_bytes) in resp.files.iter().zip(expected_payloads.iter()) {
        let cas_file = Path::new(&resp.cas_dir).join(&cf.cas_digest);
        assert_eq!(fs::read(&cas_file).ok(), Some(exp_bytes.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cas_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}
#[test]
fn live_srxd_public_bt_seed_and_magnet_v2_fetch_round_trip() {
    if !bt_loopback_worker_ready("live_srxd_public_bt_seed_and_magnet_v2_fetch_round_trip") {
        return;
    }
    let dir = unique_temp_dir("live-public-seed-magnet");
    let seed_dir = dir.join("seed");
    let fetch_dir = dir.join("fetch");
    assert!(fs::create_dir_all(&seed_dir).is_ok());
    assert!(fs::create_dir_all(&fetch_dir).is_ok());
    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_seed = match BlobRuntime::open(seed_dir.clone(), cfg.clone()) {
        Ok(r) => r,
        Err(e) => panic!("rt_seed open: {e:?}"),
    };
    let rt_fetch = match BlobRuntime::open(fetch_dir.clone(), cfg) {
        Ok(r) => r,
        Err(e) => panic!("rt_fetch open: {e:?}"),
    };
    let audit_db = Mutex::new(
        AuditStore::open(&fetch_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    // 5-piece (80 KiB) non-power-of-two payload exercises exact BEP 52 Merkle alignment.
    let payload: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 5))
        .map(|i| ((i * 7 + 19) % 251) as u8)
        .collect();
    let src_path = dir.join("weights.bin");
    assert!(fs::write(&src_path, &payload).is_ok());

    let imported = match rt_seed.import_local_artifact(&BlobImportRequest {
        source_path: src_path.to_string_lossy().into_owned(),
        name: "weights.bin".to_owned(),
        private: false,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import_local_artifact: {e}"),
    };

    // Public seeding must fail closed outside InternetRelay.
    let denied = rt_seed.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 30,
            public: true,
        },
        EgressTier::LanVpnMesh,
        &[],
        1_000,
        false,
    );
    assert!(matches!(denied, Err(BlobError::PolicyDenied(_))));

    // Start live confined bt-public seeder.
    let seed_resp = match rt_seed.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 30,
            public: true,
        },
        EgressTier::InternetRelay,
        &[],
        1_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("public seed_via_worker: {e:?}"),
    };
    let ep_val: serde_json::Value =
        serde_json::from_str(&seed_resp.endpoint_addr_json).unwrap_or_else(|e| panic!("ep: {e}"));
    let peer_str = ep_val["peers"][0]
        .as_str()
        .unwrap_or_else(|| panic!("missing peer addr"))
        .to_owned();

    let magnet_uri = format!(
        "magnet:?xt=urn:btmh:1220{}&dn=weights.bin&xl={}",
        imported.digests.btmh_sha256,
        payload.len()
    );

    // Mismatched inline manifest with magnet target must be rejected with PointerEquivocation.
    let bad_manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "weights.bin".to_owned(),
        private: false,
        total_bytes: payload.len() as u64,
        piece_length: MIN_BLOB_PIECE_LENGTH,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: "de".repeat(32),
            iroh_blake3: "aa".repeat(32),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let bad_res = rt_fetch.fetch_via_worker(
        &BlobFetchRequest {
            target: magnet_uri.clone(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some("{}".to_owned()),
            manifest: Some(bad_manifest),
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        1_500,
        false,
    );
    assert!(matches!(bad_res, Err(BlobError::PointerEquivocation)));

    // Fetch bare magnet via confined bt-public worker (HashRequest + payload + exit-before-verify).
    let hint_json = serde_json::json!({
        "peers": [peer_str],
        "trackers": [],
        "piece_hashes_hex": [],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();
    let fetch_resp = match rt_fetch.fetch_via_worker(
        &BlobFetchRequest {
            target: magnet_uri,
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(hint_json),
            manifest: None,
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("magnet fetch_via_worker: {e:?}"),
    };

    assert!(rt_seed.soft_unload_seeder(&imported.digests.btmh_sha256, 2_000, &[]));
    assert_eq!(fetch_resp.files.len(), 1);
    let cas_file = Path::new(&fetch_resp.cas_dir).join(&fetch_resp.files[0].cas_digest);
    assert_eq!(fs::read(&cas_file).ok(), Some(payload));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cas_file)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_import_directory_export_seed_and_fetch_multi_file_round_trip() {
    if !bt_loopback_worker_ready(
        "live_srxd_import_directory_export_seed_and_fetch_multi_file_round_trip",
    ) {
        return;
    }
    use srx_kernel::collab::bencode::parse_bep52_torrent;

    let dir = unique_temp_dir("live-dir-multi-e2e");
    let seed_dir = dir.join("seed");
    let fetch_dir = dir.join("fetch");
    let dataset_dir = dir.join("dataset");
    assert!(fs::create_dir_all(&seed_dir).is_ok());
    assert!(fs::create_dir_all(&fetch_dir).is_ok());
    assert!(fs::create_dir_all(dataset_dir.join("a")).is_ok());
    assert!(fs::create_dir_all(dataset_dir.join("b")).is_ok());

    let p1: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 2))
        .map(|i| ((i * 5 + 1) % 251) as u8)
        .collect();
    let p2: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 3))
        .map(|i| ((i * 11 + 7) % 241) as u8)
        .collect();
    assert!(fs::write(dataset_dir.join("a/empty.txt"), []).is_ok());
    assert!(fs::write(dataset_dir.join("a/part1.bin"), &p1).is_ok());
    assert!(fs::write(dataset_dir.join("b/part2.bin"), &p2).is_ok());

    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_seed = match BlobRuntime::open(seed_dir.clone(), cfg.clone()) {
        Ok(r) => r,
        Err(e) => panic!("rt_seed open: {e:?}"),
    };
    let rt_fetch = match BlobRuntime::open(fetch_dir.clone(), cfg) {
        Ok(r) => r,
        Err(e) => panic!("rt_fetch open: {e:?}"),
    };
    let audit_db = Mutex::new(
        AuditStore::open(&fetch_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    let imported = match rt_seed.import_local_artifact(&BlobImportRequest {
        source_path: dataset_dir.to_string_lossy().into_owned(),
        name: "dataset".to_owned(),
        private: false,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import directory: {e}"),
    };
    assert_eq!(imported.file_count, 3);
    assert_eq!(imported.total_bytes, (p1.len() + p2.len()) as u64);

    let torrent_path = dir.join("dataset.torrent");
    let exported = match rt_seed.export_torrent(&BlobExportRequest {
        name: imported.digests.btmh_sha256.clone(),
        out_path: torrent_path.to_string_lossy().into_owned(),
        public: true,
    }) {
        Ok(r) => r,
        Err(e) => panic!("export public multi-file torrent: {e}"),
    };
    assert_eq!(exported.btmh_sha256, imported.digests.btmh_sha256);

    let seed_resp = match rt_seed.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 30,
            public: true,
        },
        EgressTier::InternetRelay,
        &[],
        1_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("public multi-file seed_via_worker: {e:?}"),
    };
    let ep_val: serde_json::Value =
        serde_json::from_str(&seed_resp.endpoint_addr_json).unwrap_or_else(|e| panic!("ep: {e}"));
    let peer_str = ep_val["peers"][0]
        .as_str()
        .unwrap_or_else(|| panic!("missing peer"))
        .to_owned();

    let raw_t = fs::read(&torrent_path).unwrap_or_else(|e| panic!("read torrent: {e}"));
    let parsed = parse_bep52_torrent(&raw_t).unwrap_or_else(|e| panic!("parse torrent: {e}"));
    let file_hints: Vec<serde_json::Value> = parsed
        .files
        .iter()
        .map(|f| {
            let mut obj = serde_json::Map::new();
            obj.insert("rel_path".to_owned(), serde_json::json!(f.rel_path));
            obj.insert("byte_len".to_owned(), serde_json::json!(f.byte_len));
            if let Some(root) = f.pieces_root {
                obj.insert(
                    "pieces_root_hex".to_owned(),
                    serde_json::json!(hex_lower(&root)),
                );
                // Leave b/part2.bin piece_hashes empty to exercise live HashRequest discovery.
                if !f.rel_path.ends_with("part2.bin")
                    && let Some(layer) = parsed.piece_layers.get(&root)
                {
                    let hs: Vec<String> = layer.iter().map(|h| hex_lower(h)).collect();
                    obj.insert("piece_hashes_hex".to_owned(), serde_json::json!(hs));
                }
            }
            serde_json::Value::Object(obj)
        })
        .collect();
    let hint_json = serde_json::json!({
        "peers": [peer_str],
        "trackers": [],
        "files": file_hints,
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();

    let fetch_resp = match rt_fetch.fetch_via_worker(
        &BlobFetchRequest {
            target: torrent_path.to_string_lossy().into_owned(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(hint_json),
            manifest: None,
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("fetch multi-file torrent: {e:?}"),
    };
    assert!(rt_seed.soft_unload_seeder(&imported.digests.btmh_sha256, 2_000, &[]));

    assert_eq!(fetch_resp.files.len(), 3);
    let expected = [Vec::new(), p1, p2];
    for (cf, exp_bytes) in fetch_resp.files.iter().zip(expected.iter()) {
        let cas_file = Path::new(&fetch_resp.cas_dir).join(&cf.cas_digest);
        assert_eq!(fs::read(&cas_file).ok(), Some(exp_bytes.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cas_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_bare_magnet_without_xl_fetches_multi_file_directory_via_ut_metadata() {
    if !bt_loopback_worker_ready(
        "live_srxd_bare_magnet_without_xl_fetches_multi_file_directory_via_ut_metadata",
    ) {
        return;
    }
    let dir = unique_temp_dir("live-bare-magnet-ut-meta");
    let seed_dir = dir.join("seed");
    let fetch_dir = dir.join("fetch");
    let bundle_dir = dir.join("bundle");
    assert!(fs::create_dir_all(&seed_dir).is_ok());
    assert!(fs::create_dir_all(&fetch_dir).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("a")).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("b")).is_ok());

    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_seed = match BlobRuntime::open(seed_dir, cfg.clone()) {
        Ok(r) => r,
        Err(e) => panic!("rt_seed open: {e:?}"),
    };
    let rt_fetch = match BlobRuntime::open(fetch_dir.clone(), cfg) {
        Ok(r) => r,
        Err(e) => panic!("rt_fetch open: {e:?}"),
    };
    let audit_db = Mutex::new(
        AuditStore::open(&fetch_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    let p1: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 2))
        .map(|i| ((i * 5 + 3) % 251) as u8)
        .collect();
    let p2: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize + 4096))
        .map(|i| ((i * 13 + 7) % 251) as u8)
        .collect();
    assert!(fs::write(bundle_dir.join("a").join("empty.txt"), []).is_ok());
    assert!(fs::write(bundle_dir.join("a").join("part1.bin"), &p1).is_ok());
    assert!(fs::write(bundle_dir.join("b").join("part2.bin"), &p2).is_ok());

    let imported = match rt_seed.import_local_artifact(&BlobImportRequest {
        source_path: bundle_dir.to_string_lossy().into_owned(),
        name: "bundle".to_owned(),
        private: false,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import directory: {e}"),
    };
    assert_eq!(imported.file_count, 3);
    assert!(imported.torrent_meta_blake3.is_some());

    let seed_resp = match rt_seed.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 30,
            public: true,
        },
        EgressTier::InternetRelay,
        &[],
        1_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("public multi-file seed_via_worker: {e:?}"),
    };
    let ep_val: serde_json::Value =
        serde_json::from_str(&seed_resp.endpoint_addr_json).unwrap_or_else(|e| panic!("ep: {e}"));
    assert_eq!(ep_val["ut_metadata"], serde_json::json!(true));
    let peer_str = ep_val["peers"][0]
        .as_str()
        .unwrap_or_else(|| panic!("missing peer"))
        .to_owned();

    // Bare BEP 52 magnet URI with NO &xl= and NO .torrent file.
    let magnet_uri = format!("magnet:?xt=urn:btmh:1220{}", imported.digests.btmh_sha256);
    let hint_json = serde_json::json!({
        "peers": [peer_str],
        "trackers": [],
        "piece_hashes_hex": [],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();

    let fetch_resp = match rt_fetch.fetch_via_worker(
        &BlobFetchRequest {
            target: magnet_uri,
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(hint_json),
            manifest: None,
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("bare magnet fetch_via_worker: {e:?}"),
    };
    assert!(rt_seed.soft_unload_seeder(&imported.digests.btmh_sha256, 2_000, &[]));

    assert_eq!(fetch_resp.files.len(), 3);
    assert_eq!(fetch_resp.manifest.name, "bundle");
    assert_eq!(
        fetch_resp.manifest.total_bytes,
        (p1.len() + p2.len()) as u64
    );
    let expected = [Vec::new(), p1, p2];
    for (cf, exp_bytes) in fetch_resp.files.iter().zip(expected.iter()) {
        let cas_file = Path::new(&fetch_resp.cas_dir).join(&cf.cas_digest);
        assert_eq!(fs::read(&cas_file).ok(), Some(exp_bytes.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cas_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_udp_tracker_discovers_seeder_and_fetches_bare_magnet_end_to_end() {
    if !bt_loopback_worker_ready(
        "live_srxd_udp_tracker_discovers_seeder_and_fetches_bare_magnet_end_to_end",
    ) {
        return;
    }
    let dir = unique_temp_dir("live-udp-tracker-magnet");
    let seed_dir = dir.join("seed");
    let fetch_dir = dir.join("fetch");
    let bundle_dir = dir.join("bundle");
    assert!(fs::create_dir_all(&seed_dir).is_ok());
    assert!(fs::create_dir_all(&fetch_dir).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("a")).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("b")).is_ok());

    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_seed = match BlobRuntime::open(seed_dir, cfg.clone()) {
        Ok(r) => r,
        Err(e) => panic!("rt_seed open: {e:?}"),
    };
    let rt_fetch = match BlobRuntime::open(fetch_dir.clone(), cfg) {
        Ok(r) => r,
        Err(e) => panic!("rt_fetch open: {e:?}"),
    };
    let audit_db = Mutex::new(
        AuditStore::open(&fetch_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    let p1: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 2))
        .map(|i| ((i * 3 + 11) % 251) as u8)
        .collect();
    let p2: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize + 2048))
        .map(|i| ((i * 17 + 5) % 251) as u8)
        .collect();
    assert!(fs::write(bundle_dir.join("a").join("empty.txt"), []).is_ok());
    assert!(fs::write(bundle_dir.join("a").join("part1.bin"), &p1).is_ok());
    assert!(fs::write(bundle_dir.join("b").join("part2.bin"), &p2).is_ok());

    let imported = match rt_seed.import_local_artifact(&BlobImportRequest {
        source_path: bundle_dir.to_string_lossy().into_owned(),
        name: "bundle".to_owned(),
        private: false,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("import directory: {e}"),
    };
    let seed_resp = match rt_seed.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 30,
            public: true,
        },
        EgressTier::InternetRelay,
        &[],
        1_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("public seed_via_worker: {e:?}"),
    };
    let ep_val: serde_json::Value =
        serde_json::from_str(&seed_resp.endpoint_addr_json).unwrap_or_else(|e| panic!("ep: {e}"));
    assert_eq!(ep_val["ut_metadata"], serde_json::json!(true));
    let seeder_addr: std::net::SocketAddr = ep_val["peers"][0]
        .as_str()
        .unwrap_or_else(|| panic!("missing peer"))
        .parse()
        .unwrap_or_else(|e| panic!("parse seeder addr: {e}"));

    // Spawn mock BEP 15 UDP tracker returning [seeder_addr, 169.254.169.254:6881].
    let udp_sock =
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind udp: {e}"));
    let _ = udp_sock.set_read_timeout(Some(Duration::from_secs(5)));
    let tracker_addr = udp_sock
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let seeder_octets = match seeder_addr.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(_) => panic!("expected IPv4 loopback seeder"),
    };
    let seeder_port = seeder_addr.port();
    let tracker_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        let Ok((n, src)) = udp_sock.recv_from(&mut buf) else {
            return;
        };
        if n != 16 {
            return;
        }
        let mut cresp = [0u8; 16];
        cresp[0..4].copy_from_slice(&0u32.to_be_bytes());
        cresp[4..8].copy_from_slice(&buf[12..16]);
        cresp[8..16].copy_from_slice(&0x1111_2222_3333_4444u64.to_be_bytes());
        let _ = udp_sock.send_to(&cresp, src);

        let Ok((n2, src2)) = udp_sock.recv_from(&mut buf) else {
            return;
        };
        if n2 != 98 {
            return;
        }
        let mut aresp = vec![0u8; 20];
        aresp[0..4].copy_from_slice(&1u32.to_be_bytes());
        aresp[4..8].copy_from_slice(&buf[12..16]);
        aresp[8..12].copy_from_slice(&60u32.to_be_bytes());
        aresp.extend_from_slice(&seeder_octets);
        aresp.extend_from_slice(&seeder_port.to_be_bytes());
        aresp.extend_from_slice(&[169, 254, 169, 254]);
        aresp.extend_from_slice(&6881u16.to_be_bytes());
        let _ = udp_sock.send_to(&aresp, src2);
    });

    // Zero hardcoded peers: discovery must flow UDP tracker -> ut_metadata -> BEP 52 pieces.
    let magnet_uri = format!("magnet:?xt=urn:btmh:1220{}", imported.digests.btmh_sha256);
    let hint_json = serde_json::json!({
        "peers": [],
        "trackers": [format!("udp://{tracker_addr}/announce?token=secret")],
        "piece_hashes_hex": [],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();

    let fetch_resp = match rt_fetch.fetch_via_worker(
        &BlobFetchRequest {
            target: magnet_uri,
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(hint_json),
            manifest: None,
        },
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("udp tracker bare magnet fetch_via_worker: {e:?}"),
    };
    let _ = tracker_thread.join();
    assert!(rt_seed.soft_unload_seeder(&imported.digests.btmh_sha256, 2_000, &[]));

    assert_eq!(fetch_resp.files.len(), 3);
    assert_eq!(fetch_resp.manifest.name, "bundle");
    assert_eq!(
        fetch_resp.manifest.total_bytes,
        (p1.len() + p2.len()) as u64
    );
    let expected = [Vec::new(), p1, p2];
    for (cf, exp_bytes) in fetch_resp.files.iter().zip(expected.iter()) {
        let cas_file = Path::new(&fetch_resp.cas_dir).join(&cf.cas_digest);
        assert_eq!(fs::read(&cas_file).ok(), Some(exp_bytes.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cas_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }
    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    let ext = events[0].payload_jcs.as_str();
    assert!(ext.contains("\"ssrf_tracker_blocks\":1"), "ext={ext}");
    assert!(!ext.contains("token=secret"), "ext leaked secret: {ext}");
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_iroh_private_multi_file_directory_pointer_fetch_and_reexport() {
    if !blob_worker_ready("live_srxd_iroh_private_multi_file_directory_pointer_fetch_and_reexport")
    {
        return;
    }
    let dir = unique_temp_dir("live-iroh-multi-cuj1");
    let alice_dir = dir.join("alice");
    let bob_dir = dir.join("bob");
    let bundle_dir = dir.join("eval-corpus");
    assert!(fs::create_dir_all(&alice_dir).is_ok());
    assert!(fs::create_dir_all(&bob_dir).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("a")).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("b")).is_ok());

    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_alice = match BlobRuntime::open(alice_dir, cfg.clone()) {
        Ok(r) => r,
        Err(e) => panic!("rt_alice open: {e:?}"),
    };
    let rt_bob = match BlobRuntime::open(bob_dir.clone(), cfg) {
        Ok(r) => r,
        Err(e) => panic!("rt_bob open: {e:?}"),
    };
    let audit_db = Mutex::new(
        AuditStore::open(&bob_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    let p1: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize * 2))
        .map(|i| ((i * 7 + 13) % 251) as u8)
        .collect();
    let p2: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize + 3072))
        .map(|i| ((i * 19 + 9) % 251) as u8)
        .collect();
    assert!(fs::write(bundle_dir.join("a").join("empty.txt"), []).is_ok());
    assert!(fs::write(bundle_dir.join("a").join("part1.bin"), &p1).is_ok());
    assert!(fs::write(bundle_dir.join("b").join("part2.bin"), &p2).is_ok());

    let imported = match rt_alice.import_local_artifact(&BlobImportRequest {
        source_path: bundle_dir.to_string_lossy().into_owned(),
        name: "eval-corpus".to_owned(),
        private: true,
        artifact_kind: BlobArtifactKind::Dataset,
        sign_sshsig: false,
    }) {
        Ok(m) => m,
        Err(e) => panic!("alice import directory: {e}"),
    };
    assert_eq!(imported.file_count, 3);
    assert!(imported.private);
    let meta_b3_hex = imported
        .torrent_meta_blake3
        .clone()
        .unwrap_or_else(|| panic!("missing torrent_meta_blake3"));

    let pointer_toml = srx_kernel::collab::encode_blob_pointer_toml(&imported)
        .unwrap_or_else(|e| panic!("encode_blob_pointer_toml: {e}"));
    assert!(pointer_toml.len() <= srx_proto::MAX_BLOB_POINTER_BYTES);
    let pointer_path = dir.join("eval-corpus.toml");
    assert!(fs::write(&pointer_path, &pointer_toml).is_ok());

    let trace_bytes = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    let ext_bytes = srx_proto::encode_ext_tlv(&[srx_proto::ExtTlvEntry {
        tag: srx_proto::EXT_TAG_TRACE_CTX,
        flags: 0,
        value: trace_bytes.to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let seed_resp = match rt_alice.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256.clone(),
            oneshot: false,
            idle_timeout_s: 30,
            public: false,
        },
        EgressTier::LanVpnMesh,
        &ext_bytes,
        1_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("alice iroh-private multi-file seed_via_worker: {e:?}"),
    };

    let fetch_resp = match rt_bob.fetch_via_worker(
        &BlobFetchRequest {
            target: pointer_path.to_string_lossy().into_owned(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: Some(seed_resp.endpoint_addr_json),
            manifest: None,
        },
        EgressTier::LanVpnMesh,
        &audit_db,
        &ext_bytes,
        2_000,
        false,
    ) {
        Ok(r) => r,
        Err(e) => panic!("bob iroh-private pointer fetch_via_worker: {e:?}"),
    };
    assert!(rt_alice.soft_unload_seeder(&imported.digests.btmh_sha256, 2_000, &ext_bytes));

    assert_eq!(fetch_resp.files.len(), 3);
    assert_eq!(
        fetch_resp.trace_ctx_hex.as_deref(),
        Some("112233445566778899aabbccddeeff00")
    );
    let expected = [Vec::new(), p1, p2];
    for (cf, exp_bytes) in fetch_resp.files.iter().zip(expected.iter()) {
        let cas_file = Path::new(&fetch_resp.cas_dir).join(&cf.cas_digest);
        assert_eq!(fs::read(&cas_file).ok(), Some(exp_bytes.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cas_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }
    let bob_meta_cas = Path::new(&fetch_resp.cas_dir).join(&meta_b3_hex);
    assert!(bob_meta_cas.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&bob_meta_cas)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }

    let export_out = dir.join("bob-export.torrent");
    let exported = match rt_bob.export_torrent(&BlobExportRequest {
        name: imported.digests.btmh_sha256.clone(),
        out_path: export_out.to_string_lossy().into_owned(),
        public: false,
    }) {
        Ok(r) => r,
        Err(e) => panic!("bob export_torrent: {e}"),
    };
    assert_eq!(exported.btmh_sha256, imported.digests.btmh_sha256);
    let raw_exported = fs::read(&export_out).unwrap_or_else(|e| panic!("read export: {e}"));
    let parsed_export = srx_kernel::collab::bencode::parse_bep52_torrent(&raw_exported)
        .unwrap_or_else(|e| panic!("parse export: {e}"));
    assert!(parsed_export.private);
    assert_eq!(parsed_export.files.len(), 3);

    let audit_guard = audit_db.lock().unwrap_or_else(|_| panic!("audit lock"));
    let events = audit_guard
        .recent_events(10, Some(AuditCategory::BlobTransfer))
        .unwrap_or_else(|e| panic!("recent_events: {e}"));
    assert_eq!(events.len(), 1);
    let ext = events[0].payload_jcs.as_str();
    assert!(ext.contains("\"dht_packets_sent\":0"), "ext={ext}");
    assert!(ext.contains("\"pex_peers_exchanged\":0"), "ext={ext}");
    assert!(ext.contains("\"lsd_packets_sent\":0"), "ext={ext}");
    assert_eq!(audit_guard.verify_chain(1, None), Ok(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_webseed_allowlist_strips_untrusted_and_enforces_srx_proxy_ssrf() {
    use srx_kernel::collab::bencode::{
        Bep52FileEntry, Bep52TorrentHints, compute_bep52_file_piece_hashes,
        encode_bep52_torrent_v2_with_hints,
    };
    use srxd::blob::resolve_proxy_bin;

    let dir = unique_temp_dir("webseed-allowlist-ssrf");
    let piece_len = 16_384u32;
    let payload: Vec<u8> = (0..(piece_len as usize * 2))
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let (pieces_root_opt, piece_hashes) = compute_bep52_file_piece_hashes(&payload, piece_len)
        .unwrap_or_else(|e| panic!("piece hashes: {e}"));
    let pieces_root = pieces_root_opt.unwrap_or_else(|| panic!("missing pieces_root"));
    let entries = vec![Bep52FileEntry {
        rel_path: "model.bin".to_owned(),
        byte_len: payload.len() as u64,
        pieces_root: Some(pieces_root),
    }];
    let mut layers = std::collections::BTreeMap::new();
    layers.insert(pieces_root, piece_hashes);
    let hints = Bep52TorrentHints {
        trackers: Vec::new(),
        webseeds: vec!["https://127.0.0.1:443/weights/model.bin".to_owned()],
    };
    let torrent_bytes = encode_bep52_torrent_v2_with_hints(
        "model.bin",
        false,
        piece_len,
        &entries,
        &layers,
        &hints,
    )
    .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let torrent_path = dir.join("model.torrent");
    fs::write(&torrent_path, &torrent_bytes).unwrap_or_else(|e| panic!("write torrent: {e}"));

    let audit_db = Mutex::new(
        AuditStore::open_in_memory(BreakerConfig::default())
            .unwrap_or_else(|e| panic!("audit open: {e}")),
    );
    let req = BlobFetchRequest {
        target: torrent_path.to_string_lossy().into_owned(),
        to_model: false,
        seed_after: false,
        approval_receipt_id: None,
        peer_addr_json: None,
        manifest: None,
    };

    // 1. Default empty allowed_webseed_hosts strips untrusted WebSeed -> V2WirePeersUnsupported.
    let default_dir = dir.join("default");
    let allow_dir = dir.join("allow");
    fs::create_dir_all(&default_dir).unwrap_or_else(|e| panic!("mkdir default: {e}"));
    fs::create_dir_all(&allow_dir).unwrap_or_else(|e| panic!("mkdir allow: {e}"));
    let rt_default = BlobRuntime::open(default_dir, BlobConfig::default())
        .unwrap_or_else(|e| panic!("rt_default: {e}"));
    let err_default = rt_default.fetch_via_worker(
        &req,
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        1_000,
        false,
    );
    assert_eq!(err_default, Err(BlobError::V2WirePeersUnsupported));

    // 2. Allowlisted host under LanVpnMesh still fails closed for public torrent.
    let allow_cfg = BlobConfig {
        allowed_webseed_hosts: vec!["127.0.0.1".to_owned()],
        ..BlobConfig::default()
    };
    let rt_allow =
        BlobRuntime::open(allow_dir, allow_cfg).unwrap_or_else(|e| panic!("rt_allow: {e}"));
    let err_lan =
        rt_allow.fetch_via_worker(&req, EgressTier::LanVpnMesh, &audit_db, &[], 2_000, false);
    assert!(
        matches!(err_lan, Err(BlobError::PolicyDenied(_))),
        "expected PolicyDenied under LanVpnMesh, got {err_lan:?}"
    );

    // 3. Under InternetRelay with live srx-proxy, spec schema succeeds and SSRF blocks ipv4_loopback.
    if resolve_proxy_bin().is_err() {
        eprintln!("skipping live srx-proxy webseed test: srx-proxy binary not built");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let err_ssrf = rt_allow.fetch_via_worker(
        &req,
        EgressTier::InternetRelay,
        &audit_db,
        &[],
        3_000,
        false,
    );
    assert!(
        matches!(err_ssrf, Err(BlobError::SsrfBlocked(ref m)) if m.contains("loopback")),
        "expected SsrfBlocked(loopback) from srx-proxy, got {err_ssrf:?}"
    );

    let cas_dir = dir.join("allow").join("blobs").join("blake3");
    let cas_entries = fs::read_dir(&cas_dir).map(|rd| rd.count()).unwrap_or(0);
    assert_eq!(cas_entries, 0, "blocked webseed must leave CAS empty");

    let staging_dir = dir.join("allow").join("blobs").join(".staging");
    let leftover = fs::read_dir(&staging_dir).map(|rd| rd.count()).unwrap_or(0);
    assert_eq!(leftover, 0, "staging dir must be cleaned after SSRF block");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn import_with_sign_sshsig_signs_and_enforces_inv12b_and_hint_stripping() {
    use srx_kernel::collab::bencode::{
        Bep52FileEntry, Bep52TorrentHints, compute_bep52_file_piece_hashes,
        encode_bep52_torrent_v2_with_hints,
    };
    use srx_kernel::collab::encode_blob_pointer_toml;

    let dir = unique_temp_dir("sshsig-inv12b");
    let alice_dir = dir.join("alice");
    let bob_dir = dir.join("bob");
    let src_dir = dir.join("src");
    fs::create_dir_all(&alice_dir).unwrap_or_else(|e| panic!("mkdir alice: {e}"));
    fs::create_dir_all(&bob_dir).unwrap_or_else(|e| panic!("mkdir bob: {e}"));
    fs::create_dir_all(src_dir.join("bundle")).unwrap_or_else(|e| panic!("mkdir bundle: {e}"));

    let single_src = src_dir.join("single.bin");
    fs::write(&single_src, vec![0x5Au8; 16_384]).unwrap_or_else(|e| panic!("write single: {e}"));
    fs::write(src_dir.join("bundle/a.bin"), vec![0x11u8; 8_192])
        .unwrap_or_else(|e| panic!("write a: {e}"));
    fs::write(src_dir.join("bundle/b.bin"), vec![0x22u8; 8_192])
        .unwrap_or_else(|e| panic!("write b: {e}"));

    let rt_alice = BlobRuntime::open(alice_dir.clone(), BlobConfig::default())
        .unwrap_or_else(|e| panic!("{e}"));
    let bob_cfg = BlobConfig {
        allowed_webseed_hosts: vec!["allowed.example".to_owned()],
        ..BlobConfig::default()
    };
    let rt_bob = BlobRuntime::open(bob_dir, bob_cfg).unwrap_or_else(|e| panic!("{e}"));

    let single_m = rt_alice
        .import_local_artifact(&BlobImportRequest {
            source_path: single_src.to_string_lossy().into_owned(),
            name: "single.bin".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: true,
        })
        .unwrap_or_else(|e| panic!("import single: {e}"));
    let dir_m = rt_alice
        .import_local_artifact(&BlobImportRequest {
            source_path: src_dir.join("bundle").to_string_lossy().into_owned(),
            name: "bundle".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: true,
        })
        .unwrap_or_else(|e| panic!("import dir: {e}"));

    assert!(
        single_m
            .sshsig
            .as_deref()
            .is_some_and(|s| s.contains("-----BEGIN SSH SIGNATURE-----"))
    );
    assert!(
        dir_m
            .sshsig
            .as_deref()
            .is_some_and(|s| s.contains("-----BEGIN SSH SIGNATURE-----"))
    );

    let key_path = alice_dir.join("blobs").join("blob_signing.key");
    assert!(key_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o600);
    }

    assert_eq!(rt_alice.verify_pointer_sshsig(&single_m, &[]), Ok(()));
    assert_eq!(rt_alice.verify_pointer_sshsig(&dir_m, &[]), Ok(()));
    let mut bad_m = single_m.clone();
    bad_m.total_bytes = bad_m.total_bytes.saturating_add(1);
    assert_eq!(
        rt_alice.verify_pointer_sshsig(&bad_m, &[]),
        Err(BlobError::PointerEquivocation)
    );

    let alice_vk = rt_alice
        .signing_verifying_key()
        .unwrap_or_else(|e| panic!("vk: {e}"))
        .unwrap_or_else(|| panic!("missing vk"));

    // Write signed.toml with untrusted hints (excluded from SSHSIG JCS), unsigned.toml, tampered.toml.
    let mut signed_with_hints = single_m.clone();
    signed_with_hints.hints = BlobHints {
        trackers: vec!["https://attacker.example/announce?token=leak".to_owned()],
        webseeds: vec!["https://evil.example/a.bin".to_owned()],
    };
    let signed_path = dir.join("signed.toml");
    fs::write(
        &signed_path,
        encode_blob_pointer_toml(&signed_with_hints).unwrap_or_else(|e| panic!("enc signed: {e}")),
    )
    .unwrap_or_else(|e| panic!("write signed: {e}"));

    let mut unsigned_with_hints = signed_with_hints.clone();
    unsigned_with_hints.sshsig = None;
    let unsigned_path = dir.join("unsigned.toml");
    fs::write(
        &unsigned_path,
        encode_blob_pointer_toml(&unsigned_with_hints)
            .unwrap_or_else(|e| panic!("enc unsigned: {e}")),
    )
    .unwrap_or_else(|e| panic!("write unsigned: {e}"));

    let mut tampered = signed_with_hints;
    tampered.total_bytes = tampered.total_bytes.saturating_add(1);
    let tampered_path = dir.join("tampered.toml");
    fs::write(
        &tampered_path,
        encode_blob_pointer_toml(&tampered).unwrap_or_else(|e| panic!("enc tampered: {e}")),
    )
    .unwrap_or_else(|e| panic!("write tampered: {e}"));

    let policy = CedarPolicyEngine::new([0u8; 32]).unwrap_or_else(|e| panic!("cedar: {e}"));

    let exp_unsigned = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: unsigned_path.to_string_lossy().into_owned(),
            },
            "Agent",
            false,
            &[alice_vk],
            EgressTier::LanVpnMesh,
            &policy,
            1_000,
        )
        .unwrap_or_else(|e| panic!("explain unsigned: {e}"));
    assert!(!exp_unsigned.allowed);
    assert_eq!(exp_unsigned.reason, "inv-12b-blob-nonhuman-trust");
    assert_eq!(exp_unsigned.stripped_hints, 2);

    let exp_signed = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: signed_path.to_string_lossy().into_owned(),
            },
            "Agent",
            false,
            &[alice_vk],
            EgressTier::LanVpnMesh,
            &policy,
            2_000,
        )
        .unwrap_or_else(|e| panic!("explain signed: {e}"));
    // Valid SSHSIG clears inv-12b and hits inv-5 @advice("require_approval") until human-approved.
    assert!(!exp_signed.allowed);
    assert_eq!(exp_signed.reason, "require_approval");
    assert_eq!(exp_signed.stripped_hints, 2);

    let exp_signed_approved = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: signed_path.to_string_lossy().into_owned(),
            },
            "Agent",
            true,
            &[alice_vk],
            EgressTier::LanVpnMesh,
            &policy,
            2_500,
        )
        .unwrap_or_else(|e| panic!("explain signed approved: {e}"));
    assert!(exp_signed_approved.allowed, "got {exp_signed_approved:?}");
    assert_eq!(exp_signed_approved.stripped_hints, 2);

    let exp_airgap = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: signed_path.to_string_lossy().into_owned(),
            },
            "Agent",
            false,
            &[alice_vk],
            EgressTier::AirgapLocal,
            &policy,
            3_000,
        )
        .unwrap_or_else(|e| panic!("explain airgap: {e}"));
    assert!(!exp_airgap.allowed);
    assert_eq!(exp_airgap.reason, "inv-12a-blob-airgap-forbid");

    let exp_tampered = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: tampered_path.to_string_lossy().into_owned(),
            },
            "Agent",
            false,
            &[alice_vk],
            EgressTier::LanVpnMesh,
            &policy,
            4_000,
        )
        .unwrap_or_else(|e| panic!("explain tampered: {e}"));
    assert!(!exp_tampered.allowed);
    assert_eq!(exp_tampered.reason, "inv-12b-blob-nonhuman-trust");

    // Public .torrent with 1 tracker + 1 allowlisted WebSeed + 1 unallowlisted WebSeed -> 2 stripped.
    let payload = vec![0x33u8; 16_384];
    let (root_opt, piece_hashes) =
        compute_bep52_file_piece_hashes(&payload, 16_384).unwrap_or_else(|e| panic!("hashes: {e}"));
    let root = root_opt.unwrap_or_else(|| panic!("missing root"));
    let entries = vec![Bep52FileEntry {
        rel_path: "f.bin".to_owned(),
        byte_len: payload.len() as u64,
        pieces_root: Some(root),
    }];
    let mut layers = std::collections::BTreeMap::new();
    layers.insert(root, piece_hashes);
    let hints = Bep52TorrentHints {
        trackers: vec!["https://tracker.example/announce".to_owned()],
        webseeds: vec![
            "https://allowed.example/f.bin".to_owned(),
            "https://evil.example/f.bin".to_owned(),
        ],
    };
    let torrent =
        encode_bep52_torrent_v2_with_hints("f.bin", false, 16_384, &entries, &layers, &hints)
            .unwrap_or_else(|e| panic!("enc torrent: {e}"));
    let torrent_path = dir.join("public.torrent");
    fs::write(&torrent_path, torrent).unwrap_or_else(|e| panic!("write torrent: {e}"));

    let exp_torrent = rt_bob
        .explain_target(
            &BlobExplainRequest {
                target: torrent_path.to_string_lossy().into_owned(),
            },
            EgressTier::LanVpnMesh,
            &policy,
            5_000,
        )
        .unwrap_or_else(|e| panic!("explain torrent: {e}"));
    assert!(!exp_torrent.allowed);
    assert_eq!(exp_torrent.reason, "inv-12c-blob-public-gate");
    assert_eq!(exp_torrent.stripped_hints, 2);

    // Invalid principal_type and control/BiDi targets fail closed.
    for bad_principal in ["Admin", "agent", ""] {
        let exp_bad = rt_bob
            .explain_target_with_context(
                &BlobExplainRequest {
                    target: signed_path.to_string_lossy().into_owned(),
                },
                bad_principal,
                false,
                &[alice_vk],
                EgressTier::LanVpnMesh,
                &policy,
                6_000,
            )
            .unwrap_or_else(|e| panic!("explain bad principal: {e}"));
        assert!(!exp_bad.allowed);
        assert_eq!(exp_bad.reason, "invalid_principal_type");
    }
    let exp_bidi = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: "https://example.com/\u{202e}evil.torrent".to_owned(),
            },
            "User",
            false,
            &[],
            EgressTier::LanVpnMesh,
            &policy,
            6_100,
        )
        .unwrap_or_else(|e| panic!("explain bidi target: {e}"));
    assert!(!exp_bidi.allowed);
    assert_eq!(exp_bidi.reason, "invalid_target");

    // Weak/zero extra trusted key fails closed in verify_pointer_sshsig.
    let mut weak_bytes = [0u8; 32];
    weak_bytes[0] = 1; // Ed25519 identity point (order 1).
    let weak_vk =
        ed25519_dalek::VerifyingKey::from_bytes(&weak_bytes).unwrap_or_else(|e| panic!("{e}"));
    let signed_manifest = srx_kernel::collab::parse_blob_pointer_toml(
        &fs::read_to_string(&signed_path).unwrap_or_else(|e| panic!("read signed: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse signed: {e}"));
    assert!(matches!(
        rt_bob.verify_pointer_sshsig(&signed_manifest, &[weak_vk]),
        Err(BlobError::PointerEquivocation)
    ));

    // Uppercase .TOML and .TORRENT extensions are gated identically to lowercase.
    // Use distinct stems so case-insensitive filesystems (APFS) do not truncate on self-copy.
    let upper_toml = dir.join("SIGNED_COPY.TOML");
    fs::copy(&signed_path, &upper_toml).unwrap_or_else(|e| panic!("copy upper toml: {e}"));
    let exp_upper_toml = rt_bob
        .explain_target_with_context(
            &BlobExplainRequest {
                target: upper_toml.to_string_lossy().into_owned(),
            },
            "Agent",
            false,
            &[alice_vk],
            EgressTier::LanVpnMesh,
            &policy,
            6_200,
        )
        .unwrap_or_else(|e| panic!("explain upper toml: {e}"));
    assert_eq!(exp_upper_toml.reason, "require_approval");
    assert_eq!(exp_upper_toml.stripped_hints, 2);

    let upper_torrent = dir.join("PUBLIC_COPY.TORRENT");
    fs::copy(&torrent_path, &upper_torrent).unwrap_or_else(|e| panic!("copy upper torrent: {e}"));
    let exp_upper_torrent = rt_bob
        .explain_target(
            &BlobExplainRequest {
                target: upper_torrent.to_string_lossy().into_owned(),
            },
            EgressTier::LanVpnMesh,
            &policy,
            6_300,
        )
        .unwrap_or_else(|e| panic!("explain upper torrent: {e}"));
    assert_eq!(exp_upper_torrent.reason, "inv-12c-blob-public-gate");
    assert_eq!(exp_upper_torrent.stripped_hints, 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_have_blob_room_discovery_multi_file_e2e() {
    if !blob_worker_ready("live_srxd_have_blob_room_discovery_multi_file_e2e") {
        return;
    }
    let dir = unique_temp_dir("live-have-blob-room-e2e");
    let alice_dir = dir.join("alice");
    let bob_dir = dir.join("bob");
    let charlie_dir = dir.join("charlie");
    let bundle_dir = dir.join("room-bundle");
    assert!(fs::create_dir_all(&alice_dir).is_ok());
    assert!(fs::create_dir_all(&bob_dir).is_ok());
    assert!(fs::create_dir_all(&charlie_dir).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("alpha")).is_ok());
    assert!(fs::create_dir_all(bundle_dir.join("beta")).is_ok());

    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_alice = BlobRuntime::open(alice_dir, cfg.clone())
        .unwrap_or_else(|e| panic!("rt_alice open: {e:?}"));
    let rt_bob = BlobRuntime::open(bob_dir.clone(), cfg.clone())
        .unwrap_or_else(|e| panic!("rt_bob open: {e:?}"));
    let rt_charlie =
        BlobRuntime::open(charlie_dir, cfg).unwrap_or_else(|e| panic!("rt_charlie open: {e:?}"));
    let audit_db = Mutex::new(
        AuditStore::open(&bob_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("AuditStore: {e}")),
    );

    let p1: Vec<u8> = (0..(MIN_BLOB_PIECE_LENGTH as usize + 512))
        .map(|i| ((i * 11 + 3) % 251) as u8)
        .collect();
    let p2: Vec<u8> = (0..4096).map(|i| ((i * 23 + 17) % 251) as u8).collect();
    assert!(fs::write(bundle_dir.join("alpha").join("one.bin"), &p1).is_ok());
    assert!(fs::write(bundle_dir.join("beta").join("two.bin"), &p2).is_ok());

    let imported_a = rt_alice
        .import_local_artifact(&BlobImportRequest {
            source_path: bundle_dir.to_string_lossy().into_owned(),
            name: "room-bundle".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: false,
        })
        .unwrap_or_else(|e| panic!("alice import dir: {e}"));
    assert_eq!(imported_a.file_count, 2);

    let pointer_toml = srx_kernel::collab::encode_blob_pointer_toml(&imported_a)
        .unwrap_or_else(|e| panic!("encode pointer: {e}"));
    let pointer_path = dir.join("room-bundle.toml");
    assert!(fs::write(&pointer_path, &pointer_toml).is_ok());

    // Charlie imports and seeds a completely different single-file artifact.
    let other_file = dir.join("other.bin");
    assert!(fs::write(&other_file, b"charlie-unrelated-blob").is_ok());
    let imported_c = rt_charlie
        .import_local_artifact(&BlobImportRequest {
            source_path: other_file.to_string_lossy().into_owned(),
            name: "other.bin".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: false,
        })
        .unwrap_or_else(|e| panic!("charlie import: {e}"));

    let ext_bytes = srx_proto::encode_ext_tlv(&[srx_proto::ExtTlvEntry {
        tag: srx_proto::EXT_TAG_TRACE_CTX,
        flags: 0,
        value: [0xABu8; 16].to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let seed_c = rt_charlie
        .seed_via_worker(
            &BlobSeedRequest {
                name: imported_c.digests.btmh_sha256.clone(),
                oneshot: false,
                idle_timeout_s: 30,
                public: false,
            },
            EgressTier::LanVpnMesh,
            &ext_bytes,
            1_000,
            false,
        )
        .unwrap_or_else(|e| panic!("charlie seed: {e:?}"));
    let seed_a = rt_alice
        .seed_via_worker(
            &BlobSeedRequest {
                name: imported_a.digests.btmh_sha256.clone(),
                oneshot: false,
                idle_timeout_s: 30,
                public: false,
            },
            EgressTier::LanVpnMesh,
            &ext_bytes,
            1_100,
            false,
        )
        .unwrap_or_else(|e| panic!("alice seed: {e:?}"));

    // Strip bundle_index_blake3 from Alice's hint so Bob MUST discover it via HAVE_BLOB_ALPN.
    let alice_val: serde_json::Value = serde_json::from_str(&seed_a.endpoint_addr_json)
        .unwrap_or_else(|e| panic!("parse alice seed addr: {e}"));
    let alice_raw_addr = alice_val
        .get("endpoint_addr")
        .unwrap_or_else(|| panic!("missing endpoint_addr in alice seed json"))
        .to_string();
    let room_peers_json = format!(
        r#"{{"room_peers":[{},{alice_raw_addr}]}}"#,
        seed_c.endpoint_addr_json
    );
    assert!(!room_peers_json.contains("bundle_index_blake3"));

    let fetch_resp = rt_bob
        .fetch_via_worker(
            &BlobFetchRequest {
                target: pointer_path.to_string_lossy().into_owned(),
                to_model: false,
                seed_after: false,
                approval_receipt_id: None,
                peer_addr_json: Some(room_peers_json),
                manifest: None,
            },
            EgressTier::LanVpnMesh,
            &audit_db,
            &ext_bytes,
            2_000,
            false,
        )
        .unwrap_or_else(|e| panic!("bob room-discovery fetch: {e:?}"));

    assert!(rt_alice.soft_unload_seeder(&imported_a.digests.btmh_sha256, 2_000, &ext_bytes));
    assert!(rt_charlie.soft_unload_seeder(&imported_c.digests.btmh_sha256, 2_000, &ext_bytes));

    assert_eq!(fetch_resp.files.len(), 2);
    let expected = [p1, p2];
    for (cf, exp_bytes) in fetch_resp.files.iter().zip(expected.iter()) {
        let cas_file = Path::new(&fetch_resp.cas_dir).join(&cf.cas_digest);
        assert_eq!(fs::read(&cas_file).ok(), Some(exp_bytes.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cas_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_background_io_critical_pressure_soft_unloads_seeders_and_spares_llm() {
    if !blob_worker_ready(
        "live_srxd_background_io_critical_pressure_soft_unloads_seeders_and_spares_llm",
    ) {
        return;
    }
    use srx_kernel::{
        LeaseState, PressureLevel, ResourceLeaseBroker, ResourcePriority, ResourceRequest, WorkerId,
    };
    use srx_store::KernelStore;
    use std::sync::Arc;
    use uuid::Uuid;

    let dir = unique_temp_dir("bg-io-critical-evict");
    let alice_dir = dir.join("alice");
    assert!(fs::create_dir_all(&alice_dir).is_ok());

    let kernel = KernelStore::open(&dir.join("srx-kernel.db"))
        .unwrap_or_else(|e| panic!("open KernelStore: {e}"));
    kernel.set_host_budget_bytes(6_979_321_856);
    let now_ns = 1_000_000_000i64;
    let llm_worker = WorkerId(Uuid::from_bytes(srx_proto::WORKER_ID_LLM_LOCAL_BYTES));
    let blob_worker = WorkerId(Uuid::from_bytes(WORKER_ID_BLOB_IROH_BYTES));
    let llm_grant = kernel
        .request_slot(
            &ResourceRequest {
                holder_id: llm_worker,
                task_id: None,
                priority: ResourcePriority::Foreground,
                cpu_rss_bytes: 4 * 1024 * 1024 * 1024,
                gpu_vram_bytes: 0,
                codec_slots: 0,
                ttl_ns: 300 * 1_000_000_000,
                parent_grant_id: None,
                enqueued_ns: now_ns,
                pid: None,
                single_gpu_cap: false,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("request llm grant: {e}"))
        .unwrap_or_else(|| panic!("expected llm grant"));

    let kernel_db = Arc::new(Mutex::new(kernel));
    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt_alice = BlobRuntime::open_with_broker(alice_dir, cfg, Arc::clone(&kernel_db))
        .unwrap_or_else(|e| panic!("open BlobRuntime with broker: {e}"));

    let payload = dir.join("weights.bin");
    assert!(fs::write(&payload, b"background-io-lease-eviction-payload").is_ok());
    let imported = rt_alice
        .import_local_artifact(&BlobImportRequest {
            source_path: payload.to_string_lossy().into_owned(),
            name: "weights.bin".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: false,
        })
        .unwrap_or_else(|e| panic!("import: {e}"));

    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: [0x5Au8; 16].to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let seed_resp = rt_alice
        .seed_via_worker(
            &BlobSeedRequest {
                name: imported.digests.btmh_sha256.clone(),
                oneshot: false,
                idle_timeout_s: 30,
                public: false,
            },
            EgressTier::LanVpnMesh,
            &ext_bytes,
            now_ns + 100,
            false,
        )
        .unwrap_or_else(|e| panic!("seed_via_worker: {e:?}"));
    assert_eq!(rt_alice.active_seeder_count(), 1);

    let active_before = kernel_db
        .lock()
        .unwrap_or_else(|_| panic!("kernel lock"))
        .list_active_grants(now_ns + 500)
        .unwrap_or_else(|e| panic!("list_active_grants: {e}"));
    assert_eq!(active_before.len(), 2);
    let bg_grant = active_before
        .iter()
        .find(|g| g.holder_id == blob_worker)
        .unwrap_or_else(|| panic!("expected BackgroundIo blob grant"));
    assert_eq!(bg_grant.effective_priority, ResourcePriority::BackgroundIo);
    assert_eq!(bg_grant.cpu_rss_bytes, 24 * 1024 * 1024);

    // First Critical revokes ONLY BackgroundIo, sparing Foreground local LLM.
    let revoked = kernel_db
        .lock()
        .unwrap_or_else(|_| panic!("kernel lock"))
        .update_pressure(PressureLevel::Critical, now_ns + 1_000)
        .unwrap_or_else(|e| panic!("update_pressure: {e}"));
    assert_eq!(revoked, vec![blob_worker]);

    let revoked_bytes: Vec<[u8; 16]> = revoked.iter().map(|w| *w.0.as_bytes()).collect();
    let unloaded =
        rt_alice.soft_unload_seeders_for_workers(&revoked_bytes, None, &ext_bytes, now_ns + 2_000);
    assert_eq!(unloaded, 1);
    assert_eq!(rt_alice.active_seeder_count(), 0);

    #[cfg(unix)]
    {
        let pid_str = seed_resp.pid.to_string();
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid_str])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "revoked seeder pid {pid_str} must have exited");
    }

    let active_after = kernel_db
        .lock()
        .unwrap_or_else(|_| panic!("kernel lock"))
        .list_active_grants(now_ns + 2_000)
        .unwrap_or_else(|e| panic!("list_active_grants after: {e}"));
    assert_eq!(active_after.len(), 1);
    assert_eq!(active_after[0].grant_id, llm_grant.grant_id);
    assert_eq!(active_after[0].state, LeaseState::Active);

    // Tightening host budget below ring_buffer_bytes (24 MiB) causes fail-closed denial.
    kernel_db
        .lock()
        .unwrap_or_else(|_| panic!("kernel lock"))
        .set_host_budget_bytes(16 * 1024 * 1024);
    let denied = rt_alice.seed_via_worker(
        &BlobSeedRequest {
            name: imported.digests.btmh_sha256,
            oneshot: false,
            idle_timeout_s: 30,
            public: false,
        },
        EgressTier::LanVpnMesh,
        &ext_bytes,
        now_ns + 3_000,
        false,
    );
    assert!(matches!(denied, Err(BlobError::PolicyDenied(_))));
    assert_eq!(rt_alice.active_seeder_count(), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn daemon_cmd_pressure_update_soft_unloads_live_blob_seeder() {
    if !blob_worker_ready("daemon_cmd_pressure_update_soft_unloads_live_blob_seeder") {
        return;
    }
    use srx_kernel::MemoryPressureSample;
    use srx_proto::rpc_kind::CMD_PRESSURE_UPDATE;
    use srx_proto::{ProtoVersion, RpcEnvelope, SocketPlane};
    use srxd::{DaemonConfig, DaemonRuntime};

    let dir = unique_temp_dir("daemon-pressure-unload");
    let state_dir = dir.join("state");
    let workspace_root = dir.join("ws");
    assert!(fs::create_dir_all(&workspace_root).is_ok());

    let cfg = DaemonConfig {
        state_dir,
        workspace_root,
        cli_overrides_jcs: Some(r#"{"egress":"LanVpnMesh","collab.blob.enabled":true}"#.to_owned()),
        safe_mode: false,
        no_plugins: true,
        install_prefix: None,
    };
    let daemon = DaemonRuntime::open(cfg).unwrap_or_else(|e| panic!("DaemonRuntime::open: {e}"));

    let payload = dir.join("artifact.bin");
    assert!(fs::write(&payload, b"daemon-cmd-pressure-update-blob").is_ok());
    let imported = daemon
        .blob
        .import_local_artifact(&BlobImportRequest {
            source_path: payload.to_string_lossy().into_owned(),
            name: "artifact.bin".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: false,
        })
        .unwrap_or_else(|e| panic!("import: {e}"));

    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: [0x33u8; 16].to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let seed_now_ns = {
        use srx_sys::OsClock;
        srx_sys::SystemClock.now_ns()
    };
    let _seed_resp = daemon
        .blob
        .seed_via_worker(
            &BlobSeedRequest {
                name: imported.digests.btmh_sha256,
                oneshot: false,
                idle_timeout_s: 30,
                public: false,
            },
            EgressTier::LanVpnMesh,
            &ext_bytes,
            seed_now_ns,
            false,
        )
        .unwrap_or_else(|e| panic!("seed_via_worker: {e:?}"));
    assert_eq!(daemon.blob.active_seeder_count(), 1);

    let sample = MemoryPressureSample {
        available_bytes: 512 * 1024 * 1024,
        total_bytes: 16 * 1024 * 1024 * 1024,
        psi_some_avg10_bps: 3000,
        cgroup_current_bytes: None,
    };
    let body_bytes =
        serde_json::to_vec(&sample).unwrap_or_else(|e| panic!("encode pressure sample: {e}"));
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind: CMD_PRESSURE_UPDATE,
        body_bytes,
        ext_bytes,
    };
    let (resp_bytes, should_shutdown) = daemon
        .handle_rpc(SocketPlane::Admin, &env)
        .unwrap_or_else(|e| panic!("CMD_PRESSURE_UPDATE: {e}"));
    assert!(!should_shutdown);

    let val: serde_json::Value =
        serde_json::from_slice(&resp_bytes).unwrap_or_else(|e| panic!("decode reply: {e}"));
    let expected_level = serde_json::to_value(srx_kernel::PressureLevel::Critical)
        .unwrap_or(serde_json::Value::Null);
    assert_eq!(val.get("level"), Some(&expected_level), "val={val}");
    assert_eq!(
        val.get("blob_seeders_unloaded").and_then(|v| v.as_u64()),
        Some(1)
    );
    let expected_revoke: serde_json::Value =
        serde_json::to_value(WORKER_ID_BLOB_IROH_BYTES).unwrap_or(serde_json::Value::Null);
    let revoke_arr = val
        .get("revoke")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("missing revoke array: {val}"));
    assert!(revoke_arr.contains(&expected_revoke), "val={val}");
    assert_eq!(daemon.blob.active_seeder_count(), 0);

    drop(daemon);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_srxd_fetch_seed_after_promotes_and_respawns_readonly_seeder_for_third_peer() {
    if !blob_worker_ready(
        "live_srxd_fetch_seed_after_promotes_and_respawns_readonly_seeder_for_third_peer",
    ) {
        return;
    }
    use srx_kernel::ResourceLeaseBroker;
    use srx_store::KernelStore;
    use std::sync::Arc;

    let dir = unique_temp_dir("fetch-seed-after");
    let alice_dir = dir.join("alice");
    let bob_dir = dir.join("bob");
    let charlie_dir = dir.join("charlie");
    assert!(fs::create_dir_all(&alice_dir).is_ok());
    assert!(fs::create_dir_all(&bob_dir).is_ok());
    assert!(fs::create_dir_all(&charlie_dir).is_ok());

    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let bob_kernel_store = KernelStore::open(&bob_dir.join("srx-kernel.db"))
        .unwrap_or_else(|e| panic!("open bob kernel: {e}"));
    bob_kernel_store.set_host_budget_bytes(6_979_321_856);
    let bob_kernel = Arc::new(Mutex::new(bob_kernel_store));
    let rt_alice =
        BlobRuntime::open(alice_dir, cfg.clone()).unwrap_or_else(|e| panic!("rt_alice open: {e}"));
    let rt_bob =
        BlobRuntime::open_with_broker(bob_dir.clone(), cfg.clone(), Arc::clone(&bob_kernel))
            .unwrap_or_else(|e| panic!("rt_bob open: {e}"));
    let rt_charlie = BlobRuntime::open(charlie_dir.clone(), cfg)
        .unwrap_or_else(|e| panic!("rt_charlie open: {e}"));

    let bob_audit = Mutex::new(
        AuditStore::open(&bob_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("bob audit: {e}")),
    );
    let charlie_audit = Mutex::new(
        AuditStore::open(&charlie_dir.join("srx-audit.db"), BreakerConfig::default())
            .unwrap_or_else(|e| panic!("charlie audit: {e}")),
    );

    let payload = b"exit-before-verify-respawn-readonly-seeder-payload".to_vec();
    let src = dir.join("shared.bin");
    assert!(fs::write(&src, &payload).is_ok());
    let imported = rt_alice
        .import_local_artifact(&BlobImportRequest {
            source_path: src.to_string_lossy().into_owned(),
            name: "shared.bin".to_owned(),
            private: true,
            artifact_kind: BlobArtifactKind::Dataset,
            sign_sshsig: false,
        })
        .unwrap_or_else(|e| panic!("alice import: {e}"));
    let root = imported.digests.btmh_sha256.clone();
    let pointer_path = dir.join("shared.toml");
    let pointer_toml = srx_kernel::collab::encode_blob_pointer_toml(&imported)
        .unwrap_or_else(|e| panic!("encode pointer: {e}"));
    assert!(fs::write(&pointer_path, &pointer_toml).is_ok());

    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: [0x77u8; 16].to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let now_ns = 2_000_000_000i64;
    let seed_a = rt_alice
        .seed_via_worker(
            &BlobSeedRequest {
                name: root.clone(),
                oneshot: false,
                idle_timeout_s: 30,
                public: false,
            },
            EgressTier::LanVpnMesh,
            &ext_bytes,
            now_ns,
            false,
        )
        .unwrap_or_else(|e| panic!("alice seed: {e:?}"));

    let bob_fetch = rt_bob
        .fetch_via_worker(
            &BlobFetchRequest {
                target: pointer_path.to_string_lossy().into_owned(),
                to_model: false,
                seed_after: true,
                approval_receipt_id: None,
                peer_addr_json: Some(seed_a.endpoint_addr_json),
                manifest: None,
            },
            EgressTier::LanVpnMesh,
            &bob_audit,
            &ext_bytes,
            now_ns + 100,
            false,
        )
        .unwrap_or_else(|e| panic!("bob fetch seed_after: {e:?}"));
    let bob_seed = bob_fetch
        .seed_session
        .unwrap_or_else(|| panic!("expected respawned seed_session on Bob"));
    assert_eq!(bob_seed.root_digest, root);
    assert_eq!(rt_bob.active_seeder_count(), 1);

    let bob_status = rt_bob.status(&BlobStatusRequest::default());
    assert_eq!(bob_status.active.len(), 1);
    assert_eq!(bob_status.active[0].root_digest, root);
    assert_eq!(bob_status.active[0].state, BlobStageState::Seeding);
    assert_eq!(bob_status.active[0].mode, BlobWorkerMode::IrohPrivate);

    // Bob's fetch BackgroundIo lease must be released; only Bob's fresh seeder lease survives.
    let bob_grants = bob_kernel
        .lock()
        .unwrap_or_else(|_| panic!("bob kernel lock"))
        .list_active_grants(now_ns + 200)
        .unwrap_or_else(|e| panic!("list bob grants: {e}"));
    assert_eq!(bob_grants.len(), 1);

    // Shut down Alice completely; Charlie must still fetch from Bob's respawned read-only seeder.
    assert!(rt_alice.soft_unload_seeder(&root, 2_000, &ext_bytes));

    let charlie_fetch = rt_charlie
        .fetch_via_worker(
            &BlobFetchRequest {
                target: pointer_path.to_string_lossy().into_owned(),
                to_model: false,
                seed_after: false,
                approval_receipt_id: None,
                peer_addr_json: Some(bob_seed.endpoint_addr_json),
                manifest: None,
            },
            EgressTier::LanVpnMesh,
            &charlie_audit,
            &ext_bytes,
            now_ns + 300,
            false,
        )
        .unwrap_or_else(|e| panic!("charlie fetch from bob: {e:?}"));
    assert_eq!(charlie_fetch.files.len(), 1);
    let charlie_cas = Path::new(&charlie_fetch.cas_dir).join(&charlie_fetch.files[0].cas_digest);
    assert_eq!(fs::read(&charlie_cas).ok(), Some(payload));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&charlie_cas)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }

    rt_bob.stop(&BlobStopRequest { id: root });
    assert_eq!(rt_bob.active_seeder_count(), 0);
    assert!(
        rt_bob
            .status(&BlobStatusRequest::default())
            .active
            .is_empty()
    );
    let bob_grants_after = bob_kernel
        .lock()
        .unwrap_or_else(|_| panic!("bob kernel lock"))
        .list_active_grants(now_ns + 400)
        .unwrap_or_else(|e| panic!("list bob grants after: {e}"));
    assert!(bob_grants_after.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_staged_to_model_stages_multifile_safetensors_bundle_with_bep52_checks() {
    use sha2::{Digest, Sha256};
    use srx_kernel::collab::bencode::Bep52FileEntry;

    let dir = unique_temp_dir("st-bundle");
    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt = BlobRuntime::open(dir.clone(), cfg).unwrap_or_else(|e| panic!("open rt: {e}"));
    let audit = AuditStore::open(&dir.join("srx-audit.db"), BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let now_ns = 1_735_000_000_000_000_000i64;
    let piece_len = MIN_BLOB_PIECE_LENGTH as usize;

    let make_report = |files_spec: &[(&str, Vec<u8>)]| {
        let job_dir = rt.staging_root().join(format!(
            "job-st-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        assert!(fs::create_dir_all(&job_dir).is_ok());
        let mut whole_b3 = blake3::Hasher::new();
        let mut whole_sha = Sha256::new();
        let mut total_bytes = 0u64;
        let mut staged_files = Vec::new();
        let mut bep52_files = Vec::new();
        for (idx, (rel, bytes)) in files_spec.iter().enumerate() {
            let slot = job_dir.join(format!("{idx}.part"));
            assert!(fs::write(&slot, bytes).is_ok());
            whole_b3.update(bytes);
            whole_sha.update(bytes);
            total_bytes += bytes.len() as u64;
            let root = compute_bep52_merkle_root(bytes, piece_len);
            bep52_files.push(Bep52FileEntry {
                rel_path: (*rel).to_owned(),
                byte_len: bytes.len() as u64,
                pieces_root: if bytes.is_empty() { None } else { Some(root) },
            });
            staged_files.push(StagedBlobFile {
                file_idx: idx as u32,
                rel_path: (*rel).to_owned(),
                staging_slot: slot.to_string_lossy().into_owned(),
                byte_len: bytes.len() as u64,
            });
        }
        let btmh_hex = files_spec
            .first()
            .map(|(_, b)| {
                compute_bep52_merkle_root(b, piece_len)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            })
            .unwrap_or_default();
        let sha_hex: String = whole_sha
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let manifest = BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "qwen-safetensors".to_owned(),
            private: true,
            total_bytes,
            piece_length: MIN_BLOB_PIECE_LENGTH,
            file_count: files_spec.len() as u32,
            artifact_kind: BlobArtifactKind::ModelGguf,
            digests: BlobDigestSet {
                btmh_sha256: btmh_hex,
                iroh_blake3: whole_b3.finalize().to_hex().to_string(),
                btih_sha1: None,
                file_sha256: Some(sha_hex),
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        };
        let report = StagedBlobReport {
            transfer_id: [1u8; 16],
            manifest,
            staging_dir: job_dir.to_string_lossy().into_owned(),
            files: staged_files,
            audit: BlobAuditCounters {
                dht_packets_sent: 0,
                pex_peers_exchanged: 0,
                lsd_packets_sent: 0,
                ssrf_tracker_blocks: 0,
                byzantine_pieces_dropped: 0,
                egress_enforcement: "strict_test".to_owned(),
                tracker_hosts_sanitized: Vec::new(),
            },
        };
        (report, bep52_files)
    };

    let valid_specs: Vec<(&str, Vec<u8>)> = vec![
        ("qwen/model-00001-of-00002.safetensors", vec![0x11u8; 2048]),
        ("qwen/model-00002-of-00002.safetensors", vec![0x22u8; 1024]),
        (
            "qwen/model.safetensors.index.json",
            br#"{"weight_map":{"a":"model-00001-of-00002.safetensors","b":"model-00002-of-00002.safetensors"}}"#.to_vec(),
        ),
        ("qwen/config.json", br#"{"model_type":"qwen2"}"#.to_vec()),
    ];
    let (valid_report, valid_bep52) = make_report(&valid_specs);
    let (staged_dir, checkout_files) = rt
        .verify_staged_to_model_path(&valid_report, Some(&valid_bep52), true, &audit, now_ns)
        .unwrap_or_else(|e| panic!("verify_staged_to_model_path: {e:?}"));
    assert!(staged_dir.starts_with(rt.staging_root()));
    assert!(staged_dir.is_dir());
    assert_eq!(checkout_files.len(), 4);
    for ((rel, bytes), cf) in valid_specs.iter().zip(checkout_files.iter()) {
        assert_eq!(cf.rel_path, *rel);
        assert_eq!(cf.byte_len, bytes.len() as u64);
        assert_eq!(cf.cas_digest, blake3::hash(bytes).to_hex().to_string());
        let leaf = Path::new(rel)
            .file_name()
            .unwrap_or_else(|| panic!("leaf missing"));
        let dest = staged_dir.join(leaf);
        assert!(dest.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dest)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o400);
        }
    }

    // Corrupted shard byte fails closed with PointerEquivocation.
    let (corrupt_report, corrupt_bep52) = make_report(&valid_specs);
    let corrupt_slot = PathBuf::from(&corrupt_report.files[0].staging_slot);
    let mut bad_bytes = valid_specs[0].1.clone();
    bad_bytes[0] ^= 0xFF;
    assert!(fs::write(&corrupt_slot, &bad_bytes).is_ok());
    assert!(matches!(
        rt.verify_staged_to_model_path(
            &corrupt_report,
            Some(&corrupt_bep52),
            true,
            &audit,
            now_ns + 1
        ),
        Err(BlobError::PointerEquivocation)
    ));

    // Multi-shard bundle missing model.safetensors.index.json rejected.
    let no_index = vec![
        ("qwen/model-00001-of-00002.safetensors", vec![0x11u8; 512]),
        ("qwen/model-00002-of-00002.safetensors", vec![0x22u8; 512]),
    ];
    let (no_idx_report, no_idx_bep52) = make_report(&no_index);
    assert!(matches!(
        rt.verify_staged_to_model_path(
            &no_idx_report,
            Some(&no_idx_bep52),
            true,
            &audit,
            now_ns + 2
        ),
        Err(BlobError::InvalidPath(_))
    ));

    // Unsupported file, depth-3 nesting, and mixed top-level prefixes rejected.
    for bad_specs in [
        vec![
            ("qwen/model.safetensors", vec![0x11u8; 128]),
            ("qwen/evil.sh", b"echo hi".to_vec()),
        ],
        vec![("a/b/model.safetensors", vec![0x11u8; 128])],
        vec![
            ("a/model.safetensors", vec![0x11u8; 128]),
            ("b/config.json", b"{}".to_vec()),
        ],
    ] {
        let (bad_report, bad_bep52) = make_report(&bad_specs);
        assert!(matches!(
            rt.verify_staged_to_model_path(&bad_report, Some(&bad_bep52), true, &audit, now_ns + 3),
            Err(BlobError::InvalidPath(_))
        ));
    }

    // Mid-bundle error removes all staged slots instead of leaving partials behind.
    let mid_err_specs: Vec<(&str, Vec<u8>)> = vec![
        ("qwen/model-00001-of-00002.safetensors", vec![0x33u8; 2048]),
        ("qwen/model-00002-of-00002.safetensors", vec![0x44u8; 1024]),
        (
            "qwen/model.safetensors.index.json",
            br#"{"weight_map":{"a":"model-00001-of-00002.safetensors","b":"model-00002-of-00002.safetensors"}}"#.to_vec(),
        ),
        ("qwen/config.json", br#"{"model_type":"qwen2"}"#.to_vec()),
    ];
    let (bad_second_report, bad_second_bep52) = make_report(&mid_err_specs);
    let slot_0 = PathBuf::from(&bad_second_report.files[0].staging_slot);
    let slot_1 = PathBuf::from(&bad_second_report.files[1].staging_slot);
    let mut bad_second_bytes = mid_err_specs[1].1.clone();
    bad_second_bytes[0] ^= 0xFF;
    assert!(fs::write(&slot_1, &bad_second_bytes).is_ok());
    assert!(matches!(
        rt.verify_staged_to_model_path(
            &bad_second_report,
            Some(&bad_second_bep52),
            true,
            &audit,
            now_ns + 4
        ),
        Err(BlobError::PointerEquivocation)
    ));
    assert!(!slot_0.exists());
    assert!(!slot_1.exists());
    assert!(
        !rt.staging_root()
            .join(format!(
                "verified-bundle-{}",
                bad_second_report.manifest.digests.iroh_blake3
            ))
            .exists()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_staged_to_model_accepts_single_file_bep52_torrent_and_magnet_manifests() {
    use srx_kernel::collab::bencode::{
        Bep52FileEntry, compute_bep52_file_piece_hashes, encode_bep52_torrent_v2,
        parse_bep52_torrent,
    };

    let dir = unique_temp_dir("to-model-bep52");
    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt = BlobRuntime::open(dir.clone(), cfg).unwrap_or_else(|e| panic!("open rt: {e}"));
    let audit = AuditStore::open(&dir.join("srx-audit.db"), BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let now_ns = 1_735_000_000_000_000_000i64;

    // Two pieces of 32 KiB: the short last piece needs BEP 52 zero-leaf padding.
    let piece_length = MIN_BLOB_PIECE_LENGTH * 2;
    let payload: Vec<u8> = (0..(piece_length as usize + 100))
        .map(|i| (i % 251) as u8)
        .collect();
    let (root, layers) = compute_bep52_file_piece_hashes(&payload, piece_length)
        .unwrap_or_else(|e| panic!("compute_bep52_file_piece_hashes: {e}"));
    let root = root.unwrap_or_else(|| panic!("missing pieces root"));
    assert_eq!(layers.len(), 2);
    let torrent = encode_bep52_torrent_v2(
        "model.gguf",
        false,
        piece_length,
        &[Bep52FileEntry {
            rel_path: "model.gguf".to_owned(),
            byte_len: payload.len() as u64,
            pieces_root: Some(root),
        }],
        &BTreeMap::from([(root, layers)]),
    )
    .unwrap_or_else(|e| panic!("encode_bep52_torrent_v2: {e}"));
    let parsed = parse_bep52_torrent(&torrent).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(parsed.files.len(), 1);

    let stage = |label: &str, bytes: &[u8], manifest: &BlobPointerManifest| {
        let job_dir = rt.staging_root().join(format!("job-{label}"));
        assert!(fs::create_dir_all(&job_dir).is_ok());
        let slot = job_dir.join("0.part");
        assert!(fs::write(&slot, bytes).is_ok());
        StagedBlobReport {
            transfer_id: [2u8; 16],
            manifest: manifest.clone(),
            staging_dir: job_dir.to_string_lossy().into_owned(),
            files: vec![StagedBlobFile {
                file_idx: 0,
                rel_path: "model.gguf".to_owned(),
                staging_slot: slot.to_string_lossy().into_owned(),
                byte_len: bytes.len() as u64,
            }],
            audit: BlobAuditCounters {
                dht_packets_sent: 0,
                pex_peers_exchanged: 0,
                lsd_packets_sent: 0,
                ssrf_tracker_blocks: 0,
                byzantine_pieces_dropped: 0,
                egress_enforcement: "strict_test".to_owned(),
                tracker_hosts_sanitized: Vec::new(),
            },
        }
    };

    // CLI `.torrent` manifest: `iroh_blake3` pins the torrent file and `btmh` the infohash.
    let meta_b3 = blake3::hash(&torrent).to_hex().to_string();
    let torrent_manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: parsed.name.clone(),
        private: parsed.private,
        total_bytes: parsed.total_bytes,
        piece_length: parsed.piece_length,
        file_count: 1,
        artifact_kind: BlobArtifactKind::ModelGguf,
        digests: BlobDigestSet {
            btmh_sha256: hex_lower(&parsed.btmh_sha256),
            iroh_blake3: meta_b3.clone(),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: Some(meta_b3),
        hints: BlobHints::default(),
        sshsig: None,
    };
    // CLI magnet manifest: `btmh` and `iroh_blake3` both carry the `xt` hash.
    let magnet_manifest = BlobPointerManifest {
        piece_length: MIN_BLOB_PIECE_LENGTH,
        digests: BlobDigestSet {
            btmh_sha256: hex_lower(&root),
            iroh_blake3: hex_lower(&root),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        ..torrent_manifest.clone()
    };
    let magnet_files = vec![Bep52FileEntry {
        rel_path: "model.gguf".to_owned(),
        byte_len: payload.len() as u64,
        pieces_root: Some(root),
    }];

    let mut flipped = payload.clone();
    flipped[piece_length as usize + 1] ^= 0x01;
    for (label, manifest, files) in [
        ("torrent", &torrent_manifest, &parsed.files),
        ("magnet", &magnet_manifest, &magnet_files),
    ] {
        let report = stage(label, &payload, manifest);
        let (staged, checkout) = rt
            .verify_staged_to_model_path(&report, Some(files), false, &audit, now_ns)
            .unwrap_or_else(|e| panic!("{label} to_model verify: {e:?}"));
        assert!(staged.starts_with(rt.staging_root()));
        let staged_bytes = fs::read(&staged).unwrap_or_else(|e| panic!("read staged: {e}"));
        assert_eq!(staged_bytes, payload);
        assert_eq!(checkout.len(), 1);
        assert_eq!(checkout[0].rel_path, "model.gguf");
        assert_eq!(
            checkout[0].cas_digest,
            blake3::hash(&payload).to_hex().to_string()
        );

        let bad_report = stage(&format!("{label}-flip"), &flipped, manifest);
        assert!(matches!(
            rt.verify_staged_to_model_path(&bad_report, Some(files), false, &audit, now_ns + 1),
            Err(BlobError::PointerEquivocation)
        ));
        assert!(!Path::new(&bad_report.files[0].staging_slot).exists());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_staged_to_model_rejects_unverified_multifile_tiny_shard_and_uppercase_safetensors() {
    use sha2::{Digest, Sha256};
    use srx_kernel::collab::bencode::Bep52FileEntry;

    let dir = unique_temp_dir("blob-verify-bundle-hardening");
    let cfg = BlobConfig {
        enabled: true,
        ..BlobConfig::default()
    };
    let rt = BlobRuntime::open(dir.clone(), cfg).unwrap_or_else(|e| panic!("open rt: {e}"));
    let audit = AuditStore::open(&dir.join("srx-audit.db"), BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let now_ns = 1_735_000_000_000_000_100i64;
    let piece_len = MIN_BLOB_PIECE_LENGTH as usize;

    let make_report = |files_spec: &[(&str, Vec<u8>)]| {
        let job_dir = rt.staging_root().join(format!(
            "job-st-h-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        assert!(fs::create_dir_all(&job_dir).is_ok());
        let mut whole_b3 = blake3::Hasher::new();
        let mut whole_sha = Sha256::new();
        let mut total_bytes = 0u64;
        let mut staged_files = Vec::new();
        let mut bep52_files = Vec::new();
        for (idx, (rel, bytes)) in files_spec.iter().enumerate() {
            let slot = job_dir.join(format!("{idx}.part"));
            assert!(fs::write(&slot, bytes).is_ok());
            whole_b3.update(bytes);
            whole_sha.update(bytes);
            total_bytes += bytes.len() as u64;
            let root = compute_bep52_merkle_root(bytes, piece_len);
            bep52_files.push(Bep52FileEntry {
                rel_path: (*rel).to_owned(),
                byte_len: bytes.len() as u64,
                pieces_root: if bytes.is_empty() { None } else { Some(root) },
            });
            staged_files.push(StagedBlobFile {
                file_idx: idx as u32,
                rel_path: (*rel).to_owned(),
                staging_slot: slot.to_string_lossy().into_owned(),
                byte_len: bytes.len() as u64,
            });
        }
        let btmh_hex = files_spec
            .first()
            .map(|(_, b)| {
                compute_bep52_merkle_root(b, piece_len)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            })
            .unwrap_or_default();
        let sha_hex: String = whole_sha
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let manifest = BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "qwen-safetensors-hardening".to_owned(),
            private: true,
            total_bytes,
            piece_length: MIN_BLOB_PIECE_LENGTH,
            file_count: files_spec.len() as u32,
            artifact_kind: BlobArtifactKind::ModelGguf,
            digests: BlobDigestSet {
                btmh_sha256: btmh_hex,
                iroh_blake3: whole_b3.finalize().to_hex().to_string(),
                btih_sha1: None,
                file_sha256: Some(sha_hex),
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        };
        let report = StagedBlobReport {
            transfer_id: [2u8; 16],
            manifest,
            staging_dir: job_dir.to_string_lossy().into_owned(),
            files: staged_files,
            audit: BlobAuditCounters {
                dht_packets_sent: 0,
                pex_peers_exchanged: 0,
                lsd_packets_sent: 0,
                ssrf_tracker_blocks: 0,
                byzantine_pieces_dropped: 0,
                egress_enforcement: "strict_test".to_owned(),
                tracker_hosts_sanitized: Vec::new(),
            },
        };
        (report, bep52_files)
    };

    // 1. Multi-file bundle with zero cryptographic anchors must fail closed.
    let multi_specs = vec![
        ("qwen/model-00001-of-00002.safetensors", vec![0x11u8; 128]),
        ("qwen/model-00002-of-00002.safetensors", vec![0x22u8; 128]),
        (
            "qwen/model.safetensors.index.json",
            br#"{"weight_map":{"a":"model-00001-of-00002.safetensors","b":"model-00002-of-00002.safetensors"}}"#.to_vec(),
        ),
    ];
    let (mut unanchored_report, _) = make_report(&multi_specs);
    unanchored_report.manifest.digests.file_sha256 = None;
    assert!(matches!(
        rt.verify_staged_to_model_path(&unanchored_report, None, false, &audit, now_ns),
        Err(BlobError::PointerEquivocation)
    ));

    // 2. Single-file uppercase .SAFETENSORS routes to bundle validation (not .gguf).
    let upper_specs = vec![("MODEL.SAFETENSORS", vec![0x11u8; 128])];
    let (upper_report, upper_bep52) = make_report(&upper_specs);
    assert!(matches!(
        rt.verify_staged_to_model_path(&upper_report, Some(&upper_bep52), true, &audit, now_ns + 1),
        Err(BlobError::InvalidPath(_))
    ));

    // 3. Tiny (< 8-byte) .safetensors shard rejected.
    let tiny_specs = vec![("qwen/model.safetensors", vec![0x11u8; 4])];
    let (tiny_report, tiny_bep52) = make_report(&tiny_specs);
    assert!(matches!(
        rt.verify_staged_to_model_path(&tiny_report, Some(&tiny_bep52), true, &audit, now_ns + 2),
        Err(BlobError::InvalidPath(_))
    ));

    // 4. Stale verified-bundle-<blake3> dir is replaced atomically with zero leftover temp dirs.
    let valid_specs = vec![
        ("qwen/model.safetensors", vec![0x33u8; 256]),
        ("qwen/config.json", br#"{"model_type":"qwen2"}"#.to_vec()),
    ];
    let (valid_report, valid_bep52) = make_report(&valid_specs);
    let expected_bundle = rt.staging_root().join(format!(
        "verified-bundle-{}",
        valid_report.manifest.digests.iroh_blake3
    ));
    assert!(fs::create_dir_all(&expected_bundle).is_ok());
    let stale_file = expected_bundle.join("stale.bin");
    assert!(fs::write(&stale_file, b"stale").is_ok());
    let (staged_dir, checkout_files) = rt
        .verify_staged_to_model_path(&valid_report, Some(&valid_bep52), true, &audit, now_ns + 3)
        .unwrap_or_else(|e| panic!("verify_staged_to_model_path atomic replace: {e:?}"));
    assert_eq!(staged_dir, expected_bundle);
    assert_eq!(checkout_files.len(), 2);
    assert!(!stale_file.exists());
    assert!(staged_dir.join("model.safetensors").is_file());
    assert!(staged_dir.join("config.json").is_file());
    let leftover_temps = fs::read_dir(rt.staging_root())
        .unwrap_or_else(|e| panic!("read staging root: {e}"))
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".verified-bundle-")
        })
        .count();
    assert_eq!(leftover_temps, 0);

    let _ = fs::remove_dir_all(&dir);
}
