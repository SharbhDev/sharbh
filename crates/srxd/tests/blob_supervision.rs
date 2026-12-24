#![forbid(unsafe_code)]

use srx_collab::compute_bep52_merkle_root;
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
    });
    let exp2 = runtime.export_torrent(&BlobExportRequest {
        name: manifest.digests.btmh_sha256.clone(),
        out_path: out2.to_string_lossy().into_owned(),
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
