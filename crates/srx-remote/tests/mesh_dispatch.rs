#![forbid(unsafe_code)]

//! Integration tests for `srx-remote` mesh dispatch ranking, `DeterministicTarArchive`,
//! `cache_ledger` LRU eviction, `TeamPeer` verify guards, retry bounds, and hop trailers.

use srx_proto::{
    CapacityProbeReq, CapacityProbeResp, DEFAULT_MESH_PROBE_TIMEOUT_MS, DonorProfile, HoldReason,
    MeshHopTrailer, MeshTrustTier, PressureLevel, SandboxTier, ToolchainCapabilityManifest,
    TransferCaps,
};
use srx_remote::{
    ArchiveEntry, CargoOffloadPlan, DEFAULT_MESH_CACHE_QUOTA_BYTES, DeterministicTarArchive,
    FederatedDispatchRouter, MESH_CACHE_OWNER_MARKER, MeshRetryTracker, PeerProbeCandidate,
    PeerRateLimiter, RemoteError, check_donor_ram_prefilter, compute_mesh_cache_key,
    encode_hop_trailer, plan_mesh_cache_lru_eviction, prepare_team_verify_payload,
    verify_toolchain_parity,
};
use srx_store::{CacheLedgerRecord, KernelStore};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

fn sample_toolchain(os: &str, arch: &str, target: &str) -> ToolchainCapabilityManifest {
    ToolchainCapabilityManifest {
        target_triple: target.to_owned(),
        os: os.to_owned(),
        arch: arch.to_owned(),
        rustc_semver: "1.100.0".to_owned(),
        installed_targets: vec![target.to_owned()],
        xcode_sdk: None,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
    }
}

fn sample_candidate(
    peer_id: &str,
    free_ram_mib: u32,
    free_vram_mib: u32,
    trust_tier: MeshTrustTier,
    prefix_warm: bool,
    rtt_ms: u32,
    cooldown_remaining_ms: u32,
) -> PeerProbeCandidate {
    PeerProbeCandidate {
        peer_id: peer_id.to_owned(),
        probe_resp: CapacityProbeResp {
            probe_id: [1u8; 16],
            free_ram_mib,
            free_vram_mib,
            gpu_backend: "metal".to_owned(),
            donor_profile: DonorProfile::Dedicated,
            pressure_level: PressureLevel::Nominal,
            cooldown_remaining_ms,
            prefix_warm,
        },
        toolchain: Some(sample_toolchain("macos", "aarch64", "aarch64-apple-darwin")),
        trust_tier,
        rtt_ms,
        last_used_ns: 100,
    }
}

fn compute_tar_checksum(hdr: &[u8; 512]) -> u32 {
    hdr.iter()
        .enumerate()
        .map(|(idx, &b)| {
            if (148..156).contains(&idx) {
                u32::from(b' ')
            } else {
                u32::from(b)
            }
        })
        .sum()
}

fn build_raw_tar_with_typeflag(name: &str, typeflag: u8) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(b"00000000000\0");
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum = compute_tar_checksum(&hdr);
    let cksum_bytes = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_bytes.as_bytes());
    let mut out = hdr.to_vec();
    out.resize(1536, 0);
    out
}

#[test]
fn probe_selection_caps_at_16_enforces_250ms_and_tie_breaks_by_prefix_hash() -> Result<(), String> {
    let router = FederatedDispatchRouter::new();
    let peers: Vec<String> = (0..25).map(|i| format!("peer-{i:02}")).collect();
    let selected = router.select_mesh_probe_peers(&peers);
    assert_eq!(selected.len(), 16);
    assert_eq!(selected[0], "peer-00");
    assert_eq!(selected[15], "peer-15");

    let req = CapacityProbeReq {
        probe_id: [7u8; 16],
        want_compute: false,
        want_infer: true,
        model_id: Some("qwen3-30b".to_owned()),
        prefix_hash: Some([0xAA; 32]),
    };
    let candidates = vec![
        sample_candidate(
            "slow-peer",
            32_000,
            24_000,
            MeshTrustTier::PersonalFleet,
            true,
            300,
            0,
        ),
        sample_candidate(
            "cold-personal",
            32_000,
            24_000,
            MeshTrustTier::PersonalFleet,
            false,
            10,
            0,
        ),
        sample_candidate(
            "warm-team",
            32_000,
            16_000,
            MeshTrustTier::TeamPeer,
            true,
            12,
            0,
        ),
        sample_candidate(
            "warm-personal",
            32_000,
            16_000,
            MeshTrustTier::PersonalFleet,
            true,
            15,
            0,
        ),
        sample_candidate(
            "cooling-peer",
            32_000,
            24_000,
            MeshTrustTier::PersonalFleet,
            true,
            5,
            5_000,
        ),
    ];
    let ranked = router
        .rank_mesh_candidates(
            &req,
            &candidates,
            None,
            0,
            8_000,
            DEFAULT_MESH_PROBE_TIMEOUT_MS,
        )
        .map_err(|e| e.to_string())?;
    let ids: Vec<&str> = ranked.iter().map(|c| c.peer_id.as_str()).collect();
    assert_eq!(ids, vec!["warm-personal", "warm-team", "cold-personal"]);
    Ok(())
}

#[test]
fn rate_limiter_enforces_10_probes_and_4_reserves_per_sec_and_ram_prefilter() -> Result<(), String>
{
    let mut limiter = PeerRateLimiter::default();
    for _ in 0..10 {
        limiter
            .check_probe("peer-a", 1_000)
            .map_err(|e| e.to_string())?;
    }
    let probe_err = limiter
        .check_probe("peer-a", 1_000)
        .err()
        .ok_or_else(|| "expected probe rate limit".to_owned())?;
    assert!(matches!(
        probe_err,
        RemoteError::Hold {
            reason: HoldReason::QuotaExhausted,
            ..
        }
    ));
    // After 100 ms, 1 probe token refills.
    limiter
        .check_probe("peer-a", 1_100)
        .map_err(|e| e.to_string())?;

    for _ in 0..4 {
        limiter
            .check_reserve("peer-a", 2_000)
            .map_err(|e| e.to_string())?;
    }
    assert!(matches!(
        limiter.check_reserve("peer-a", 2_000),
        Err(RemoteError::Hold {
            reason: HoldReason::QuotaExhausted,
            ..
        })
    ));

    // RAM pre-filter requires >= 1024 MiB remaining after admission.
    check_donor_ram_prefilter(2_048, 1_024 * 1024 * 1024).map_err(|e| e.to_string())?;
    assert!(matches!(
        check_donor_ram_prefilter(2_047, 1_024 * 1024 * 1024),
        Err(RemoteError::Hold {
            reason: HoldReason::PoolSaturated,
            ..
        })
    ));
    Ok(())
}

#[test]
fn toolchain_parity_rejects_os_or_arch_mismatch_with_platform_unavailable() {
    let req = sample_toolchain("macos", "aarch64", "aarch64-apple-darwin");
    let linux = sample_toolchain("linux", "aarch64", "aarch64-unknown-linux-gnu");
    let x86 = sample_toolchain("macos", "x86_64", "x86_64-apple-darwin");
    assert!(verify_toolchain_parity(&req, &req).is_ok());
    assert!(matches!(
        verify_toolchain_parity(&req, &linux),
        Err(RemoteError::Hold {
            reason: HoldReason::PlatformUnavailable,
            ..
        })
    ));
    assert!(matches!(
        verify_toolchain_parity(&req, &x86),
        Err(RemoteError::Hold {
            reason: HoldReason::PlatformUnavailable,
            ..
        })
    ));

    let plan = CargoOffloadPlan::new(vec!["test".to_owned()], "/tmp/srx-target".to_owned());
    assert_eq!(plan.phase1_fetch_args, vec!["fetch", "--locked"]);
    assert!(plan.phase2_offline_args.contains(&"--offline".to_owned()));
    assert_eq!(plan.sandbox_tier, SandboxTier::Tier2OsSandbox);
    assert!(plan.clear_ambient_secrets);
}

#[test]
fn deterministic_tar_archive_reproducible_hash_and_rejects_special_entries_and_caps()
-> Result<(), String> {
    let caps = TransferCaps::default();
    let long_path = format!("crates/deep/{}/file.rs", "segment_".repeat(14));
    let entries_a = vec![
        ArchiveEntry {
            rel_path: long_path.clone(),
            contents: b"pub fn long() {}\n".to_vec(),
            executable: false,
        },
        ArchiveEntry {
            rel_path: "src/main.rs".to_owned(),
            contents: b"fn main() {}\n".to_vec(),
            executable: true,
        },
    ];
    let mut entries_b = entries_a.clone();
    entries_b.reverse();

    let arch_a =
        DeterministicTarArchive::from_entries(entries_a, caps).map_err(|e| e.to_string())?;
    let arch_b =
        DeterministicTarArchive::from_entries(entries_b, caps).map_err(|e| e.to_string())?;
    assert_eq!(arch_a.sha256_digest(), arch_b.sha256_digest());
    assert_eq!(arch_a.bytes(), arch_b.bytes());

    let parsed = DeterministicTarArchive::parse_and_validate(arch_a.bytes(), caps)
        .map_err(|e| e.to_string())?;
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].rel_path, long_path);
    assert!(parsed[1].executable);

    // Reject traversal, symlink, hardlink, char-dev, block-dev, and FIFO entries.
    assert!(
        DeterministicTarArchive::from_entries(
            vec![ArchiveEntry {
                rel_path: "../escape.rs".to_owned(),
                contents: Vec::new(),
                executable: false,
            }],
            caps,
        )
        .is_err()
    );
    for typeflag in *b"12346" {
        let bad = build_raw_tar_with_typeflag("evil", typeflag);
        assert!(
            DeterministicTarArchive::parse_and_validate(&bad, caps).is_err(),
            "typeflag {typeflag} must be rejected"
        );
    }

    // TransferCaps overflow returns TransferCapExceeded hold.
    let tiny_caps = TransferCaps {
        max_archive_bytes: 2048,
        max_file_count: 1,
        max_single_file_bytes: 16,
        max_artifact_bytes: 16,
    };
    assert!(matches!(
        DeterministicTarArchive::from_entries(
            vec![ArchiveEntry {
                rel_path: "big.bin".to_owned(),
                contents: vec![0u8; 32],
                executable: false,
            }],
            tiny_caps,
        ),
        Err(RemoteError::Hold {
            reason: HoldReason::TransferCapExceeded,
            ..
        })
    ));

    // Real symlink in directory walk is rejected on Unix.
    #[cfg(unix)]
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-remote-tar-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let target = dir.join("real.txt");
        fs::write(&target, b"hello").map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&target, dir.join("link.txt")).map_err(|e| e.to_string())?;
        assert!(DeterministicTarArchive::from_directory(&dir, caps).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

#[test]
fn cache_ledger_key_owner_marker_and_lru_eviction_above_90_pct_of_16_gib() -> Result<(), String> {
    let key_a = compute_mesh_cache_key(&[0x11; 32], "repo-1", "tc-hash-1");
    let key_b = compute_mesh_cache_key(&[0x11; 32], "repo-1", "tc-hash-2");
    assert_eq!(key_a.len(), 64);
    assert_ne!(key_a, key_b);

    let gib = 1024 * 1024 * 1024u64;
    let store = KernelStore::open_in_memory().map_err(|e| e.to_string())?;
    for (k, bytes, ts) in [
        ("oldest", 5 * gib, 100i64),
        ("middle", 5 * gib, 200i64),
        ("newest", 5 * gib, 300i64),
    ] {
        store
            .upsert_cache_ledger(&CacheLedgerRecord {
                target_id: "peer-1".to_owned(),
                cache_key: k.to_owned(),
                owner_marker: MESH_CACHE_OWNER_MARKER.to_owned(),
                bytes,
                last_used_ns: ts,
            })
            .map_err(|e| e.to_string())?;
    }
    // SQLite CHECK constraint rejects non-srx-compute-v1 owner markers.
    assert!(
        store
            .upsert_cache_ledger(&CacheLedgerRecord {
                target_id: "peer-1".to_owned(),
                cache_key: "foreign".to_owned(),
                owner_marker: "other-owner".to_owned(),
                bytes: 8 * gib,
                last_used_ns: 1,
            })
            .is_err()
    );
    let mut rows = store
        .list_cache_ledger("peer-1")
        .map_err(|e| e.to_string())?;
    rows.push(CacheLedgerRecord {
        target_id: "peer-1".to_owned(),
        cache_key: "foreign".to_owned(),
        owner_marker: "other-owner".to_owned(),
        bytes: 8 * gib,
        last_used_ns: 1,
    });
    // 15 GiB > 90% of 16 GiB (14.4 GiB) => evict "oldest" only; ignore "foreign".
    let evicted = plan_mesh_cache_lru_eviction(&rows, DEFAULT_MESH_CACHE_QUOTA_BYTES);
    assert_eq!(evicted, vec!["oldest".to_owned()]);
    Ok(())
}

#[test]
fn team_verify_blocks_secrets_and_dirty_roots_with_dirty_worktree_hold() -> Result<(), String> {
    let dirty_err = prepare_team_verify_payload(
        &[".".to_owned(), "shulni".to_owned()],
        "review this diff",
        "diff --git a/x b/x",
    )
    .err()
    .ok_or_else(|| "expected DirtyWorktree hold".to_owned())?;
    match dirty_err {
        RemoteError::Hold {
            reason: HoldReason::DirtyWorktree,
            detail,
        } => {
            assert!(detail.contains("shulni"), "missing dirty root: {detail}");
        }
        other => return Err(format!("unexpected error: {other}")),
    }

    assert!(matches!(
        prepare_team_verify_payload(&[], "token sk-ant-secret12345", "clean diff"),
        Err(RemoteError::SecretRejected(_))
    ));
    assert!(matches!(
        prepare_team_verify_payload(&[], "clean prompt", "+let k = \"ghp_abcdef123456\";"),
        Err(RemoteError::SecretRejected(_))
    ));

    let clean = prepare_team_verify_payload(&[], "clean prompt", "+let x = 1;")
        .map_err(|e| e.to_string())?;
    assert_eq!(clean.scrubbed_prompt, "clean prompt");
    Ok(())
}

#[test]
fn retry_tracker_caps_at_2_and_hop_trailer_enforces_256_bytes() -> Result<(), String> {
    let mut retries = MeshRetryTracker::default();
    assert!(retries.can_try("peer-x"));
    assert!(retries.record_failure("peer-x"));
    assert!(retries.can_try("peer-x"));
    assert!(!retries.record_failure("peer-x"));
    assert!(!retries.can_try("peer-x"));

    let ok_trailer = MeshHopTrailer {
        peer_short_id: "p1a2b3".to_owned(),
        transport_path: "DirectQuic".to_owned(),
        active_device: "metal".to_owned(),
        grammar_mode: "constrained".to_owned(),
        cas_sync_ms: 12,
        queue_ms: 3,
        net_rtt_us: 840,
        compute_ms: 95,
        pressure_level: PressureLevel::Nominal,
        abort_reason: None,
    };
    let encoded = encode_hop_trailer(&ok_trailer).map_err(|e| e.to_string())?;
    assert!(encoded.len() <= 256, "len={} > 256", encoded.len());

    let mut huge_trailer = ok_trailer;
    huge_trailer.active_device = "x".repeat(300);
    assert!(encode_hop_trailer(&huge_trailer).is_err());
    Ok(())
}

#[test]
fn headroom_hint_cache_enforces_24b_wire_ttl_bounds_and_ranking() {
    use srx_proto::{DonorProfile, HEADROOM_HINT_WIRE_BYTES, HeadroomHint, PressureLevel};
    use srx_remote::{HeadroomHintCache, MAX_MESH_PROBE_PEERS};

    let mut cache = HeadroomHintCache::new(5_000);
    let base_ts = 10_000u64;

    // 1. 24-byte wire record and stale out-of-order rejection.
    let newer = HeadroomHint {
        peer_short_id: [1, 0, 0, 0],
        free_ram_mib: 16_000,
        free_vram_mib: 8_000,
        cooldown_remaining_secs: 0,
        donor_profile: DonorProfile::Dedicated,
        pressure_level: PressureLevel::Nominal,
        observed_unix_ms: base_ts + 200,
    };
    let wire = newer.encode_fixed();
    assert_eq!(wire.len(), HEADROOM_HINT_WIRE_BYTES);
    assert!(cache.record_wire(&wire));
    assert!(!cache.record_wire(&wire[..23]));

    let older = HeadroomHint {
        free_ram_mib: 1_000,
        observed_unix_ms: base_ts + 100,
        ..newer
    };
    cache.record(older);
    let ranked = cache.eligible_peers_ranked(base_ts + 250, 0, 0, None);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].free_ram_mib, 16_000);

    // 2. Cap-16 eviction drops oldest peer.
    let mut bounded = HeadroomHintCache::new(60_000);
    for i in 0..(MAX_MESH_PROBE_PEERS + 2) {
        bounded.record(HeadroomHint {
            peer_short_id: (i as u32).to_le_bytes(),
            free_ram_mib: 8_192,
            free_vram_mib: 4_096,
            cooldown_remaining_secs: 0,
            donor_profile: DonorProfile::Opportunistic,
            pressure_level: PressureLevel::Nominal,
            observed_unix_ms: base_ts + (i as u64) * 10,
        });
    }
    assert_eq!(bounded.len(), MAX_MESH_PROBE_PEERS);
    let kept = bounded.eligible_peers_ranked(base_ts + 500, 0, 0, None);
    assert!(kept.iter().all(|h| h.peer_short_id != 0u32.to_le_bytes()));
    assert!(kept.iter().all(|h| h.peer_short_id != 1u32.to_le_bytes()));

    // 3. Dedicated before Opportunistic, then VRAM desc, then prefix-affinity tie-break.
    let mut rank_cache = HeadroomHintCache::new(5_000);
    let prefix = [0x0A, 0x00, 0x00, 0x00];
    let mut prefix_hash = [0u8; 32];
    prefix_hash[..4].copy_from_slice(&prefix);
    let opp_huge = HeadroomHint {
        peer_short_id: [0x0D, 0, 0, 0],
        free_ram_mib: 64_000,
        free_vram_mib: 32_000,
        cooldown_remaining_secs: 0,
        donor_profile: DonorProfile::Opportunistic,
        pressure_level: PressureLevel::Nominal,
        observed_unix_ms: base_ts,
    };
    let ded_far = HeadroomHint {
        peer_short_id: [0xFF, 0, 0, 0],
        free_ram_mib: 32_000,
        free_vram_mib: 16_000,
        cooldown_remaining_secs: 0,
        donor_profile: DonorProfile::Dedicated,
        pressure_level: PressureLevel::Nominal,
        observed_unix_ms: base_ts,
    };
    let ded_near = HeadroomHint {
        peer_short_id: [0x0A, 0, 0, 0],
        free_ram_mib: 32_000,
        free_vram_mib: 16_000,
        cooldown_remaining_secs: 0,
        donor_profile: DonorProfile::Dedicated,
        pressure_level: PressureLevel::Nominal,
        observed_unix_ms: base_ts,
    };
    let future_skewed = HeadroomHint {
        peer_short_id: [0x0B, 0, 0, 0],
        observed_unix_ms: base_ts + 50,
        ..ded_near
    };
    let cooled = HeadroomHint {
        peer_short_id: [0x0C, 0, 0, 0],
        cooldown_remaining_secs: 15,
        ..ded_near
    };
    rank_cache.record(opp_huge);
    rank_cache.record(ded_far);
    rank_cache.record(ded_near);
    rank_cache.record(future_skewed);
    rank_cache.record(cooled);

    let ordered = rank_cache.eligible_peers_ranked(base_ts + 10, 4_096, 4_096, Some(prefix_hash));
    assert_eq!(ordered.len(), 3);
    assert_eq!(ordered[0].peer_short_id, [0x0A, 0, 0, 0]);
    assert_eq!(ordered[0].donor_profile, DonorProfile::Dedicated);
    assert_eq!(ordered[1].peer_short_id, [0xFF, 0, 0, 0]);
    assert_eq!(ordered[2].donor_profile, DonorProfile::Opportunistic);

    // 4. TTL expiry clears cache cleanly (3 eligible + 1 cooled entry remaining).
    assert_eq!(rank_cache.prune_expired(base_ts + 6_000), 4);
    assert!(rank_cache.is_empty());
}

#[test]
fn pipeline_gang_coordinator_commits_or_aborts_and_lists_granted_peers_to_cancel()
-> Result<(), String> {
    use srx_proto::{HoldReason, PipelineStagePlan};
    use srx_remote::{DEFAULT_TENTATIVE_HOLD_TTL_MS, GangLeaseState, PipelineGangCoordinator};

    let plans = vec![
        PipelineStagePlan {
            stage_index: 0,
            stage_count: 3,
            start_layer: 0,
            end_layer: 8,
            owns_embedding: true,
            owns_lm_head: false,
        },
        PipelineStagePlan {
            stage_index: 1,
            stage_count: 3,
            start_layer: 8,
            end_layer: 16,
            owns_embedding: false,
            owns_lm_head: false,
        },
        PipelineStagePlan {
            stage_index: 2,
            stage_count: 3,
            start_layer: 16,
            end_layer: 24,
            owns_embedding: false,
            owns_lm_head: true,
        },
    ];
    let peers = vec!["p0".to_owned(), "p1".to_owned(), "p2".to_owned()];
    let leases = [[1u8; 16], [2u8; 16], [3u8; 16]];

    // 1. Full commit path.
    let mut ok_gang = PipelineGangCoordinator::begin_tentative_hold(
        [0xAAu8; 16],
        &plans,
        &peers,
        &leases,
        1_000,
        DEFAULT_TENTATIVE_HOLD_TTL_MS,
    )
    .map_err(|r| format!("{r:?}"))?;
    assert_eq!(ok_gang.state(), GangLeaseState::Pending);
    assert_eq!(
        ok_gang.record_stage_reply(0, true, None, 1_100),
        GangLeaseState::Pending
    );
    assert_eq!(
        ok_gang.record_stage_reply(1, true, None, 1_200),
        GangLeaseState::Pending
    );
    assert_eq!(
        ok_gang.record_stage_reply(2, true, None, 1_300),
        GangLeaseState::Committed
    );
    assert!(ok_gang.peers_to_cancel().is_empty());

    // 2. Partial-grant abort returns exact granted peers to cancel.
    let mut abort_gang = PipelineGangCoordinator::begin_tentative_hold(
        [0xBBu8; 16],
        &plans,
        &peers,
        &leases,
        1_000,
        DEFAULT_TENTATIVE_HOLD_TTL_MS,
    )
    .map_err(|r| format!("{r:?}"))?;
    let _ = abort_gang.record_stage_reply(0, true, None, 1_100);
    let _ = abort_gang.record_stage_reply(1, false, Some(HoldReason::DonorCooldown), 1_200);
    assert_eq!(
        abort_gang.state(),
        GangLeaseState::Aborted {
            reason: HoldReason::DonorCooldown
        }
    );
    assert_eq!(
        abort_gang.peers_to_cancel(),
        vec![("p0".to_owned(), [1u8; 16])]
    );

    // 3. TTL expiry aborts and lists already-granted slots.
    let mut exp_gang = PipelineGangCoordinator::begin_tentative_hold(
        [0xCCu8; 16],
        &plans,
        &peers,
        &leases,
        1_000,
        500,
    )
    .map_err(|r| format!("{r:?}"))?;
    let _ = exp_gang.record_stage_reply(0, true, None, 1_100);
    assert_eq!(
        exp_gang.check_expiry(1_501),
        GangLeaseState::Aborted {
            reason: HoldReason::PoolSaturated
        }
    );
    assert_eq!(
        exp_gang.peers_to_cancel(),
        vec![("p0".to_owned(), [1u8; 16])]
    );

    // 4. Fail-closed validation rejects zero gang_id, duplicate peers, zero leases, and gaps.
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [0u8; 16], &plans, &peers, &leases, 1_000, 500
        ),
        Err(HoldReason::PolicyDenied)
    ));
    let dup_peers = vec!["p0".to_owned(), "p0".to_owned(), "p2".to_owned()];
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [0xDDu8; 16],
            &plans,
            &dup_peers,
            &leases,
            1_000,
            500
        ),
        Err(HoldReason::PolicyDenied)
    ));
    let mut gap_plans = plans;
    gap_plans[1].start_layer = 9;
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [0xEEu8; 16],
            &gap_plans,
            &peers,
            &leases,
            1_000,
            500
        ),
        Err(HoldReason::PolicyDenied)
    ));
    Ok(())
}

fn stamp_tar_checksum(hdr: &mut [u8; 512]) {
    hdr[148..156].fill(b' ');
    let cksum = compute_tar_checksum(hdr);
    let cksum_bytes = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_bytes.as_bytes());
}

fn build_ustar_entry(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let n = name.len().min(100);
    hdr[..n].copy_from_slice(&name.as_bytes()[..n]);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let sz = format!("{:011o}\0", payload.len());
    hdr[124..136].copy_from_slice(sz.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    stamp_tar_checksum(&mut hdr);
    let mut out = Vec::with_capacity(512 + payload.len().div_ceil(512) * 512);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    out
}

fn pax_record(kv_with_nl: &str) -> Vec<u8> {
    let tail = format!(" {kv_with_nl}");
    let mut total = tail.len() + 1;
    loop {
        let len_s = total.to_string();
        let cand = len_s.len() + tail.len();
        if cand == total {
            let mut out = Vec::with_capacity(cand);
            out.extend_from_slice(len_s.as_bytes());
            out.extend_from_slice(tail.as_bytes());
            return out;
        }
        total = cand;
    }
}

#[test]
fn deterministic_tar_hardening_rejects_utf8_panic_pax_smuggling_prefix_collisions_eof_and_toctou()
-> Result<(), String> {
    #[cfg(unix)]
    use srx_remote::MAX_ARCHIVE_DIR_DEPTH;
    use srx_remote::{
        MAX_ARCHIVE_REL_PATH_BYTES, MAX_ARCHIVE_SEGMENT_BYTES, validate_archive_rel_path,
    };

    let caps = TransferCaps::default();

    // 1. Multi-byte UTF-8 path > 100 bytes where byte 100 splits a 4-byte char must not panic.
    let utf8_long = format!("dirs1/{}/file.txt", "🦀".repeat(28));
    assert!(utf8_long.len() > 100 && !utf8_long.is_char_boundary(100));
    let utf8_arch = DeterministicTarArchive::from_entries(
        vec![ArchiveEntry {
            rel_path: utf8_long.clone(),
            contents: b"utf8-ok".to_vec(),
            executable: false,
        }],
        caps,
    )
    .map_err(|e| e.to_string())?;
    let utf8_parsed = DeterministicTarArchive::parse_and_validate(utf8_arch.bytes(), caps)
        .map_err(|e| e.to_string())?;
    assert_eq!(utf8_parsed.len(), 1);
    assert_eq!(utf8_parsed[0].rel_path, utf8_long);

    // 2. Reject .git/.GIT segments and oversized path/segment lengths.
    assert!(validate_archive_rel_path(".git/hooks/pre-commit").is_err());
    assert!(validate_archive_rel_path("sub/.GIT/config").is_err());
    let over_seg = "a".repeat(MAX_ARCHIVE_SEGMENT_BYTES + 1);
    assert!(validate_archive_rel_path(&over_seg).is_err());
    let over_path = format!("{}/f", "a/".repeat(MAX_ARCHIVE_REL_PATH_BYTES / 2 + 1));
    assert!(validate_archive_rel_path(&over_path).is_err());

    // 3. Case-insensitive duplicate and file/directory prefix collisions ("a" vs "a/b").
    for pair in [("src/Main.rs", "src/main.rs"), ("a", "a/b"), ("a/b", "a")] {
        assert!(
            DeterministicTarArchive::from_entries(
                vec![
                    ArchiveEntry {
                        rel_path: pair.0.to_owned(),
                        contents: b"1".to_vec(),
                        executable: false,
                    },
                    ArchiveEntry {
                        rel_path: pair.1.to_owned(),
                        contents: b"2".to_vec(),
                        executable: false,
                    },
                ],
                caps,
            )
            .is_err(),
            "collision pair {pair:?} must be rejected"
        );
    }

    // 4. Parse-side ustar magic, linkname, prefix, empty archive, and octal smuggling rejection.
    assert!(DeterministicTarArchive::parse_and_validate(&[], caps).is_err());
    let mut base = build_ustar_entry("ok.txt", b'0', b"hi");
    base.resize(base.len() + 1024, 0);
    assert!(DeterministicTarArchive::parse_and_validate(&base, caps).is_ok());

    let mut bad_magic = base.clone();
    let hdr_magic: &mut [u8; 512] = (&mut bad_magic[..512])
        .try_into()
        .map_err(|_| "hdr slice".to_owned())?;
    hdr_magic[257..263].copy_from_slice(b"gnutar");
    stamp_tar_checksum(hdr_magic);
    assert!(DeterministicTarArchive::parse_and_validate(&bad_magic, caps).is_err());

    let mut bad_linkname = base.clone();
    let hdr_ln: &mut [u8; 512] = (&mut bad_linkname[..512])
        .try_into()
        .map_err(|_| "hdr slice".to_owned())?;
    hdr_ln[157] = b'x';
    stamp_tar_checksum(hdr_ln);
    assert!(DeterministicTarArchive::parse_and_validate(&bad_linkname, caps).is_err());

    let mut bad_prefix = base.clone();
    let hdr_pfx: &mut [u8; 512] = (&mut bad_prefix[..512])
        .try_into()
        .map_err(|_| "hdr slice".to_owned())?;
    hdr_pfx[345] = b'p';
    stamp_tar_checksum(hdr_pfx);
    assert!(DeterministicTarArchive::parse_and_validate(&bad_prefix, caps).is_err());

    for bad_oct in [b"00 0002\0", b"+000002\0"] {
        let mut bad_oct_tar = base.clone();
        let hdr_oct: &mut [u8; 512] = (&mut bad_oct_tar[..512])
            .try_into()
            .map_err(|_| "hdr slice".to_owned())?;
        hdr_oct[124..132].copy_from_slice(bad_oct);
        stamp_tar_checksum(hdr_oct);
        assert!(DeterministicTarArchive::parse_and_validate(&bad_oct_tar, caps).is_err());
    }

    // 5. Non-zero padding bytes in data block, 1-block EOF truncation, and post-EOF smuggling.
    let mut dirty_pad = base.clone();
    dirty_pad[512 + 10] = 0xAA;
    assert!(DeterministicTarArchive::parse_and_validate(&dirty_pad, caps).is_err());

    let truncated_eof = base[..1536].to_vec();
    assert!(DeterministicTarArchive::parse_and_validate(&truncated_eof, caps).is_err());

    let mut smuggled_eof = base.clone();
    smuggled_eof.extend_from_slice(&build_ustar_entry("evil.txt", b'0', b"x"));
    smuggled_eof.resize(smuggled_eof.len() + 1024, 0);
    assert!(DeterministicTarArchive::parse_and_validate(&smuggled_eof, caps).is_err());

    // 6. PAX smuggling: consecutive, dangling, unknown keyword, duplicate path, missing newline.
    let good_pax = pax_record("path=dir/real.txt\n");
    let mut consec_pax = build_ustar_entry("PaxHeaders/1", b'x', &good_pax);
    consec_pax.extend_from_slice(&build_ustar_entry("PaxHeaders/2", b'x', &good_pax));
    consec_pax.extend_from_slice(&build_ustar_entry("placeholder", b'0', b"ok"));
    consec_pax.resize(consec_pax.len() + 1024, 0);
    assert!(DeterministicTarArchive::parse_and_validate(&consec_pax, caps).is_err());

    let mut dangling_pax = build_ustar_entry("PaxHeaders/1", b'x', &good_pax);
    dangling_pax.resize(dangling_pax.len() + 1024, 0);
    assert!(DeterministicTarArchive::parse_and_validate(&dangling_pax, caps).is_err());

    for bad_pax_payload in [
        pax_record("size=999\n"),
        pax_record("linkpath=/etc/passwd\n"),
        [pax_record("path=a\n"), pax_record("path=b\n")].concat(),
        pax_record("path=no-newline"),
    ] {
        let mut tar = build_ustar_entry("PaxHeaders/bad", b'x', &bad_pax_payload);
        tar.extend_from_slice(&build_ustar_entry("placeholder", b'0', b"ok"));
        tar.resize(tar.len() + 1024, 0);
        assert!(DeterministicTarArchive::parse_and_validate(&tar, caps).is_err());
    }

    // 7. Unix directory walk: depth cap, hardlink rejection, and archive byte budget before read.
    #[cfg(unix)]
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "srx-remote-tar-hard-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).map_err(|e| e.to_string())?;

        // Deep directory beyond MAX_ARCHIVE_DIR_DEPTH.
        let mut deep = root.join("deep");
        for i in 0..=(MAX_ARCHIVE_DIR_DEPTH + 1) {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).map_err(|e| e.to_string())?;
        fs::write(deep.join("leaf.txt"), b"x").map_err(|e| e.to_string())?;
        assert!(DeterministicTarArchive::from_directory(&root.join("deep"), caps).is_err());

        // Hardlink rejection.
        let hl_dir = root.join("hl");
        fs::create_dir_all(&hl_dir).map_err(|e| e.to_string())?;
        fs::write(hl_dir.join("orig.txt"), b"shared").map_err(|e| e.to_string())?;
        fs::hard_link(hl_dir.join("orig.txt"), hl_dir.join("link.txt"))
            .map_err(|e| e.to_string())?;
        assert!(DeterministicTarArchive::from_directory(&hl_dir, caps).is_err());

        // Tight archive byte budget stops reading extra files with TransferCapExceeded.
        let cap_dir = root.join("budget");
        fs::create_dir_all(&cap_dir).map_err(|e| e.to_string())?;
        fs::write(cap_dir.join("a.txt"), vec![b'A'; 512]).map_err(|e| e.to_string())?;
        fs::write(cap_dir.join("b.txt"), vec![b'B'; 512]).map_err(|e| e.to_string())?;
        let tight = TransferCaps {
            max_archive_bytes: 2_048,
            max_file_count: 10,
            max_single_file_bytes: 1_024,
            max_artifact_bytes: 1_024,
        };
        assert!(matches!(
            DeterministicTarArchive::from_directory(&cap_dir, tight),
            Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                ..
            })
        ));

        let _ = fs::remove_dir_all(&root);
    }

    Ok(())
}

#[test]
fn mesh_dispatch_hardening_bounds_rate_limiter_retries_gang_invariants_and_hints()
-> Result<(), String> {
    use srx_proto::{DonorProfile, HeadroomHint, HoldReason, PipelineStagePlan, PressureLevel};
    use srx_remote::{
        DEFAULT_TENTATIVE_HOLD_TTL_MS, GangLeaseState, HeadroomHintCache, MAX_RATE_LIMIT_PEERS,
        MAX_RETRY_TRACKED_PEERS, PipelineGangCoordinator,
    };

    // 1. select_mesh_probe_peers and rank_mesh_candidates filter invalid IDs and deduplicate.
    let router = FederatedDispatchRouter::new();
    let selected = router.select_mesh_probe_peers(&[
        "".to_owned(),
        "-badflag".to_owned(),
        "peer/slash".to_owned(),
        "peer\u{202E}bidi".to_owned(),
        "peer-ok".to_owned(),
    ]);
    assert_eq!(selected, vec!["peer-ok".to_owned()]);

    let req = CapacityProbeReq {
        probe_id: [1u8; 16],
        want_compute: false,
        want_infer: true,
        model_id: None,
        prefix_hash: None,
    };
    let ranked = router
        .rank_mesh_candidates(
            &req,
            &[
                sample_candidate(
                    "-bad",
                    32_000,
                    32_000,
                    MeshTrustTier::PersonalFleet,
                    true,
                    1,
                    0,
                ),
                sample_candidate(
                    "dup-peer",
                    16_000,
                    8_000,
                    MeshTrustTier::TeamPeer,
                    false,
                    10,
                    0,
                ),
                sample_candidate(
                    "dup-peer",
                    32_000,
                    24_000,
                    MeshTrustTier::PersonalFleet,
                    true,
                    10,
                    0,
                ),
            ],
            None,
            0,
            4_096,
            DEFAULT_MESH_PROBE_TIMEOUT_MS,
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].peer_id, "dup-peer");
    assert_eq!(ranked[0].probe_resp.free_vram_mib, 24_000);

    // 2. PeerRateLimiter validates peer_id, rejects unknown peer when saturated with active
    // throttled peers, and recycles idle-full peers after refill.
    let mut rl = PeerRateLimiter::new(1, 1);
    assert!(matches!(
        rl.check_probe("-bad", 1_000),
        Err(RemoteError::InvalidInput(_))
    ));
    for i in 0..MAX_RATE_LIMIT_PEERS {
        rl.check_probe(&format!("p{i}"), 1_000)
            .map_err(|e| e.to_string())?;
    }
    assert!(matches!(
        rl.check_probe("overflow-peer", 1_000),
        Err(RemoteError::Hold {
            reason: HoldReason::QuotaExhausted,
            ..
        })
    ));
    rl.check_probe("overflow-peer", 2_500)
        .map_err(|e| e.to_string())?;

    // 3. MeshRetryTracker rejects invalid peer_id and caps tracked peers.
    let mut retries = MeshRetryTracker::new(2);
    assert!(!retries.can_try("-bad"));
    assert!(!retries.record_failure("-bad"));
    for i in 0..MAX_RETRY_TRACKED_PEERS {
        assert!(retries.record_failure(&format!("r{i}")));
    }
    assert!(!retries.can_try("overflow-retry"));
    assert!(!retries.record_failure("overflow-retry"));

    // 4. u64::MAX quota computes exact 90% high-water mark without saturation loss.
    let huge_entry = CacheLedgerRecord {
        target_id: "peer-1".to_owned(),
        cache_key: "big".to_owned(),
        owner_marker: MESH_CACHE_OWNER_MARKER.to_owned(),
        bytes: (u64::MAX / 10) * 9 + 1_000,
        last_used_ns: 1,
    };
    assert_eq!(
        plan_mesh_cache_lru_eviction(&[huge_entry], u64::MAX),
        vec!["big".to_owned()]
    );

    // 5. CargoOffloadPlan::validate rejects weakened sandbox, ambient secrets, and dangerous flags.
    let good_plan = CargoOffloadPlan::new(vec!["test".to_owned()], "/tmp/srx-target".to_owned());
    good_plan.validate().map_err(|e| e.to_string())?;
    let mut bad_plan = good_plan.clone();
    bad_plan.clear_ambient_secrets = false;
    assert!(bad_plan.validate().is_err());
    let mut bad_flag = good_plan.clone();
    bad_flag
        .phase2_offline_args
        .push("--config=foo=bar".to_owned());
    assert!(bad_flag.validate().is_err());
    let mut bad_z = good_plan.clone();
    bad_z
        .phase2_offline_args
        .push("-Zunstable-options".to_owned());
    assert!(bad_z.validate().is_err());
    let mut bad_td = good_plan.clone();
    bad_td
        .phase2_offline_args
        .push("--target-dir=/etc".to_owned());
    assert!(bad_td.validate().is_err());
    let mut bad_dir = good_plan;
    bad_dir.isolated_target_dir = "/tmp/../escape".to_owned();
    assert!(bad_dir.validate().is_err());

    // 6. encode_hop_trailer rejects empty required fields, control chars, and BiDi overrides.
    let ok_trailer = MeshHopTrailer {
        peer_short_id: "p1a2b3".to_owned(),
        transport_path: "DirectQuic".to_owned(),
        active_device: "metal".to_owned(),
        grammar_mode: "constrained".to_owned(),
        cas_sync_ms: 1,
        queue_ms: 1,
        net_rtt_us: 100,
        compute_ms: 5,
        pressure_level: PressureLevel::Nominal,
        abort_reason: None,
    };
    let mut empty_id = ok_trailer.clone();
    empty_id.peer_short_id = String::new();
    assert!(encode_hop_trailer(&empty_id).is_err());
    let mut bidi_device = ok_trailer;
    bidi_device.active_device = "ok\u{202E}bad".to_owned();
    assert!(encode_hop_trailer(&bidi_device).is_err());

    // 7. HeadroomHintCache ignores zero timestamps and record_at/record_wire_at reject skew/expiry.
    let mut cache = HeadroomHintCache::new(5_000);
    let zero_ts = HeadroomHint {
        peer_short_id: [1, 2, 3, 4],
        free_ram_mib: 8_192,
        free_vram_mib: 4_096,
        cooldown_remaining_secs: 0,
        donor_profile: DonorProfile::Dedicated,
        pressure_level: PressureLevel::Nominal,
        observed_unix_ms: 0,
    };
    cache.record(zero_ts);
    assert!(cache.is_empty());
    assert!(!cache.record_wire(&zero_ts.encode_fixed()));

    let future_hint = HeadroomHint {
        observed_unix_ms: 20_000,
        ..zero_ts
    };
    assert!(!cache.record_wire_at(&future_hint.encode_fixed(), 10_000));
    assert!(!cache.record_at(future_hint, 0));
    let fresh_hint = HeadroomHint {
        observed_unix_ms: 9_500,
        ..zero_ts
    };
    assert!(cache.record_wire_at(&fresh_hint.encode_fixed(), 10_000));
    assert_eq!(cache.len(), 1);

    // 8. PipelineGangCoordinator rejects now_ms=0, overflow, bad peer, bad embedding/lm_head,
    // and clock regression on reply.
    let plans = vec![
        PipelineStagePlan {
            stage_index: 0,
            stage_count: 2,
            start_layer: 0,
            end_layer: 8,
            owns_embedding: true,
            owns_lm_head: false,
        },
        PipelineStagePlan {
            stage_index: 1,
            stage_count: 2,
            start_layer: 8,
            end_layer: 16,
            owns_embedding: false,
            owns_lm_head: true,
        },
    ];
    let peers = vec!["p0".to_owned(), "p1".to_owned()];
    let leases = [[1u8; 16], [2u8; 16]];
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [1u8; 16],
            &plans,
            &peers,
            &leases,
            0,
            DEFAULT_TENTATIVE_HOLD_TTL_MS,
        ),
        Err(HoldReason::PolicyDenied)
    ));
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [1u8; 16],
            &plans,
            &peers,
            &leases,
            u64::MAX,
            DEFAULT_TENTATIVE_HOLD_TTL_MS,
        ),
        Err(HoldReason::PolicyDenied)
    ));
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [1u8; 16],
            &plans,
            &["-bad".to_owned(), "p1".to_owned()],
            &leases,
            1_000,
            DEFAULT_TENTATIVE_HOLD_TTL_MS,
        ),
        Err(HoldReason::PolicyDenied)
    ));
    let mut bad_emb = plans.clone();
    bad_emb[1].owns_embedding = true;
    assert!(matches!(
        PipelineGangCoordinator::begin_tentative_hold(
            [1u8; 16],
            &bad_emb,
            &peers,
            &leases,
            1_000,
            DEFAULT_TENTATIVE_HOLD_TTL_MS,
        ),
        Err(HoldReason::PolicyDenied)
    ));
    let mut gang = PipelineGangCoordinator::begin_tentative_hold(
        [2u8; 16],
        &plans,
        &peers,
        &leases,
        1_000,
        DEFAULT_TENTATIVE_HOLD_TTL_MS,
    )
    .map_err(|r| format!("{r:?}"))?;
    assert_eq!(
        gang.record_stage_reply(0, true, None, 999),
        GangLeaseState::Aborted {
            reason: HoldReason::PolicyDenied
        }
    );
    Ok(())
}
