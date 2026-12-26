#![cfg(unix)]
#![forbid(unsafe_code)]

//! Live UDS integration test for `CapFlags::QUOTA_POOL_V1` (`0x032C..=0x032F`).

use srx_proto::rpc_kind::{
    CMD_LLM_POOL_HYDRATE, CMD_LLM_POOL_SYNC, CMD_POOL_ACTION, CMD_POOL_STATUS, CMD_QUOTA_SUMMARY,
};
use srx_proto::{
    AuthProviderReq, CMD_AUTH_PROVIDER, CMD_SHUTDOWN, CapFlags, LlmPoolHydrateResp,
    LocalRpcClient, PoolActionReq, PoolActionResp, PoolStatusResp, QuotaSummaryResp, SocketPlane,
    account_fingerprint, canonical_account_id,
};
use srxd::{DaemonConfig, DaemonRuntime, server::serve_daemon};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srxd-quota-live-{tag}-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

#[tokio::test]
async fn live_uds_quota_pool_plane_isolation_5d_window_cas_and_kiosk_denial() {
    assert_eq!(CapFlags::QUOTA_POOL_V1.bits(), 1u64 << 28);

    let state_dir = temp_dir("state");
    let work_dir = temp_dir("work");
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime: {e}")),
    );
    let client_sock = rt.client_sock.clone();
    let admin_sock = rt.admin_sock.clone();
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    for _ in 0..40 {
        if client_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client_sock_t = client_sock.clone();
    let admin_sock_t = admin_sock.clone();
    tokio::task::spawn_blocking(move || {
        let mut client = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client: {e}"));
        let mut admin = LocalRpcClient::connect(&admin_sock_t, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));

        // Register two OS-keychain-backed provider accounts (zero raw secrets).
        for (label, kref) in [
            ("work-seat", "keychain:srx-test-work-seat"),
            ("backup-seat", "keychain:srx-test-backup-seat"),
        ] {
            let body = serde_json::to_vec(&AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some(label.to_owned()),
                keyring_ref: Some(kref.to_owned()),
            })
            .unwrap_or_else(|e| panic!("encode auth add: {e}"));
            let _ = admin
                .call_raw(CMD_AUTH_PROVIDER, body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER add {label}: {e}"));
        }

        // Plane isolation: Client plane MUST reject CMD_LLM_POOL_HYDRATE.
        assert!(
            client.call_raw(CMD_LLM_POOL_HYDRATE, Vec::new()).is_err(),
            "CMD_LLM_POOL_HYDRATE must fail on SocketPlane::Client"
        );

        let work_id = canonical_account_id("openai", "work-seat");
        let work_fp = account_fingerprint(work_id);
        let backup_id = canonical_account_id("openai", "backup-seat");
        let backup_fp = account_fingerprint(backup_id);

        // Admin plane succeeds and returns non-PII 12-hex account_fp values.
        let hydrate_bytes = admin
            .call_raw(CMD_LLM_POOL_HYDRATE, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_HYDRATE admin: {e}"));
        let hydrated: LlmPoolHydrateResp = serde_json::from_slice(&hydrate_bytes)
            .unwrap_or_else(|e| panic!("decode hydrate: {e}"));
        assert_eq!(hydrated.accounts.len(), 2);
        assert!(hydrated.accounts.iter().any(|a| a.account_fp == work_fp));
        assert!(hydrated.accounts.iter().any(|a| a.account_fp == backup_fp));

        // Push a 5-day future rolling_7d window to prove >24h / 31d preservation.
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_000_000_000);
        let five_days_ns = 5i64 * 86_400 * 1_000_000_000;
        let reset_at_ns = now_ns + five_days_ns;
        let sync_payload = serde_json::json!({
            "account_id": work_id,
            "account_fp": work_fp,
            "provider": "openai",
            "handle_label": "work-seat",
            "auth_kind": "oauth",
            "status": "cooldown",
            "reason_code": "429_rate_limit",
            "consecutive_faults": 2,
            "retry_wall_ms": 60000u64,
            "cooldown_until_ns": now_ns + 60_000_000_000i64,
            "weight": 100u32,
            "trust_ring": "org_zdr",
            "draining": true,
            "quota_window": {
                "window_kind": "rolling_7d",
                "billing_class": "quota_pack",
                "trust_ring": "org_zdr",
                "source": "official_header",
                "draining": true,
                "limit_requests": 1000u64,
                "remaining_requests": 200u64,
                "limit_tokens": 500000u64,
                "remaining_tokens": 100000u64,
                "reset_at_ns": reset_at_ns,
                "pool_epoch": hydrated.pool_epoch,
                "header_parse_fallbacks": 0u32
            }
        });
        let sync_body = serde_json::to_vec(&sync_payload)
            .unwrap_or_else(|e| panic!("encode sync: {e}"));
        let _ = admin
            .call_raw(CMD_LLM_POOL_SYNC, sync_body)
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));

        // Client reads summary and pool status.
        let qsum_bytes = client
            .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_QUOTA_SUMMARY: {e}"));
        let qsum: QuotaSummaryResp = serde_json::from_slice(&qsum_bytes)
            .unwrap_or_else(|e| panic!("decode qsum: {e}"));
        assert!(qsum.quota_revision >= 2);
        let w = qsum
            .windows
            .iter()
            .find(|w| w.account_fp == work_fp && w.window_kind == "rolling_7d")
            .unwrap_or_else(|| panic!("missing rolling_7d window for work-seat"));
        assert_eq!(w.source, "official_header");
        assert!(w.draining);
        assert_eq!(w.reset_at_ns, Some(reset_at_ns));

        let pstat_bytes = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS: {e}"));
        let pstat: PoolStatusResp = serde_json::from_slice(&pstat_bytes)
            .unwrap_or_else(|e| panic!("decode pstat: {e}"));
        assert_eq!(pstat.accounts.len(), 2);

        // Exercise drain -> undrain -> set_ring -> CAS conflict -> reset -> switch.
        let call_action = |c: &mut LocalRpcClient, req: PoolActionReq| -> PoolActionResp {
            let bytes = serde_json::to_vec(&req).unwrap_or_else(|e| panic!("encode action: {e}"));
            let out = c
                .call_raw(CMD_POOL_ACTION, bytes)
                .unwrap_or_else(|e| panic!("CMD_POOL_ACTION {}: {e}", req.action));
            serde_json::from_slice(&out).unwrap_or_else(|e| panic!("decode action resp: {e}"))
        };

        let drain_resp = call_action(
            &mut client,
            PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        );
        assert!(drain_resp.ok);

        let undrain_resp = call_action(
            &mut client,
            PoolActionReq {
                action: "undrain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        );
        assert!(undrain_resp.ok);
        assert!(undrain_resp.quota_revision > drain_resp.quota_revision);

        let ring_resp = call_action(
            &mut client,
            PoolActionReq {
                action: "set_ring".to_owned(),
                provider: "openai".to_owned(),
                account_fp: backup_fp.clone(),
                trust_ring: Some("org_zdr".to_owned()),
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        );
        assert!(ring_resp.ok);

        let cas_fail = call_action(
            &mut client,
            PoolActionReq {
                action: "reset".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: Some(999_999),
                surface_kind: Some("desktop_gui".to_owned()),
            },
        );
        assert!(!cas_fail.ok);
        assert_eq!(cas_fail.detail, "token_epoch conflict");

        let reset_ok = call_action(
            &mut client,
            PoolActionReq {
                action: "reset".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        );
        assert!(reset_ok.ok);

        let switch_ok = call_action(
            &mut client,
            PoolActionReq {
                action: "switch".to_owned(),
                provider: "openai".to_owned(),
                account_fp: backup_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        );
        assert!(switch_ok.ok);

        // Confirm faults cleared on work-seat.
        let pstat2_bytes = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS post-reset: {e}"));
        let pstat2: PoolStatusResp = serde_json::from_slice(&pstat2_bytes)
            .unwrap_or_else(|e| panic!("decode pstat2: {e}"));
        let work_after = pstat2
            .accounts
            .iter()
            .find(|a| a.account_fp == work_fp)
            .unwrap_or_else(|| panic!("missing work-seat post-reset"));
        assert_eq!(work_after.consecutive_faults, 0);

        // Server-side fail-closed TV kiosk denial.
        let kiosk_body = serde_json::to_vec(&PoolActionReq {
            action: "drain".to_owned(),
            provider: "openai".to_owned(),
            account_fp: backup_fp,
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: Some("tv_kiosk".to_owned()),
        })
        .unwrap_or_else(|e| panic!("encode kiosk req: {e}"));
        assert!(
            client.call_raw(CMD_POOL_ACTION, kiosk_body).is_err(),
            "CMD_POOL_ACTION must fail closed for tv_kiosk"
        );

        let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
    })
    .await
    .unwrap_or_else(|e| panic!("blocking task panicked: {e}"));

    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}
