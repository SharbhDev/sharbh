//! External Tier 1 tests for `srxd` deep-link ingress, Cedar enforcement, cold-start buffering, and palette pagination.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_proto::{
    ApprovalDecideReq, DeepLinkDispatchReq, DeepLinkSource, DeepLinkTarget, EgressTier,
    LinkActionMode, MAX_CLIENT_INLINE_PAGE_BYTES, PaletteEntry, PaletteQueryReq, PaletteSummonReq,
};
use srxd::deep_link::{
    DEEP_LINK_APPROVAL_TTL, UI_COLD_START_BUFFER_TTL, paginate_palette_entries,
    parse_and_classify_deep_link,
};
use srxd::{DaemonConfig, DaemonRuntime};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "srxd-deeplink-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn boot_runtime(tag: &str, safe_mode: bool, egress: EgressTier) -> (PathBuf, DaemonRuntime) {
    let dir = temp_dir(tag);
    let state = dir.join("state");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    let mut cfg = DaemonConfig::zero_config(state, ws);
    cfg.safe_mode = safe_mode;
    let mut rt = DaemonRuntime::open(cfg).unwrap_or_else(|e| panic!("open srxd: {e}"));
    rt.axes.egress = egress;
    (dir, rt)
}

#[test]
fn server_reparse_classifies_modes_and_denies_auto_exec() {
    let open = parse_and_classify_deep_link("sharbh://v1/open-session?id=s42")
        .unwrap_or_else(|e| panic!("parse open: {e}"));
    assert_eq!(open.mode, LinkActionMode::Open);
    assert_eq!(
        open.target,
        DeepLinkTarget::OpenSession {
            id: "s42".to_owned()
        }
    );

    let stage = parse_and_classify_deep_link("srx://stage/palette?q=git%20diff")
        .unwrap_or_else(|e| panic!("parse stage: {e}"));
    assert_eq!(stage.mode, LinkActionMode::Stage);
    assert_eq!(
        stage.target,
        DeepLinkTarget::StagePalette {
            query: "git diff".to_owned()
        }
    );

    let confirm =
        parse_and_classify_deep_link("srx://thread/room-9?relay=https%3A%2F%2Frelay.example.com")
            .unwrap_or_else(|e| panic!("parse confirm: {e}"));
    assert_eq!(confirm.mode, LinkActionMode::Confirm);
    assert!(matches!(confirm.target, DeepLinkTarget::JoinThread { .. }));

    assert!(parse_and_classify_deep_link("srx://run?cmd=whoami").is_err());
    assert!(parse_and_classify_deep_link("srx-ref://file/wt/a.rs").is_err());
    assert!(parse_and_classify_deep_link("srx://stage/palette?q=bad\u{202E}").is_err());
}

#[test]
fn dispatch_enforces_osc8_airgap_safe_mode_and_two_phase_approval() {
    let (dir, rt) = boot_runtime("policy", false, EgressTier::InternetRelay);
    let t0 = Instant::now();

    // TerminalOsc8 Stage is denied by Cedar inv-17c.
    let denied_osc8 = rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://stage/palette?q=secret-token".to_owned(),
                source: DeepLinkSource::TerminalOsc8,
            },
            t0,
        )
        .unwrap_or_else(|e| panic!("osc8 stage: {e}"));
    assert_eq!(denied_osc8.mode, LinkActionMode::Deny);

    // Valid Confirm returns approval_id + challenge_blake3 and enforces single-flight lock.
    let t1 = t0 + Duration::from_secs(2);
    let confirm = rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://thread/room-1?relay=https%3A%2F%2Frelay.example.com".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t1,
        )
        .unwrap_or_else(|e| panic!("confirm dispatch: {e}"));
    assert_eq!(confirm.mode, LinkActionMode::Confirm);
    let approval_id = confirm
        .approval_id
        .clone()
        .unwrap_or_else(|| panic!("missing approval_id"));
    let digest = confirm
        .challenge_blake3
        .unwrap_or_else(|| panic!("missing challenge_blake3"));

    // Second Confirm while active is denied by single-flight lock.
    let second = rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://thread/room-2?relay=https%3A%2F%2Frelay.example.com".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t1 + Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("second confirm: {e}"));
    assert_eq!(second.mode, LinkActionMode::Deny);

    // Bad digest fails closed and retains lock.
    let bad = rt.maybe_settle_deep_link_approval_at(
        &ApprovalDecideReq {
            approval_id: approval_id.clone(),
            allow: true,
            actor: "operator".to_owned(),
            note: None,
            payload_blake3: Some([0xAAu8; 32]),
        },
        t1 + Duration::from_secs(2),
    );
    assert!(bad.is_err());

    // Matching digest settles and releases single-flight lock.
    let settled = rt
        .maybe_settle_deep_link_approval_at(
            &ApprovalDecideReq {
                approval_id: approval_id.clone(),
                allow: true,
                actor: "operator".to_owned(),
                note: None,
                payload_blake3: Some(digest),
            },
            t1 + Duration::from_secs(3),
        )
        .unwrap_or_else(|e| panic!("settle: {e}"));
    assert!(settled.is_some());

    // After 60 s TTL an unsettled lock releases automatically.
    let t2 = t1 + Duration::from_secs(10);
    let c2 = rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://thread/room-3?relay=https%3A%2F%2Frelay.example.com".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t2,
        )
        .unwrap_or_else(|e| panic!("c2: {e}"));
    assert_eq!(c2.mode, LinkActionMode::Confirm);
    let c3 = rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://thread/room-4?relay=https%3A%2F%2Frelay.example.com".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t2 + DEEP_LINK_APPROVAL_TTL + Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("c3 after TTL: {e}"));
    assert_eq!(c3.mode, LinkActionMode::Confirm);

    // Safe mode keeps Open and Stage active while blocking Confirm.
    let (safe_dir, safe_rt) = boot_runtime("safemode", true, EgressTier::InternetRelay);
    let safe_open = safe_rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "sharbh://v1/show-plan".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t0,
        )
        .unwrap_or_else(|e| panic!("safe open: {e}"));
    assert_eq!(safe_open.mode, LinkActionMode::Open);
    let safe_confirm = safe_rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://thread/room-5?relay=https%3A%2F%2Frelay.example.com".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t0 + Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("safe confirm: {e}"));
    assert_eq!(safe_confirm.mode, LinkActionMode::Deny);

    // AirgapLocal blocks thread Confirm links.
    let (airgap_dir, airgap_rt) = boot_runtime("airgap", false, EgressTier::AirgapLocal);
    let ag = airgap_rt
        .handle_deep_link_dispatch_at(
            &DeepLinkDispatchReq {
                raw_uri: "srx://thread/room-6?relay=https%3A%2F%2Frelay.example.com".to_owned(),
                source: DeepLinkSource::OsHandler,
            },
            t0,
        )
        .unwrap_or_else(|e| panic!("airgap confirm: {e}"));
    assert_eq!(ag.mode, LinkActionMode::Deny);

    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(safe_dir);
    let _ = std::fs::remove_dir_all(airgap_dir);
}

/// The desktop app opens one `ui` subscription and more for `quota.updated` and `chat`.
#[cfg(unix)]
#[tokio::test]
async fn palette_and_links_reach_the_app_next_to_other_subscriptions() {
    use srx_proto::{
        CMD_DEEP_LINK_DISPATCH, CMD_EVENTS_SUBSCRIBE, CMD_PALETTE_SUMMON, DaemonEventFrame,
        EventsSubscribeReq, LocalRpcClient, PaletteSummonResp, SocketPlane,
    };
    use std::path::Path;
    use std::sync::Arc;
    use tokio::sync::Notify;

    fn subscribe(sock: &Path, topic: &str) -> LocalRpcClient {
        let mut conn = LocalRpcClient::connect(sock, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect {topic}: {e}"));
        let body = serde_json::to_vec(&EventsSubscribeReq {
            last_seq: 0,
            topics: vec![topic.to_owned()],
        })
        .unwrap_or_else(|e| panic!("encode {topic}: {e}"));
        let _ = conn
            .call_raw(CMD_EVENTS_SUBSCRIBE, body)
            .unwrap_or_else(|e| panic!("subscribe {topic}: {e}"));
        conn
    }

    fn next_ui_kind(app: &mut LocalRpcClient) -> Option<String> {
        app.set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap_or_else(|e| panic!("set timeout: {e}"));
        let (_hdr, env) = app.try_recv_push().ok().flatten()?;
        let frame: DaemonEventFrame = serde_json::from_slice(&env.body_bytes).ok()?;
        let payload: serde_json::Value = serde_json::from_str(&frame.payload_json).ok()?;
        payload["kind"].as_str().map(str::to_owned)
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Keep the path short: macOS caps Unix socket paths near 104 bytes.
    let dir = std::env::temp_dir().join(format!("srxd-pal-{nanos}"));
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(dir.join("s"), ws))
            .unwrap_or_else(|e| panic!("open srxd: {e}")),
    );
    let stop = Arc::new(Notify::new());
    let server = tokio::spawn(srxd::server::serve_daemon(
        Arc::clone(&rt),
        Arc::clone(&stop),
    ));
    for _ in 0..200 {
        if rt.client_sock.exists() && rt.admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let sock = rt.client_sock.clone();
    let counter = Arc::clone(&rt);
    tokio::task::spawn_blocking(move || {
        let mut app = subscribe(&sock, "ui");
        let _quota = subscribe(&sock, "quota.updated");
        let _chat = subscribe(&sock, "chat");
        // The acknowledgment comes before the push task starts, so give the tasks time to run.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(counter.ui_subscriber_count(), 1);

        let mut cli = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect cli: {e}"));
        let summon = serde_json::to_vec(&PaletteSummonReq { query: None })
            .unwrap_or_else(|e| panic!("encode summon: {e}"));
        let reply = cli
            .call_raw(CMD_PALETTE_SUMMON, summon)
            .unwrap_or_else(|e| panic!("summon: {e}"));
        let reply: PaletteSummonResp =
            serde_json::from_slice(&reply).unwrap_or_else(|e| panic!("decode summon: {e}"));
        assert!(reply.delivered);
        assert_eq!(next_ui_kind(&mut app).as_deref(), Some("palette_summon"));

        let link = serde_json::to_vec(&DeepLinkDispatchReq {
            raw_uri: "sharbh://v1/open-session?id=s42".to_owned(),
            source: DeepLinkSource::OsHandler,
        })
        .unwrap_or_else(|e| panic!("encode link: {e}"));
        let _ = cli
            .call_raw(CMD_DEEP_LINK_DISPATCH, link)
            .unwrap_or_else(|e| panic!("link: {e}"));
        assert_eq!(next_ui_kind(&mut app).as_deref(), Some("deep_link"));

        // The last `ui` subscriber leaves: a later summon waits for the next app again.
        drop(app);
        for _ in 0..200 {
            if counter.ui_subscriber_count() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(counter.ui_subscriber_count(), 0);
    })
    .await
    .unwrap_or_else(|e| panic!("client task: {e}"));

    stop.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(10), server).await;
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cold_start_ui_buffer_ttl_and_palette_pagination() {
    let (dir, rt) = boot_runtime("ui-buf", false, EgressTier::AirgapLocal);
    let t0 = Instant::now();

    // No UI subscriber -> buffered (`delivered == false`).
    let summon = rt
        .handle_palette_summon_at(
            &PaletteSummonReq {
                query: Some("plan".to_owned()),
            },
            t0,
        )
        .unwrap_or_else(|e| panic!("summon: {e}"));
    assert!(!summon.delivered);

    // Subscriber attaching within 15 s receives buffered event.
    let drained = rt.register_ui_subscriber_at(t0 + Duration::from_secs(5));
    assert!(drained.is_some_and(|j| j.contains("palette_summon")));
    assert_eq!(rt.ui_subscriber_count(), 1);
    rt.unregister_ui_subscriber();
    assert_eq!(rt.ui_subscriber_count(), 0);

    // Buffer expires after 15 s TTL.
    let _ = rt.handle_palette_summon_at(
        &PaletteSummonReq {
            query: Some("stale".to_owned()),
        },
        t0 + Duration::from_secs(6),
    );
    let expired =
        rt.register_ui_subscriber_at(t0 + Duration::from_secs(6) + UI_COLD_START_BUFFER_TTL);
    assert!(expired.is_none());
    rt.unregister_ui_subscriber();

    // Palette query handles filtering and pagination within 48 KiB.
    let q = rt
        .handle_palette_query(&PaletteQueryReq {
            query: "plan".to_owned(),
            cursor: None,
            limit: 10,
        })
        .unwrap_or_else(|e| panic!("palette query: {e}"));
    assert!(!q.items.is_empty());

    let big_entries: Vec<PaletteEntry> = (0..64)
        .map(|i| PaletteEntry {
            id: format!("session:{i}"),
            title: "x".repeat(1_200),
            kind: "session".to_owned(),
            workspace: Some("/workspace".to_owned()),
        })
        .collect();
    let page =
        paginate_palette_entries(&big_entries, 0, 64).unwrap_or_else(|e| panic!("paginate: {e}"));
    let page_bytes = serde_json::to_vec(&page).unwrap_or_default().len();
    assert!(page_bytes <= MAX_CLIENT_INLINE_PAGE_BYTES);
    assert!(page.next_cursor.is_some());

    let _ = std::fs::remove_dir_all(dir);
}
