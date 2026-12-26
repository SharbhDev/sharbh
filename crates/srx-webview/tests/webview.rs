#![forbid(unsafe_code)]

use srx_proto::EgressTier;
use srx_sandbox::{LoopbackPreviewProxy, PreviewProxy, PreviewRoute};
use srx_webview::{
    BrowserProfileId, FrameContext, FrameElementSpec, HumanGestureToken, IsolatedWebviewEngine,
    LinkPreviewRequest, MAX_GESTURE_TTL_MS, PreviewRedirectHop, ProfileStorageLayout,
    TrustedChromeVault, VaultOrigin, WebviewAction, WebviewError, WebviewHost, WebviewPolicy,
    dispatch_ipc_json, render_pdf_visual_preview, sanitize_link_preview_card,
    validate_link_preview_request,
};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use uuid::Uuid;

fn setup_proxy(branch: &str, wt: &str, now_ns: i64) -> (Arc<LoopbackPreviewProxy>, String) {
    let proxy = Arc::new(LoopbackPreviewProxy::new());
    let host = LoopbackPreviewProxy::format_loopback_host(branch, wt);
    proxy
        .register_route(
            &PreviewRoute {
                branch_slug: branch.to_owned(),
                worktree_id: wt.to_owned(),
                leased_port: 4173,
                loopback_host: host.clone(),
                expires_ns: now_ns + 60_000_000_000,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("register route: {e}"));
    (proxy, host)
}

#[test]
fn profile_isolation_storage_dirs_and_preview_proxy_guard() {
    let dir = std::env::temp_dir().join(format!("srx-wv-prof-{}", Uuid::now_v7()));
    let now_ns = 1_000_000_000i64;
    let (proxy, host) = setup_proxy("feat-ui", "wt-7", now_ns);

    assert!(BrowserProfileId::parse("").is_err());
    assert!(BrowserProfileId::parse("../escape").is_err());
    assert!(BrowserProfileId::parse("UPPER").is_err());

    let p_a = BrowserProfileId::parse("work_a").unwrap_or_else(|e| panic!("p_a: {e}"));
    let p_b = BrowserProfileId::parse("work_b").unwrap_or_else(|e| panic!("p_b: {e}"));
    let layout_a =
        ProfileStorageLayout::ensure(&dir, &p_a).unwrap_or_else(|e| panic!("dir a: {e}"));
    let layout_b =
        ProfileStorageLayout::ensure(&dir, &p_b).unwrap_or_else(|e| panic!("dir b: {e}"));
    assert_ne!(layout_a.cookies_dir, layout_b.cookies_dir);
    assert_ne!(layout_a.cache_dir, layout_b.cache_dir);
    assert_ne!(layout_a.storage_dir, layout_b.storage_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&layout_a.cookies_dir)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    let engine = IsolatedWebviewEngine::new(Some(proxy), EgressTier::InternetRelay, false);
    engine
        .open_profile_sync(WebviewPolicy {
            profile: p_a.clone(),
            user_agent_override: Some("UA-A".to_owned()),
            allow_downloads: false,
            preview_proxy_only: true,
        })
        .unwrap_or_else(|e| panic!("open a: {e}"));
    engine
        .open_profile_sync(WebviewPolicy {
            profile: p_b.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: true,
        })
        .unwrap_or_else(|e| panic!("open b: {e}"));

    engine
        .set_cookie(&p_a, "sid", "token-a")
        .unwrap_or_else(|e| panic!("set cookie: {e}"));
    engine
        .set_storage(&p_a, "theme", "sharbh-dark")
        .unwrap_or_else(|e| panic!("set storage: {e}"));
    assert_eq!(engine.get_cookie(&p_b, "sid"), Ok(None));
    assert_eq!(engine.get_storage(&p_b, "theme"), Ok(None));

    // Flat registered .localhost succeeds.
    assert!(
        engine
            .navigate(&p_a, &format!("http://{host}/"), &[], &[], now_ns)
            .is_ok()
    );
    // Raw loopback, IPv6 loopback, bare localhost, and unregistered .localhost are denied.
    for blocked in [
        "http://127.0.0.1:4173/",
        "http://[::1]:4173/",
        "http://localhost:4173/",
        "http://other-deadbeef.localhost/",
        "http://a.b.localhost/",
    ] {
        assert!(
            matches!(
                engine.navigate(&p_a, blocked, &[], &[], now_ns),
                Err(WebviewError::PreviewProxyRequired(_))
            ),
            "expected PreviewProxyRequired for {blocked}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn element_refs_enforce_frame_epoch_and_approval_gates() {
    let now_ns = 1_000_000_000i64;
    let (proxy, host) = setup_proxy("main", "wt-2", now_ns);
    let engine = IsolatedWebviewEngine::new(Some(proxy), EgressTier::AirgapLocal, false);
    let p = BrowserProfileId::parse("agent-prof").unwrap_or_else(|e| panic!("prof: {e}"));
    engine
        .open_profile_sync(WebviewPolicy {
            profile: p.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: true,
        })
        .unwrap_or_else(|e| panic!("open: {e}"));

    let url = format!("http://{host}/app");
    let e1 = engine
        .navigate(
            &p,
            &url,
            &[],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Save sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890"
                    .to_owned(),
            }],
            now_ns,
        )
        .unwrap_or_else(|e| panic!("nav1: {e}"));
    let refs = engine
        .snapshot_refs_sync(&p, 64)
        .unwrap_or_else(|e| panic!("snap: {e}"));
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].handle, "@e1");
    assert_eq!(refs[0].frame_epoch, e1);
    assert!(!refs[0].accessible_name.contains("sk-ant-api03"));

    // Cross-origin form submit requires approval; same-origin does not.
    let same_submit = serde_json::to_string(&WebviewAction::SubmitForm {
        target_origin: format!("http://{host}"),
        user_approved: false,
    })
    .unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(engine.invoke_ref_sync(&p, &refs[0], &same_submit).is_ok());

    let xorig_unapproved = serde_json::to_string(&WebviewAction::SubmitForm {
        target_origin: "https://external.example".to_owned(),
        user_approved: false,
    })
    .unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(matches!(
        engine.invoke_ref_sync(&p, &refs[0], &xorig_unapproved),
        Err(WebviewError::ApprovalRequired(_))
    ));

    let xorig_approved = serde_json::to_string(&WebviewAction::SubmitForm {
        target_origin: "https://external.example".to_owned(),
        user_approved: true,
    })
    .unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(
        engine
            .invoke_ref_sync(&p, &refs[0], &xorig_approved)
            .is_ok()
    );

    // File upload always requires approval.
    let upload_unapproved = serde_json::to_string(&WebviewAction::FileUpload {
        file_name: "notes.md".to_owned(),
        target_origin: format!("http://{host}"),
        user_approved: false,
    })
    .unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(matches!(
        engine.invoke_ref_sync(&p, &refs[0], &upload_unapproved),
        Err(WebviewError::ApprovalRequired(_))
    ));

    // Navigating advances frame_epoch and invalidates the old handle.
    let e2 = engine
        .navigate(&p, &url, &[], &[], now_ns)
        .unwrap_or_else(|e| panic!("nav2: {e}"));
    assert!(e2 > e1);
    let click = serde_json::to_string(&WebviewAction::Click).unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(matches!(
        engine.invoke_ref_sync(&p, &refs[0], &click),
        Err(WebviewError::StaleElementEpoch {
            expected,
            got
        }) if expected == e2 && got == e1
    ));
}

#[test]
fn visual_pdf_preview_renders_and_rejects_active_content() {
    let valid = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Title (Design ghp_1234567890abcdefghijklmnopqrstuvwxyz) >> endobj\n2 0 obj << /Type /Page >> endobj\n(Page one text)\n";
    let out =
        render_pdf_visual_preview(valid, 0, 128, 96).unwrap_or_else(|e| panic!("render pdf: {e}"));
    assert_eq!(out.pdf_version, "1.7");
    assert_eq!(out.page_count, 1);
    assert!(!out.title.contains("ghp_"));
    assert!(out.external_handoff_required);
    assert!(out.rendered_page.rgba_pixels.is_empty());
    assert_eq!(out.rendered_page.width, 0);
    assert_eq!(out.rendered_page.height, 0);
    assert!(out.rendered_page.text_excerpt.contains("Page one text"));

    assert!(render_pdf_visual_preview(b"not a pdf", 0, 64, 64).is_err());
    assert!(render_pdf_visual_preview(b"%PDF-1.7\n/JavaScript (alert(1))", 0, 64, 64).is_err());
    assert!(render_pdf_visual_preview(b"%PDF-1.7\n/Launch /Win", 0, 64, 64).is_err());
    assert!(render_pdf_visual_preview(valid, 1, 64, 64).is_err());
}

#[test]
fn raster_preview_decodes_png_jpeg_webp_and_enforces_caps() {
    use image::{ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};
    use srx_webview::{MAX_RASTER_FILE_BYTES, decode_raster_preview};
    use std::io::Cursor;

    let rgba = RgbaImage::from_pixel(2, 2, Rgba([10, 20, 30, 255]));
    let rgb = RgbImage::from_pixel(2, 2, Rgb([10, 20, 30]));

    let mut png_bytes = Vec::new();
    rgba.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .unwrap_or_else(|e| panic!("encode png: {e}"));
    let decoded_png =
        decode_raster_preview(&png_bytes).unwrap_or_else(|e| panic!("png decode: {e}"));
    assert_eq!(decoded_png.format, "png");
    assert_eq!(decoded_png.width, 2);
    assert_eq!(decoded_png.height, 2);
    assert_eq!(decoded_png.rgba_pixels.len(), 16);

    let mut jpeg_bytes = Vec::new();
    rgb.write_to(&mut Cursor::new(&mut jpeg_bytes), ImageFormat::Jpeg)
        .unwrap_or_else(|e| panic!("encode jpeg: {e}"));
    let decoded_jpeg =
        decode_raster_preview(&jpeg_bytes).unwrap_or_else(|e| panic!("jpeg decode: {e}"));
    assert_eq!(decoded_jpeg.format, "jpeg");
    assert_eq!(decoded_jpeg.width, 2);
    assert_eq!(decoded_jpeg.height, 2);
    assert_eq!(decoded_jpeg.rgba_pixels.len(), 16);

    let mut webp_bytes = Vec::new();
    rgba.write_to(&mut Cursor::new(&mut webp_bytes), ImageFormat::WebP)
        .unwrap_or_else(|e| panic!("encode webp: {e}"));
    let decoded_webp =
        decode_raster_preview(&webp_bytes).unwrap_or_else(|e| panic!("webp decode: {e}"));
    assert_eq!(decoded_webp.format, "webp");
    assert_eq!(decoded_webp.width, 2);
    assert_eq!(decoded_webp.height, 2);
    assert_eq!(decoded_webp.rgba_pixels.len(), 16);

    // Reject SVG and PDF payloads.
    assert!(matches!(
        decode_raster_preview(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
        Err(WebviewError::ImageRejected(_))
    ));
    assert!(matches!(
        decode_raster_preview(b"%PDF-1.7\n"),
        Err(WebviewError::ImageRejected(_))
    ));

    // Reject inputs over 10 MiB before decode.
    let oversized = vec![0u8; MAX_RASTER_FILE_BYTES + 1];
    assert!(matches!(
        decode_raster_preview(&oversized),
        Err(WebviewError::ImageRejected(_))
    ));

    // Reject decompression-bomb header (3000x3000x4 = 36 MiB > 16 MiB) before pixel allocation.
    let mut bomb = png_bytes[..16].to_vec();
    bomb.extend_from_slice(&3000u32.to_be_bytes());
    bomb.extend_from_slice(&3000u32.to_be_bytes());
    bomb.extend_from_slice(&png_bytes[24..]);
    assert!(matches!(
        decode_raster_preview(&bomb),
        Err(WebviewError::ImageRejected(_))
    ));
}

#[test]
fn trusted_vault_enforces_top_frame_origin_gesture_and_zero_ipc_exposure() {
    let mut vault = TrustedChromeVault::new();
    let prof_a = BrowserProfileId::parse("main_a").unwrap_or_else(|e| panic!("a: {e}"));
    let prof_b = BrowserProfileId::parse("main_b").unwrap_or_else(|e| panic!("b: {e}"));
    let origin_ok =
        VaultOrigin::parse("https://login.example.org").unwrap_or_else(|e| panic!("o1: {e}"));
    let origin_evil =
        VaultOrigin::parse("https://evil.example.org").unwrap_or_else(|e| panic!("o2: {e}"));
    assert!(VaultOrigin::parse("http://example.org").is_err());
    assert!(VaultOrigin::parse("https://user:pass@example.org").is_err());

    vault
        .store_credential(
            prof_a.clone(),
            origin_ok.clone(),
            "alice".to_owned(),
            "super-secret-pw".to_owned(),
        )
        .unwrap_or_else(|e| panic!("store: {e}"));

    // Subframe denied.
    assert!(matches!(
        vault.autofill_for_trusted_chrome(
            &prof_a,
            &origin_ok,
            &origin_ok,
            FrameContext::Subframe,
            HumanGestureToken::new(10, 1_000),
            1_100,
        ),
        Err(WebviewError::SubframeAutofillDenied)
    ));
    // Cross-origin denied.
    assert!(matches!(
        vault.autofill_for_trusted_chrome(
            &prof_a,
            &origin_ok,
            &origin_evil,
            FrameContext::TopFrame,
            HumanGestureToken::new(11, 1_000),
            1_100,
        ),
        Err(WebviewError::OriginMismatch { .. })
    ));
    // Wrong profile denied.
    assert!(matches!(
        vault.autofill_for_trusted_chrome(
            &prof_b,
            &origin_ok,
            &origin_ok,
            FrameContext::TopFrame,
            HumanGestureToken::new(12, 1_000),
            1_100,
        ),
        Err(WebviewError::VaultEntryNotFound(_))
    ));
    // Expired gesture denied.
    assert!(matches!(
        vault.autofill_for_trusted_chrome(
            &prof_a,
            &origin_ok,
            &origin_ok,
            FrameContext::TopFrame,
            HumanGestureToken::new(13, 1_000),
            1_000 + MAX_GESTURE_TTL_MS + 1,
        ),
        Err(WebviewError::HumanGestureRequired)
    ));

    // Valid call returns redacted-Debug Zeroizing lease; replaying gesture fails.
    let lease = vault
        .autofill_for_trusted_chrome(
            &prof_a,
            &origin_ok,
            &origin_ok,
            FrameContext::TopFrame,
            HumanGestureToken::new(14, 1_000),
            1_200,
        )
        .unwrap_or_else(|e| panic!("autofill: {e}"));
    assert_eq!(lease.username(), "alice");
    assert_eq!(lease.password(), "super-secret-pw");
    assert!(!format!("{lease:?}").contains("super-secret-pw"));
    assert!(!format!("{vault:?}").contains("super-secret-pw"));
    assert!(matches!(
        vault.autofill_for_trusted_chrome(
            &prof_a,
            &origin_ok,
            &origin_ok,
            FrameContext::TopFrame,
            HumanGestureToken::new(14, 1_000),
            1_250,
        ),
        Err(WebviewError::HumanGestureRequired)
    ));

    // Agent IPC has zero vault opcodes (rejected fail-closed).
    let engine = IsolatedWebviewEngine::default();
    let resp = dispatch_ipc_json(
        &engine,
        br#"{"op":"ReadVaultPassword","origin":"https://login.example.org"}"#,
    );
    assert!(!resp.ok);
}

#[test]
fn ssrf_link_preview_guards_ips_redirects_airgap_and_scrubs_cards() {
    let now_ns = 1_000_000_000i64;
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    let ok = validate_link_preview_request(
        &LinkPreviewRequest {
            url: "https://example.org/docs".to_owned(),
            resolved_ips: vec![public_ip],
            egress_tier: EgressTier::InternetRelay,
            allow_lan_rfc1918: false,
            redirect_hops: Vec::new(),
        },
        None,
        now_ns,
    )
    .unwrap_or_else(|e| panic!("valid preview: {e}"));
    assert_eq!(ok.pinned_ip, Some(public_ip));

    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let res = validate_link_preview_request(
            &LinkPreviewRequest {
                url: "https://example.org/hook".to_owned(),
                resolved_ips: vec![bad_ip],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                redirect_hops: Vec::new(),
            },
            None,
            now_ns,
        );
        assert!(res.is_err(), "expected SSRF denial for {bad_ip}");
    }

    // Airgap blocks external previews.
    assert!(
        validate_link_preview_request(
            &LinkPreviewRequest {
                url: "https://example.org".to_owned(),
                resolved_ips: vec![public_ip],
                egress_tier: EgressTier::AirgapLocal,
                allow_lan_rfc1918: false,
                redirect_hops: Vec::new(),
            },
            None,
            now_ns,
        )
        .is_err()
    );

    // Redirect to metadata IP blocked.
    assert!(
        validate_link_preview_request(
            &LinkPreviewRequest {
                url: "https://example.org/start".to_owned(),
                resolved_ips: vec![public_ip],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                redirect_hops: vec![PreviewRedirectHop {
                    url: "https://internal.example/meta".to_owned(),
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
                }],
            },
            None,
            now_ns,
        )
        .is_err()
    );

    // > 3 redirects blocked.
    assert!(
        validate_link_preview_request(
            &LinkPreviewRequest {
                url: "https://example.org/0".to_owned(),
                resolved_ips: vec![public_ip],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                redirect_hops: (1..=4)
                    .map(|i| PreviewRedirectHop {
                        url: format!("https://example.org/{i}"),
                        resolved_ips: vec![public_ip],
                    })
                    .collect(),
            },
            None,
            now_ns,
        )
        .is_err()
    );

    let card = sanitize_link_preview_card(
        "https://example.org",
        "<b>Docs</b>",
        "<script>x</script>AKIAIOSFODNN7EXAMPLE123456",
    );
    assert_eq!(card.title, "Docs");
    assert!(!card.description.contains("<script>"));
    assert!(!card.description.contains("AKIAIOSFODNN7"));
}

#[cfg(unix)]
#[test]
fn uds_ipc_roundtrip_sets_0600_and_binary_self_test_passes() {
    use srx_webview::{WebviewIpcClient, WebviewIpcRequest, WebviewIpcServer};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let sock_path = std::env::temp_dir().join(format!("srx-wv-{}.sock", Uuid::now_v7()));
    let server = WebviewIpcServer::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
    let mode = fs::metadata(&sock_path)
        .unwrap_or_else(|e| panic!("meta: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let sock_clone = sock_path.clone();
    let handle = std::thread::spawn(move || {
        let engine = IsolatedWebviewEngine::default();
        server.serve_one(&engine)
    });
    let resp = WebviewIpcClient::send(&sock_clone, &WebviewIpcRequest::Ping)
        .unwrap_or_else(|e| panic!("send ping: {e}"));
    assert!(resp.ok);
    let joined = handle
        .join()
        .unwrap_or_else(|_| panic!("server join failed"));
    assert!(joined.is_ok());

    let bin = env!("CARGO_BIN_EXE_srx-webview");
    let out = Command::new(bin)
        .arg("--self-test")
        .output()
        .unwrap_or_else(|e| panic!("run self-test: {e}"));
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("srx-webview self-test OK:"));
}

#[test]
fn webview_host_trait_is_object_safe_and_vault_free() {
    let engine = IsolatedWebviewEngine::default();
    let _host: &dyn WebviewHost = &engine;
}

#[test]
fn ipc_validates_plugin_ui_frame_and_blocks_revoked_or_https() {
    let engine = IsolatedWebviewEngine::default();
    let valid_req = srx_webview::WebviewIpcRequest::ValidatePluginUiFrame {
        spec: srx_webview::PluginUiFrameSpec {
            plugin_id: "acme/widget".to_owned(),
            widget_uri: "ui://acme/widget/panel".to_owned(),
            title: "Acme Widget".to_owned(),
            max_payload_bytes: 16_384,
            plugin_active: true,
            plugin_revoked: false,
            trust_rank: srx_proto::TrustRank::VerifiedArtifact,
        },
    };
    let valid_bytes = serde_json::to_vec(&valid_req).unwrap_or_default();
    let ok_resp = srx_webview::dispatch_ipc_json(&engine, &valid_bytes);
    assert!(ok_resp.ok, "unexpected error: {:?}", ok_resp.error);
    let payload = ok_resp.payload.unwrap_or_default();
    assert_eq!(payload["allow_vault_autofill"], false);
    assert_eq!(payload["allow_downloads"], false);
    assert_eq!(payload["sandbox_attr"], "allow-scripts");

    for (plugin_revoked, widget_uri) in [
        (true, "ui://acme/widget/panel"),
        (false, "https://evil.example/w"),
    ] {
        let bad_req = srx_webview::WebviewIpcRequest::ValidatePluginUiFrame {
            spec: srx_webview::PluginUiFrameSpec {
                plugin_id: "acme/widget".to_owned(),
                widget_uri: widget_uri.to_owned(),
                title: "Acme Widget".to_owned(),
                max_payload_bytes: 16_384,
                plugin_active: true,
                plugin_revoked,
                trust_rank: srx_proto::TrustRank::VerifiedArtifact,
            },
        };
        let bad_bytes = serde_json::to_vec(&bad_req).unwrap_or_default();
        let err_resp = srx_webview::dispatch_ipc_json(&engine, &bad_bytes);
        assert!(!err_resp.ok);
        assert!(
            err_resp
                .error
                .as_deref()
                .is_some_and(|e| e.contains("plugin UI frame policy denied")),
            "unexpected error: {:?}",
            err_resp.error
        );
    }
}

#[test]
fn media_role_allows_only_ping_pdf_and_raster_and_reports_30s_reap() {
    use srx_webview::WebviewIpcRequest;
    let engine = IsolatedWebviewEngine::default();
    let profile = BrowserProfileId::parse("media_test").unwrap_or_else(|e| panic!("profile: {e}"));

    let ping = srx_webview::dispatch_ipc_request_for_role(
        &engine,
        srx_webview::WebviewRole::Media,
        WebviewIpcRequest::Ping,
    );
    assert!(ping.ok);
    let payload = ping.payload.unwrap_or_default();
    assert_eq!(payload["role"], "media");
    assert_eq!(payload["idle_reap_secs"], srx_webview::MEDIA_IDLE_REAP_SECS);
    assert_eq!(srx_webview::MEDIA_IDLE_REAP_SECS, 30);

    let pdf_ok = srx_webview::dispatch_ipc_request_for_role(
        &engine,
        srx_webview::WebviewRole::Media,
        WebviewIpcRequest::RenderPdfPreview {
            pdf_bytes: b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n".to_vec(),
            page_index: 0,
            width: 64,
            height: 64,
        },
    );
    assert!(pdf_ok.ok, "media PDF denied: {:?}", pdf_ok.error);

    let raster_req = WebviewIpcRequest::DecodeRasterPreview {
        image_bytes: vec![0x89, 0x50, 0x4E, 0x47],
    };
    let raster_resp = srx_webview::dispatch_ipc_request_for_role(
        &engine,
        srx_webview::WebviewRole::Media,
        raster_req,
    );
    // Allowed by role gate even when truncated PNG fails decoding.
    assert!(
        !raster_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("denied in srx-webview 'media' role")),
        "media raster unexpectedly blocked by role gate: {:?}",
        raster_resp.error
    );

    let denied_reqs = vec![
        WebviewIpcRequest::OpenProfile {
            policy: WebviewPolicy {
                profile: profile.clone(),
                user_agent_override: None,
                allow_downloads: false,
                preview_proxy_only: true,
            },
        },
        WebviewIpcRequest::Navigate {
            profile: profile.clone(),
            url: "https://example.org".to_owned(),
            resolved_ips: Vec::new(),
            elements: Vec::new(),
        },
        WebviewIpcRequest::SnapshotRefs {
            profile: profile.clone(),
            max_tokens: 16,
        },
        WebviewIpcRequest::InvokeRef {
            profile: profile.clone(),
            target: srx_webview::ElementRef {
                handle: "@e1".to_owned(),
                role: "button".to_owned(),
                accessible_name: "Go".to_owned(),
                frame_epoch: 1,
            },
            action_json: "{}".to_owned(),
        },
        WebviewIpcRequest::ValidateLinkPreview {
            request: LinkPreviewRequest {
                url: "https://example.org".to_owned(),
                resolved_ips: Vec::new(),
                egress_tier: EgressTier::AirgapLocal,
                allow_lan_rfc1918: false,
                redirect_hops: Vec::new(),
            },
        },
        WebviewIpcRequest::AddToChat {
            profile: profile.clone(),
            handle: "@e1".to_owned(),
            frame_epoch: 1,
        },
        WebviewIpcRequest::InspectLogs { profile },
        WebviewIpcRequest::ValidatePluginUiFrame {
            spec: srx_webview::PluginUiFrameSpec {
                plugin_id: "acme/widget".to_owned(),
                widget_uri: "ui://acme/widget/panel".to_owned(),
                title: "Widget".to_owned(),
                max_payload_bytes: 1024,
                plugin_active: true,
                plugin_revoked: false,
                trust_rank: srx_proto::TrustRank::VerifiedArtifact,
            },
        },
    ];
    for req in denied_reqs {
        let resp = srx_webview::dispatch_ipc_request_for_role(
            &engine,
            srx_webview::WebviewRole::Media,
            req,
        );
        assert!(!resp.ok);
        assert!(
            resp.error
                .as_deref()
                .is_some_and(|e| e.contains("denied in srx-webview 'media' role")),
            "expected RoleDenied, got: {:?}",
            resp.error
        );
    }

    let browser_ping = srx_webview::dispatch_ipc_request(&engine, WebviewIpcRequest::Ping);
    assert!(browser_ping.ok);
    let bp = browser_ping.payload.unwrap_or_default();
    assert_eq!(bp["role"], "browser");
    assert_eq!(bp["idle_reap_secs"], srx_webview::BROWSER_IDLE_REAP_SECS);
}

#[test]
fn tagged_ipc_frames_enforce_0x01_0x02_tags_be_lengths_and_bounds() {
    let json_frame = srx_webview::TaggedIpcFrame::Json(br#"{"op":"Ping"}"#.to_vec());
    let encoded_json = srx_webview::encode_tagged_frame(&json_frame)
        .unwrap_or_else(|e| panic!("encode json: {e}"));
    assert_eq!(encoded_json[0], srx_webview::IPC_TAG_JSON);
    assert_eq!(
        u32::from_be_bytes([
            encoded_json[1],
            encoded_json[2],
            encoded_json[3],
            encoded_json[4],
        ]) as usize,
        br#"{"op":"Ping"}"#.len()
    );
    assert_eq!(
        srx_webview::decode_tagged_frame(&encoded_json),
        Ok(json_frame)
    );

    let media_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let media_frame = srx_webview::TaggedIpcFrame::BinaryMedia(media_bytes.clone());
    let encoded_media = srx_webview::encode_tagged_frame(&media_frame)
        .unwrap_or_else(|e| panic!("encode media: {e}"));
    assert_eq!(encoded_media[0], srx_webview::IPC_TAG_BINARY_MEDIA);
    assert_eq!(
        srx_webview::decode_tagged_frame(&encoded_media),
        Ok(media_frame)
    );

    assert!(srx_webview::decode_tagged_frame(&[0x01, 0, 0]).is_err());
    assert!(srx_webview::decode_tagged_frame(&[0x99, 0, 0, 0, 1, b'x']).is_err());
    let mut trailing = encoded_media.clone();
    trailing.push(0);
    assert!(srx_webview::decode_tagged_frame(&trailing).is_err());
    assert!(srx_webview::decode_tagged_frame(&encoded_media[..encoded_media.len() - 1]).is_err());
    let oversized_len = (srx_webview::MAX_IPC_FRAME_BYTES as u32 + 1).to_be_bytes();
    assert!(
        srx_webview::decode_tagged_frame(&[
            srx_webview::IPC_TAG_BINARY_MEDIA,
            oversized_len[0],
            oversized_len[1],
            oversized_len[2],
            oversized_len[3],
        ])
        .is_err()
    );
    assert!(
        srx_webview::encode_tagged_frame(&srx_webview::TaggedIpcFrame::BinaryMedia(Vec::new()))
            .is_err()
    );
    assert!(
        srx_webview::decode_tagged_frame(&[srx_webview::IPC_TAG_BINARY_MEDIA, 0, 0, 0, 0]).is_err()
    );
    assert!(
        srx_webview::encode_tagged_frame(&srx_webview::TaggedIpcFrame::Json(b"{\0}".to_vec()))
            .is_err()
    );
    let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
    assert!(
        srx_webview::encode_tagged_frame(&srx_webview::TaggedIpcFrame::Json(deep.into_bytes()))
            .is_err()
    );
}

#[test]
fn svg_preview_renders_shapes_and_bundled_font_text_without_system_fonts() {
    let svg = br##"<svg width="64" height="32" viewBox="0 0 64 32"><rect width="64" height="32" fill="#102030"/><text x="4" y="22" font-size="16" fill="#ffffff">Hi</text></svg>"##;
    let out =
        srx_webview::render_svg_preview(svg, 64, 32).unwrap_or_else(|e| panic!("render svg: {e}"));
    assert_eq!(out.format, "svg");
    assert_eq!(out.width, 64);
    assert_eq!(out.height, 32);
    assert_eq!(out.rgba_pixels.len(), 64 * 32 * 4);
    let has_rect_pixel = out
        .rgba_pixels
        .as_chunks::<4>()
        .0
        .iter()
        .any(|p| p[3] == 255 && p[0] > 0);
    assert!(has_rect_pixel, "expected rendered SVG background pixels");

    let text_only_svg = br##"<svg width="64" height="32" viewBox="0 0 64 32"><text x="4" y="24" font-size="20" fill="#ff5500">AB</text></svg>"##;
    let text_out = srx_webview::render_svg_preview(text_only_svg, 64, 32)
        .unwrap_or_else(|e| panic!("render text svg: {e}"));
    let lit_text_pixels = text_out
        .rgba_pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[3] > 0 && p[0] > 0)
        .count();
    assert!(
        lit_text_pixels > 0,
        "expected bundled srx-font glyphs to rasterize non-empty <text> pixels"
    );

    let engine = IsolatedWebviewEngine::default();
    let resp = srx_webview::dispatch_ipc_request_for_role(
        &engine,
        srx_webview::WebviewRole::Media,
        srx_webview::WebviewIpcRequest::RenderSvgPreview {
            svg_bytes: text_only_svg.to_vec(),
            max_width: 64,
            max_height: 32,
        },
    );
    assert!(
        resp.ok,
        "expected media role SVG render ok: {:?}",
        resp.error
    );
    let payload = resp.payload.unwrap_or_default();
    assert_eq!(payload["format"], "svg");
    assert_eq!(payload["width"], 64);
    assert_eq!(payload["height"], 32);
}

#[test]
fn svg_preview_rejects_scripts_xxe_foreign_object_and_external_hrefs() {
    let cases: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("no_svg", b"<html><body>hi</body></html>"),
        ("nul", b"<svg width=\"4\" height=\"4\"></svg>\0"),
        (
            "entity",
            b"<!ENTITY xxe \"boom\"><svg width=\"4\" height=\"4\"></svg>",
        ),
        (
            "doctype",
            b"<!DOCTYPE svg><svg width=\"4\" height=\"4\"></svg>",
        ),
        (
            "script",
            b"<svg width=\"4\" height=\"4\"><script>alert(1)</script></svg>",
        ),
        (
            "foreign_object",
            b"<svg width=\"4\" height=\"4\"><foreignObject></foreignObject></svg>",
        ),
        (
            "onload",
            b"<svg width=\"4\" height=\"4\" onload=\"alert(1)\"></svg>",
        ),
        (
            "javascript_uri",
            b"<svg width=\"4\" height=\"4\"><a href=\"javascript:alert(1)\">x</a></svg>",
        ),
        (
            "http_href",
            b"<svg width=\"4\" height=\"4\"><image href=\"http://evil.invalid/a.png\"/></svg>",
        ),
        (
            "https_href",
            b"<svg width=\"4\" height=\"4\"><image href=\"https://evil.invalid/a.png\"/></svg>",
        ),
        (
            "file_href",
            b"<svg width=\"4\" height=\"4\"><image href=\"file:///etc/passwd\"/></svg>",
        ),
        (
            "nested_svg_data_uri",
            b"<svg width=\"4\" height=\"4\"><image href=\"data:image/svg+xml;base64,PHN2Zz4=\"/></svg>",
        ),
    ];
    for &(label, bytes) in cases {
        let res = srx_webview::render_svg_preview(bytes, 32, 32);
        assert!(
            matches!(res, Err(WebviewError::ImageRejected(_))),
            "expected ImageRejected for {label}, got: {res:?}"
        );
    }

    let valid =
        br##"<svg width="16" height="16"><rect width="16" height="16" fill="#000"/></svg>"##;
    assert!(matches!(
        srx_webview::render_svg_preview(valid, 0, 16),
        Err(WebviewError::ImageRejected(_))
    ));
    assert!(matches!(
        srx_webview::render_svg_preview(valid, 16, srx_webview::MAX_SVG_RENDER_DIM + 1),
        Err(WebviewError::ImageRejected(_))
    ));
    let oversized = vec![b' '; srx_webview::MAX_SVG_INPUT_BYTES + 1];
    assert!(matches!(
        srx_webview::render_svg_preview(&oversized, 16, 16),
        Err(WebviewError::ImageRejected(_))
    ));
}

#[test]
fn media_role_allows_svg_preview_and_still_blocks_browser_ops() {
    let engine = IsolatedWebviewEngine::default();
    let ok = srx_webview::dispatch_ipc_request_for_role(
        &engine,
        srx_webview::WebviewRole::Media,
        srx_webview::WebviewIpcRequest::RenderSvgPreview {
            svg_bytes:
                br##"<svg width="8" height="8"><rect width="8" height="8" fill="#00ff00"/></svg>"##
                    .to_vec(),
            max_width: 8,
            max_height: 8,
        },
    );
    assert!(
        ok.ok,
        "media role should allow RenderSvgPreview: {:?}",
        ok.error
    );

    let profile =
        BrowserProfileId::parse("media-blocked").unwrap_or_else(|e| panic!("profile: {e}"));
    let denied = srx_webview::dispatch_ipc_request_for_role(
        &engine,
        srx_webview::WebviewRole::Media,
        srx_webview::WebviewIpcRequest::OpenProfile {
            policy: WebviewPolicy {
                profile,
                user_agent_override: None,
                allow_downloads: false,
                preview_proxy_only: true,
            },
        },
    );
    assert!(!denied.ok);
    assert!(
        denied
            .error
            .as_deref()
            .is_some_and(|e| e.contains("denied in srx-webview 'media' role")),
        "expected RoleDenied, got: {:?}",
        denied.error
    );
}

#[cfg(unix)]
#[test]
fn uds_tagged_0x01_0x02_binary_png_roundtrip_and_ndjson_compat() {
    use srx_webview::{WebviewIpcClient, WebviewIpcRequest, WebviewIpcServer, WebviewRole};

    let sock_path = std::env::temp_dir().join(format!("srx-wv-tag-{}.sock", Uuid::now_v7()));
    let server = WebviewIpcServer::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
    let handle = std::thread::spawn(move || {
        let engine = IsolatedWebviewEngine::default();
        for _ in 0..4 {
            if let Err(e) = server.serve_one_for_role(&engine, WebviewRole::Media) {
                panic!("serve_one_for_role: {e}");
            }
        }
    });

    // 1. Tagged SVG render returns 0x01 metadata + 0x02 PNG bytes.
    let svg =
        br##"<svg width="16" height="16"><rect width="16" height="16" fill="#0088ff"/></svg>"##;
    let (resp, media) = WebviewIpcClient::send_tagged(
        &sock_path,
        &WebviewIpcRequest::RenderSvgPreview {
            svg_bytes: svg.to_vec(),
            max_width: 16,
            max_height: 16,
        },
    )
    .unwrap_or_else(|e| panic!("send_tagged svg: {e}"));
    assert!(resp.ok, "svg tagged resp err: {:?}", resp.error);
    let payload = resp.payload.unwrap_or_default();
    assert_eq!(payload["format"], "svg");
    assert_eq!(payload["width"], 16);
    assert_eq!(payload["height"], 16);
    assert_eq!(payload["binary_media_following"], true);
    let png = media.unwrap_or_else(|| panic!("expected 0x02 PNG frame"));
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(payload["png_bytes"], png.len());

    // 2. Tagged Ping returns 0x01 only.
    let (ping, ping_media) = WebviewIpcClient::send_tagged(&sock_path, &WebviewIpcRequest::Ping)
        .unwrap_or_else(|e| panic!("send_tagged ping: {e}"));
    assert!(ping.ok);
    assert!(ping_media.is_none());
    let pp = ping.payload.unwrap_or_default();
    assert_eq!(pp["role"], "media");

    // 3. Tagged browser op denied in Media role as 0x01 error.
    let profile = BrowserProfileId::parse("tag-denied").unwrap_or_else(|e| panic!("profile: {e}"));
    let (denied, denied_media) = WebviewIpcClient::send_tagged(
        &sock_path,
        &WebviewIpcRequest::OpenProfile {
            policy: WebviewPolicy {
                profile,
                user_agent_override: None,
                allow_downloads: false,
                preview_proxy_only: true,
            },
        },
    )
    .unwrap_or_else(|e| panic!("send_tagged denied: {e}"));
    assert!(!denied.ok);
    assert!(denied_media.is_none());
    assert!(
        denied
            .error
            .as_deref()
            .is_some_and(|e| e.contains("denied in srx-webview 'media' role"))
    );

    // 4. Legacy NDJSON request still works on the same server.
    let legacy = WebviewIpcClient::send(&sock_path, &WebviewIpcRequest::Ping)
        .unwrap_or_else(|e| panic!("legacy send: {e}"));
    assert!(legacy.ok);

    handle.join().unwrap_or_else(|_| panic!("server panicked"));
}
