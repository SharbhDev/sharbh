use srx_editor::KeymapMode;
use srx_icons::theme::{ThemeFamily, ThemeId};
use srx_kit::{
    DiffScopeMode, DpadDir, IntentEffect, MAX_UI_STATE_BYTES, McpAppCapability, McpAppManifest,
    McpAppUri, OverlayKind, PacingTier, SurfaceError, TuiFallbackNode, UiIntent, UiStateStore,
    UiTelemetryEvent, UiTelemetrySink, WebRenderBackend, WorkspaceMode,
};
use srx_proto::{
    PackedCell, PackedViewportFrameV1, ProtoVersion, ReportDraft, ReportKind, ReportSymptomKind,
    SurfaceKind,
};
use srx_ui::{
    DEEP_LINK_MIN_DWELL_MS, DeepLinkAction, DeepLinkGuard, DesktopShell, DropPasteGuard,
    DropPastePayload, GpuBackend, GpuCircuitBreaker, HeadlessDesktopBackend, MAX_IMAGE_BYTES,
    MAX_MARKDOWN_PREVIEW_BYTES, MAX_SEQLOCK_RETRIES, Osc8LinkGuard, Osc8LinkKind,
    PreviewRenderOutput, PreviewRenderer, PreviewUrlGuard, ShmViewportReader, UiDaemonBridge,
    VIEWPORT_HEADER_LEN, VIEWPORT_MAGIC, VIEWPORT_VERSION, encode_viewport_frame,
    flush_srxcap_to_dir, load_or_rotate_ui_state_file, save_ui_state_file, select_default_backend,
    software_fallback_for,
};
use std::cell::Cell;

#[test]
fn ver_surf_26_28_29_31_32_shell_morph_idle_breaker_mcp_and_restart() {
    assert_eq!(select_default_backend("macos"), GpuBackend::Metal);
    assert_eq!(select_default_backend("windows"), GpuBackend::DirectX);
    assert_eq!(select_default_backend("linux"), GpuBackend::Vulkan);
    assert_eq!(software_fallback_for("windows"), GpuBackend::Warp);
    assert_eq!(software_fallback_for("linux"), GpuBackend::VulkanLavapipe);

    let mut breaker = GpuCircuitBreaker::for_os("linux");
    assert!(!breaker.is_tripped());
    assert!(!breaker.record_reset(10));
    assert!(!breaker.record_reset(20));
    assert!(breaker.record_reset(65));
    assert!(breaker.is_tripped());
    assert_eq!(breaker.active_backend(), GpuBackend::VulkanLavapipe);

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert_eq!(shell.webview_count(), 0);
    assert_eq!(shell.tick_hz(false), 0);
    assert_eq!(shell.tick_hz(true), 60);

    let mut mode = WorkspaceMode::ThreadFirst;
    for _ in 0..50 {
        let next = shell.morph_workspace();
        assert_ne!(next, mode);
        mode = next;
    }
    assert_eq!(shell.layout.morph_count, 50);

    // Mount MCP App via native tui_fallback with zero WebViews.
    let manifest = McpAppManifest {
        uri: McpAppUri("ui://metrics/overview".to_owned()),
        title: "Metrics".to_owned(),
        mime_type: "application/vnd.mcp-app+json".to_owned(),
        max_payload_bytes: 1024,
        requested_caps: vec![McpAppCapability::ReadScopedResource],
        tui_fallback: vec![TuiFallbackNode::Heading("Latency".to_owned())],
    };
    let (mount_id, fallback) = shell
        .mount_mcp_app(manifest)
        .unwrap_or_else(|e| panic!("mount: {e}"));
    assert!(mount_id > 0);
    assert_eq!(fallback.len(), 1);
    assert_eq!(shell.webview_count(), 0);

    // Daemon restart N-1 allowed, N-2/major mismatch rejected.
    let ok_proto = shell
        .handle_daemon_restart(
            ProtoVersion { major: 1, minor: 0 },
            ProtoVersion { major: 1, minor: 0 },
        )
        .unwrap_or_else(|e| panic!("restart ok: {e}"));
    assert_eq!(ok_proto, ProtoVersion { major: 1, minor: 0 });
    assert!(
        shell
            .handle_daemon_restart(
                ProtoVersion { major: 2, minor: 0 },
                ProtoVersion { major: 2, minor: 0 },
            )
            .is_err()
    );

    // Corrupt or mismatched UI state rotates cleanly to default.
    let expected = [7u8; 32];
    let rotated = DesktopShell::load_or_rotate_ui_state(b"{bad json", expected);
    assert_eq!(rotated.repo_root_hash, expected);
    assert_eq!(rotated.schema_ver, 1);

    // 1,000-frame headless render budget smoke check.
    for i in 0..1000u64 {
        let frame = shell
            .render_frame(i)
            .unwrap_or_else(|e| panic!("frame {i}: {e}"));
        assert_eq!(frame.pixel_count(), (frame.width * frame.height) as usize);
    }
}

#[test]
fn ver_surf_37_41_58_59_62_security_guards_preview_and_report() {
    // Deep link guard (INV-GUI-01).
    let mut dl = DeepLinkGuard::new();
    let action = dl
        .validate("sharbh://v1/open-session?id=42", 1000)
        .unwrap_or_else(|e| panic!("deep link: {e}"));
    assert_eq!(
        action,
        DeepLinkAction::OpenSession {
            query: "id=42".to_owned()
        }
    );
    assert!(
        dl.validate("sharbh://v1/show-plan", 1000 + DEEP_LINK_MIN_DWELL_MS - 1)
            .is_err()
    );
    assert!(dl.validate("sharbh://v1/exec-shell?cmd=id", 3000).is_err());
    assert!(
        dl.validate(&format!("sharbh://v1/show-plan?{}", "a".repeat(2050)), 4000)
            .is_err()
    );

    // Drop/paste guard (INV-GUI-02, VER-SURF-59).
    let dp = DropPasteGuard::new();
    assert!(dp.validate_path("repo/.env").is_err());
    assert!(dp.validate_path("repo/.ssh/id_ed25519").is_err());
    assert!(dp.validate_path("repo/src/lib.rs").is_ok());
    assert!(dp.sanitize_text("hi\x1b[201~evil").is_err());
    assert!(dp.sanitize_text("token=ghp_1234567890abcdef").is_err());
    let cleaned = dp
        .sanitize_html_clipboard("<b>hello</b>")
        .unwrap_or_else(|e| panic!("html: {e}"));
    assert_eq!(cleaned.text, "hello");
    let plain_code = dp
        .sanitize_text("Vec<T>")
        .unwrap_or_else(|e| panic!("plain: {e}"));
    assert_eq!(plain_code, DropPastePayload::Text("Vec<T>".to_owned()));

    // Block 12 MiB bomb and oversized dimensions; strip JPEG APP1 EXIF segment.
    let bomb = vec![0u8; MAX_IMAGE_BYTES + 2 * 1024 * 1024];
    assert!(dp.sanitize_image(&bomb, 100, 100).is_err());
    let png_hdr = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x08";
    assert!(dp.sanitize_image(png_hdr, 8192, 16).is_err());
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x06, b'E', b'X', b'I', b'F'];
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    let stripped = dp
        .sanitize_image(&jpeg, 32, 32)
        .unwrap_or_else(|e| panic!("jpeg: {e}"));
    assert_eq!(
        stripped,
        DropPastePayload::Image {
            bytes: vec![0xFF, 0xD8, 0xFF, 0xD9],
            format: "jpeg",
        }
    );

    // OSC 8 guard (INV-SURF-24, VER-SURF-58).
    let osc = Osc8LinkGuard::new("/work/repo");
    let safe_link = osc
        .validate("https://example.com")
        .unwrap_or_else(|e| panic!("https: {e}"));
    assert_eq!(safe_link.kind, Osc8LinkKind::Https);
    assert!(!safe_link.homograph_warning);
    let puny = osc
        .validate("https://xn--80ak6aa92e.com")
        .unwrap_or_else(|e| panic!("puny: {e}"));
    assert!(puny.homograph_warning);
    assert!(
        osc.validate("https://example.com/\u{202E}txt.exe").is_err(),
        "BiDi override characters must be rejected fail-closed by Osc8LinkGuard"
    );
    assert!(osc.validate("smb://evil/share").is_err());
    assert!(osc.validate("file://\\\\evil\\share").is_err());
    assert!(osc.validate("file:///work/repo/../../etc/passwd").is_err());
    assert!(osc.validate("file:///work/repo/src/main.rs").is_ok());

    // Preview URL guard (INV-GUI-07).
    let purl = PreviewUrlGuard::new();
    assert!(purl.validate("https://feat-1a2b.localhost").is_ok());
    assert!(purl.validate("http://127.0.0.1:8080").is_err());
    assert!(
        purl.validate("http://169.254.169.254/latest/meta-data")
            .is_err()
    );
    assert!(purl.validate("http://localhost:3000").is_err());

    // Preview renderer (Markdown 600 KiB auto-raw, Mermaid sanitize, PNG/PDF header).
    let pr = PreviewRenderer::new();
    let big_md = "x".repeat(MAX_MARKDOWN_PREVIEW_BYTES + 1);
    assert!(matches!(
        pr.render_markdown(&big_md)
            .unwrap_or_else(|e| panic!("md big: {e}")),
        PreviewRenderOutput::RawFallback { .. }
    ));
    let md = "Hi <script>x</script>\n\nInline $E = mc^2$ and \\(\\alpha + \\beta\\)\n\n$$\\frac{1}{2}$$\n\n\\[\\sqrt{x^2 + y^2}\\]\n\n```mermaid\nflowchart LR\nclick A \"https://evil\"\nA[\"OK\"] --> B[\"Go\"]\n```\n";
    let rendered = pr.render_markdown(md).unwrap_or_else(|e| panic!("md: {e}"));
    match rendered {
        PreviewRenderOutput::Markdown {
            safe_text,
            mermaid_blocks,
            blocks,
        } => {
            assert!(!safe_text.contains("<script>"));
            assert_eq!(mermaid_blocks.len(), 1);
            assert!(!mermaid_blocks[0].contains("click "));
            assert!(mermaid_blocks[0].contains("A[\"OK\"] --> B[\"Go\"]"));
            let math_blocks = blocks
                .iter()
                .filter(|b| matches!(b, srx_editor::MarkdownBlock::MathBlock(_)))
                .count();
            assert_eq!(
                math_blocks, 2,
                "expected both $$ and \\[\\] MathBlocks: {blocks:?}"
            );
        }
        other => panic!("unexpected markdown output: {other:?}"),
    }
    let blocked_tex = pr
        .render_markdown("$$\\write18{id}$$\n")
        .unwrap_or_else(|e| panic!("md blocked tex: {e}"));
    match blocked_tex {
        PreviewRenderOutput::Markdown { blocks, .. } => {
            assert!(
                blocks
                    .iter()
                    .any(|b| matches!(b, srx_editor::MarkdownBlock::Paragraph(p) if p.contains("[blocked-math:"))),
                "expected blocked-math paragraph: {blocks:?}"
            );
        }
        other => panic!("unexpected markdown output: {other:?}"),
    }
    assert_eq!(
        pr.inspect_image_header(png_hdr)
            .unwrap_or_else(|e| panic!("png hdr: {e}")),
        PreviewRenderOutput::ImageMeta {
            width: 16,
            height: 8,
            format: "png",
        }
    );
    assert_eq!(
        pr.inspect_pdf_header(b"%PDF-1.7\n%ok")
            .unwrap_or_else(|e| panic!("pdf: {e}")),
        PreviewRenderOutput::PdfHeader {
            version: "1.7".to_owned(),
            bytes_len: 12,
        }
    );

    // /report redaction + TV kiosk denial (INV-SURF-10, K-INV-12).
    let desktop = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let mut draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::DesktopGui,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title: "Crash in /Users/dev/repo".to_owned(),
        rendered_body: "Path /Users/dev/repo and home /Users/dev".to_owned(),
        crate_scope: Some("srx-ui".to_owned()),
        labels: vec!["ui".to_owned()],
    };
    desktop
        .prepare_report_draft(&mut draft, "/Users/dev/repo", "/Users/dev")
        .unwrap_or_else(|e| panic!("report: {e}"));
    assert_eq!(draft.title, "Crash in <REPO>");
    assert_eq!(draft.rendered_body, "Path <REPO> and home <HOME>");

    let kiosk = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        true,
        ThemeId::SharbhDark,
    );
    assert_eq!(
        kiosk.prepare_report_draft(&mut draft, "/Users/dev/repo", "/Users/dev"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn pty_17_shm_viewport_seqlock_reader_bounds_retries() {
    let reader = ShmViewportReader::new();
    let header = PackedViewportFrameV1 {
        magic: VIEWPORT_MAGIC,
        version: VIEWPORT_VERSION,
        cols: 2,
        rows: 2,
        cursor_col: 1,
        cursor_row: 0,
        cursor_style: 1,
        flags: 0,
        active_slot_gen: 4,
        sync_frame_gen: 9,
        palette_gen: 1,
        grapheme_pool_off: 0,
        image_count: 0,
        dirty_row_bitmap_len: 0,
    };
    let cells = vec![
        PackedCell {
            codepoint_or_pool_idx: b'S' as u32,
            fg: 0xFFFFFFFF,
            bg: 0x000000FF,
            attrs_flags: 0,
        };
        4
    ];
    let stable_bytes =
        encode_viewport_frame(&header, &cells).unwrap_or_else(|e| panic!("encode: {e}"));
    assert_eq!(stable_bytes.len(), VIEWPORT_HEADER_LEN + 4 * 16);

    let snap = reader
        .decode_frame(&stable_bytes)
        .unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(snap.header, header);
    assert_eq!(snap.cells, cells);

    let mut odd_header = header;
    odd_header.active_slot_gen = 5;
    let odd_bytes =
        encode_viewport_frame(&odd_header, &cells).unwrap_or_else(|e| panic!("encode odd: {e}"));
    let calls = Cell::new(0usize);
    let err = reader.read_consistent(|| {
        calls.set(calls.get() + 1);
        odd_bytes.clone()
    });
    assert!(err.is_err());
    assert_eq!(calls.get(), MAX_SEQLOCK_RETRIES);
}

#[test]
fn ui_hardening_ssrf_osc8_drop_png_pdf_shm_and_report_bounds() {
    // PreviewUrlGuard blocks userinfo SSRF, invalid/zero ports, and leading/trailing hyphens.
    let purl = PreviewUrlGuard::new();
    for bad in [
        "http://feat-abc.localhost:80@169.254.169.254/",
        "http://feat-abc.localhost:0/",
        "http://feat-abc.localhost:abc/",
        "http://feat-abc.localhost:80:80/",
        "http://-feat.localhost/",
        "http://feat-.localhost/",
        "http://feat-abc.localhost\\@evil/",
    ] {
        assert!(purl.validate(bad).is_err(), "expected blocked URL: {bad}");
    }
    assert!(purl.validate("http://feat-abc.localhost:3000/app").is_ok());

    // Osc8LinkGuard blocks prefix escapes, encoded traversal, control chars, and empty hosts.
    let osc = Osc8LinkGuard::new("/work/repo");
    for bad in [
        "file:///work/repo-evil/a",
        "file:///work/repo/%2e%2e/etc/passwd",
        "file:///work/repo/a%00b",
        "https://example.com/\nspoof",
        "https://",
        "http://",
        "sharbh://v1/",
    ] {
        assert!(osc.validate(bad).is_err(), "expected blocked OSC8: {bad}");
    }
    assert!(osc.validate("file:///work/repo/src/lib.rs").is_ok());

    // DropPasteGuard blocks Windows backslash dotfiles, traversal, C1 CSI paste, and forged PNG IHDR.
    let dp = DropPasteGuard::new();
    assert!(dp.validate_path("repo\\.env").is_err());
    assert!(dp.validate_path("repo/../secret").is_err());
    assert!(dp.validate_path("").is_err());
    assert!(dp.sanitize_text("hi\u{009B}201~evil").is_err());
    assert!(dp.sanitize_text("hi\u{009B}200~evil").is_err());
    let forged_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x20\x00\x00\x00\x20\x00";
    assert!(dp.sanitize_image(forged_png, 16, 16).is_err());

    // PreviewRenderer rejects invalid PDF minor digit and huge PNG IHDR.
    let pr = PreviewRenderer::new();
    assert!(pr.inspect_pdf_header(b"%PDF-1.X\n").is_err());
    assert!(pr.inspect_image_header(forged_png).is_err());

    // Unclosed mermaid fence is still sanitized.
    let unclosed = pr
        .render_markdown("```MERMAID\nflowchart LR\nclick A \"https://evil\"\nA --> B\n")
        .unwrap_or_else(|e| panic!("md unclosed: {e}"));
    match unclosed {
        PreviewRenderOutput::Markdown { mermaid_blocks, .. } => {
            assert_eq!(mermaid_blocks.len(), 1);
            assert!(!mermaid_blocks[0].contains("click"));
            assert!(mermaid_blocks[0].contains("A --> B"));
        }
        other => panic!("unexpected markdown output: {other:?}"),
    }

    // HeadlessDesktopBackend rejects oversized dimensions.
    let mut big_shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::new(
            5000,
            64,
            GpuBackend::VulkanLavapipe,
        )),
        false,
        ThemeId::SharbhDark,
    );
    assert!(big_shell.render_frame(0).is_err());

    // encode_viewport_frame rejects invalid magic and dimensions.
    let bad_hdr = PackedViewportFrameV1 {
        magic: 0xDEADBEEF,
        version: VIEWPORT_VERSION,
        cols: 1,
        rows: 1,
        cursor_col: 0,
        cursor_row: 0,
        cursor_style: 0,
        flags: 0,
        active_slot_gen: 0,
        sync_frame_gen: 0,
        palette_gen: 0,
        grapheme_pool_off: 0,
        image_count: 0,
        dirty_row_bitmap_len: 0,
    };
    let one_cell = vec![PackedCell {
        codepoint_or_pool_idx: 0,
        fg: 0,
        bg: 0,
        attrs_flags: 0,
    }];
    assert!(encode_viewport_frame(&bad_hdr, &one_cell).is_err());

    // DesktopShell::prepare_report_draft ignores "/" root and redacts crate_scope/labels.
    let desktop = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let mut draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::DesktopGui,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title: "Bug in a/b".to_owned(),
        rendered_body: "Path /Users/dev/repo/src".to_owned(),
        crate_scope: Some("/Users/dev/repo/crates/srx-ui".to_owned()),
        labels: vec!["/Users/dev/tmp".to_owned()],
    };
    desktop
        .prepare_report_draft(&mut draft, "/Users/dev/repo/", "/Users/dev")
        .unwrap_or_else(|e| panic!("report: {e}"));
    assert_eq!(draft.rendered_body, "Path <REPO>/src");
    assert_eq!(draft.crate_scope.as_deref(), Some("<REPO>/crates/srx-ui"));
    assert_eq!(draft.labels, vec!["<HOME>/tmp".to_owned()]);
    let mut root_draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::DesktopGui,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title: "a/b".to_owned(),
        rendered_body: "c/d".to_owned(),
        crate_scope: None,
        labels: vec![],
    };
    desktop
        .prepare_report_draft(&mut root_draft, "/", "/")
        .unwrap_or_else(|e| panic!("root report: {e}"));
    assert_eq!(root_draft.title, "a/b");
    assert_eq!(root_draft.rendered_body, "c/d");
}

#[test]
fn desktop_shell_dispatch_intent_and_tv_kiosk_denial() {
    let mut desktop = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );

    assert_eq!(
        desktop.dispatch_intent(UiIntent::MorphWorkspace),
        Ok(IntentEffect::WorkspaceMorphed(WorkspaceMode::IdeFull))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::OpenOverlay(OverlayKind::ApprovalCard)),
        Ok(IntentEffect::OverlayOpened {
            depth: 1,
            webview_occluded: true,
        })
    );
    // ApprovalCard ignores Esc.
    assert_eq!(
        desktop.dispatch_intent(UiIntent::DismissTopOverlay),
        Ok(IntentEffect::OverlayDismissed(None))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::OpenOverlay(OverlayKind::Palette)),
        Ok(IntentEffect::OverlayOpened {
            depth: 2,
            webview_occluded: true,
        })
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::DismissTopOverlay),
        Ok(IntentEffect::OverlayDismissed(Some(OverlayKind::Palette)))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::SetDiffScope(DiffScopeMode::LastTurnOnly)),
        Ok(IntentEffect::DiffScopeChanged(DiffScopeMode::LastTurnOnly))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::SwitchKeymap(KeymapMode::Helix)),
        Ok(IntentEffect::KeymapSwitched(KeymapMode::Helix))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::TvNavigate(DpadDir::Right)),
        Ok(IntentEffect::TvFocusMoved(Some(2)))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::TvNavigate(DpadDir::Down)),
        Ok(IntentEffect::TvFocusMoved(Some(4)))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 10 }),
        Ok(IntentEffect::GpuBreakerState { tripped: false })
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 20 }),
        Ok(IntentEffect::GpuBreakerState { tripped: false })
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 30 }),
        Ok(IntentEffect::GpuBreakerState { tripped: true })
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::ForceWebCanvas2d),
        Ok(IntentEffect::WebFallbackForced(
            WebRenderBackend::Canvas2dFallback
        ))
    );

    // Read-only TV kiosk rejects every mutating intent but allows read-only intents.
    let mut tv = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        true,
        ThemeId::ShunyaDark,
    );
    for mutating in [
        UiIntent::MorphWorkspace,
        UiIntent::OpenOverlay(OverlayKind::Palette),
        UiIntent::SetDiffScope(DiffScopeMode::LastTurnOnly),
        UiIntent::SwitchKeymap(KeymapMode::Vim),
        UiIntent::ForceWebCanvas2d,
    ] {
        assert_eq!(
            tv.dispatch_intent(mutating),
            Err(SurfaceError::TvKioskReadOnly)
        );
    }
    assert_eq!(
        tv.dispatch_intent(UiIntent::TvNavigate(DpadDir::Right)),
        Ok(IntentEffect::TvFocusMoved(Some(2)))
    );
    assert_eq!(
        tv.dispatch_intent(UiIntent::DismissTopOverlay),
        Ok(IntentEffect::OverlayDismissed(None))
    );
    assert_eq!(
        tv.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 1 }),
        Ok(IntentEffect::GpuBreakerState { tripped: false })
    );
}

#[test]
fn ver_surf_29_on_disk_ui_state_atomic_save_and_corrupt_bak_rotation() {
    use std::fs;

    let dir = std::env::temp_dir().join(format!("srx-ui-state-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("ui-state.v1.json");
    let bak_path = dir.join("ui-state.v1.json.bak");
    let hash_a = [0xAAu8; 32];
    let hash_b = [0xBBu8; 32];

    // 1. Missing file returns clean default without rotation.
    let missing =
        load_or_rotate_ui_state_file(&path, hash_a).unwrap_or_else(|e| panic!("missing: {e}"));
    assert!(!missing.rotated_corrupt);
    assert!(missing.backup_path.is_none());
    assert_eq!(missing.state.repo_root_hash, hash_a);

    // 2. Atomic save + reload round-trip preserves geometry and 0o600 mode on Unix.
    let saved = UiStateStore {
        schema_ver: 1,
        repo_root_hash: hash_a,
        mode: WorkspaceMode::IdeFull,
        left_rail_open: false,
        split_ratios: vec![0.3, 0.7],
    };
    save_ui_state_file(&path, &saved).unwrap_or_else(|e| panic!("save: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("stat: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let loaded =
        load_or_rotate_ui_state_file(&path, hash_a).unwrap_or_else(|e| panic!("load: {e}"));
    assert!(!loaded.rotated_corrupt);
    assert_eq!(loaded.state, saved);

    // 3. Repo hash mismatch resets cleanly without .bak rotation.
    let mismatch =
        load_or_rotate_ui_state_file(&path, hash_b).unwrap_or_else(|e| panic!("mismatch: {e}"));
    assert!(!mismatch.rotated_corrupt);
    assert!(mismatch.backup_path.is_none());
    assert_eq!(mismatch.state.repo_root_hash, hash_b);
    assert_eq!(mismatch.state.mode, WorkspaceMode::ThreadFirst);

    // 4. Corrupt JSON rotates to .bak and returns default.
    fs::write(&path, b"{not valid json").unwrap_or_else(|e| panic!("write corrupt: {e}"));
    let corrupt =
        load_or_rotate_ui_state_file(&path, hash_a).unwrap_or_else(|e| panic!("corrupt: {e}"));
    assert!(corrupt.rotated_corrupt);
    assert_eq!(corrupt.backup_path.as_deref(), Some(bak_path.as_path()));
    assert!(!path.exists());
    assert_eq!(
        fs::read(&bak_path).unwrap_or_else(|e| panic!("read bak: {e}")),
        b"{not valid json"
    );

    // 5. Schema skew rotates to .bak.
    fs::write(&path, br#"{"schema_ver":99,"repo_root_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"mode":"ThreadFirst","left_rail_open":true,"split_ratios":[1.0]}"#)
        .unwrap_or_else(|e| panic!("write skew: {e}"));
    let skew = load_or_rotate_ui_state_file(&path, hash_a).unwrap_or_else(|e| panic!("skew: {e}"));
    assert!(skew.rotated_corrupt);
    assert!(!path.exists());

    // 6. Oversized file rotates to .bak before reading into JSON parser.
    fs::write(&path, vec![b' '; MAX_UI_STATE_BYTES + 16])
        .unwrap_or_else(|e| panic!("write huge: {e}"));
    let huge = load_or_rotate_ui_state_file(&path, hash_a).unwrap_or_else(|e| panic!("huge: {e}"));
    assert!(huge.rotated_corrupt);
    assert!(!path.exists());

    // 7. Symlink target rejected on both load and save on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real = dir.join("real.json");
        fs::write(&real, b"{}").unwrap_or_else(|e| panic!("write real: {e}"));
        let link = dir.join("link.json");
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(load_or_rotate_ui_state_file(&link, hash_a).is_err());
        assert!(save_ui_state_file(&link, &saved).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ui_daemon_bridge_offline_returns_disconnected_snapshot() {
    let dir = std::env::temp_dir().join(format!("srx-ui-daemon-offline-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let bridge = UiDaemonBridge::new(dir.clone());
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert!(!bridge.sync_into(&mut shell));
    assert!(!shell.daemon_snapshot.connected);
    assert!(shell.daemon_snapshot.worktrees.is_empty());
    assert!(shell.daemon_snapshot.sessions.is_empty());
    assert_eq!(shell.daemon_snapshot.pending_approvals, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inv_gui_11_srxcap_disk_flush_mode_0600_and_dir_cap_pruning() {
    use std::fs;

    let dir = std::env::temp_dir().join(format!("srx-ui-srxcap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    // `DesktopShell::new` already fills the single pinned startup slot, and `SrxCapRing`
    // drops a second pinned event. Record the token as a ring event so the flush must scrub it.
    shell.telemetry.record(UiTelemetryEvent {
        timestamp_sec: 1,
        category: "boot".to_owned(),
        detail: "token=ghp_1234567890abcdef".to_owned(),
        pinned_startup: false,
    });

    // Reject unsafe or non-.srxcap filenames.
    for bad in ["../bad.srxcap", "bad.txt", "a/b.srxcap", "a\\b.srxcap", ""] {
        assert!(flush_srxcap_to_dir(&dir, bad, &shell.telemetry, 4096).is_err());
    }

    let first = flush_srxcap_to_dir(&dir, "capture-1.srxcap", &shell.telemetry, 4096)
        .unwrap_or_else(|e| panic!("flush 1: {e}"));
    let content = fs::read_to_string(&first.path).unwrap_or_else(|e| panic!("read cap: {e}"));
    assert!(content.contains("[REDACTED:SRX]"));
    assert!(!content.contains("ghp_1234567890abcdef"));
    assert!(
        content
            .lines()
            .any(|l| l.starts_with("[startup] boot backend=headless-desktop ")),
        "shell boot record must hold the pinned startup slot: {content}"
    );
    assert!(
        content
            .lines()
            .any(|l| l.starts_with("[1] boot ") && l.contains("[REDACTED:SRX]")),
        "token event must reach the ring and be scrubbed: {content}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&first.path)
            .unwrap_or_else(|e| panic!("stat cap: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let tight_cap = first.bytes_written.saturating_mul(2);
    let _second = flush_srxcap_to_dir(&dir, "capture-2.srxcap", &shell.telemetry, tight_cap)
        .unwrap_or_else(|e| panic!("flush 2: {e}"));
    let third = flush_srxcap_to_dir(&dir, "capture-3.srxcap", &shell.telemetry, tight_cap)
        .unwrap_or_else(|e| panic!("flush 3: {e}"));
    assert!(third.pruned_files >= 1);
    assert!(third.total_dir_bytes <= tight_cap as u64);
    assert!(!dir.join("capture-1.srxcap").exists());
    assert!(dir.join("capture-3.srxcap").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real = dir.join("real.srxcap");
        fs::write(&real, b"data").unwrap_or_else(|e| panic!("write real: {e}"));
        let link = dir.join("link.srxcap");
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(flush_srxcap_to_dir(&dir, "link.srxcap", &shell.telemetry, 4096).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn desktop_shell_pacer_and_auto_telemetry_flush() {
    use std::fs;

    let mut desktop = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert_eq!(
        desktop.pacing_tier(true, true, true),
        PacingTier::Dormant0Hz
    );
    assert_eq!(
        desktop.pacing_tier(false, true, true),
        PacingTier::InteractiveNative {
            refresh_mhz: 120_000
        }
    );
    assert_eq!(
        desktop.pacing_tier(false, false, true),
        PacingTier::BackgroundStream15Hz
    );
    assert_eq!(
        desktop.pacing_tier(false, false, false),
        PacingTier::Dormant0Hz
    );

    let tv = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        true,
        ThemeId::ShunyaDark,
    );
    assert_eq!(
        tv.pacing_tier(false, true, true),
        PacingTier::TvWallboard2Hz
    );
    assert_eq!(tv.pacing_tier(true, true, true), PacingTier::Dormant0Hz);

    let _ = desktop.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 1 });
    let _ = desktop.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 2 });
    let _ = desktop.dispatch_intent(UiIntent::ReportGpuReset { now_sec: 3 });

    let dir = std::env::temp_dir().join(format!("srx-ui-auto-cap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let report = desktop
        .flush_telemetry(&dir, "auto.srxcap")
        .unwrap_or_else(|e| panic!("flush auto: {e}"));
    let text = fs::read_to_string(&report.path).unwrap_or_else(|e| panic!("read auto: {e}"));
    assert!(text.contains("[startup] boot"));
    assert!(text.contains("gpu_breaker fallback="));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn trinity_v2_theme_slugs_and_family_switching() {
    use srx_ui::parse_theme_slug;

    for id in ThemeId::ALL {
        assert_eq!(parse_theme_slug(id.slug()), Some(id));
    }
    for family in ThemeFamily::ALL {
        assert_eq!(parse_theme_slug(family.slug()), Some(family.dark_theme()));
    }
    assert_eq!(parse_theme_slug("dark"), Some(ThemeId::SharbhDark));
    assert_eq!(parse_theme_slug("light"), Some(ThemeId::SharbhLight));
    assert_eq!(parse_theme_slug("oled"), Some(ThemeId::ShunyaDark));
    assert_eq!(parse_theme_slug("parchment"), Some(ThemeId::PatraLight));
    assert_eq!(parse_theme_slug("twilight"), Some(ThemeId::SandhyaDark));
    assert_eq!(parse_theme_slug("hc-dark"), Some(ThemeId::HcDark));
    assert_eq!(parse_theme_slug("hc-light"), Some(ThemeId::HcLight));

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert_eq!(
        shell.switch_theme_family(ThemeFamily::Patra),
        ThemeId::PatraDark
    );
    shell.set_theme(ThemeId::SharbhLight, false);
    assert_eq!(
        shell.switch_theme_family(ThemeFamily::Patra),
        ThemeId::PatraLight
    );
}

#[test]
fn inv_surf_02_desktop_shell_three_axis_theme_resolver() {
    use srx_icons::theme::{ResolveInput, ThemeSource, spec_for};

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );

    // OrgMdm locked overrides OS HC, CLI, env, and user global.
    let mdm = shell.apply_resolved_theme(ResolveInput {
        org_mdm_locked: Some("parchment"),
        org_mdm_locked_cvd_safe: Some(true),
        os_high_contrast: true,
        auto_hc: true,
        cli_theme: Some("oled"),
        env_srx_theme: Some("twilight"),
        user_global: Some("light"),
        explicit_cvd_safe: Some(false),
        os_prefers_dark: Some(true),
        ..ResolveInput::default()
    });
    assert_eq!(mdm.source, ThemeSource::OrgMdm);
    assert_eq!(mdm.selection.id, ThemeId::PatraLight);
    assert!(shell.is_cvd_safe());
    assert_eq!(shell.active_theme(), spec_for(ThemeId::PatraLight, true));

    // CLI wins over env and user global.
    let cli = shell.apply_resolved_theme(ResolveInput {
        cli_theme: Some("twilight"),
        env_srx_theme: Some("light"),
        user_global: Some("parchment"),
        os_prefers_dark: Some(true),
        ..ResolveInput::default()
    });
    assert_eq!(cli.source, ThemeSource::CliFlag);
    assert_eq!(cli.selection.id, ThemeId::SandhyaDark);
    assert!(!shell.is_cvd_safe());

    // Env wins over user global.
    let env = shell.apply_resolved_theme(ResolveInput {
        env_srx_theme: Some("light"),
        user_global: Some("parchment"),
        os_prefers_dark: Some(true),
        ..ResolveInput::default()
    });
    assert_eq!(env.source, ThemeSource::EnvVar);
    assert_eq!(env.selection.id, ThemeId::SharbhLight);

    // OS high contrast resolves HcDark when auto_hc is enabled.
    let hc = shell.apply_resolved_theme(ResolveInput {
        os_high_contrast: true,
        auto_hc: true,
        user_global: Some("oled"),
        os_prefers_dark: Some(true),
        ..ResolveInput::default()
    });
    assert_eq!(hc.source, ThemeSource::OsHighContrast);
    assert_eq!(hc.selection.id, ThemeId::HcDark);
}

#[test]
fn desktop_shell_swarm_slash_dispatch_and_proposal_review() {
    use srx_proto::{
        ContentDigest, PlanItemId, PlanKind, PlanOp, PlanProposalBatch, PlanProposalEntry,
    };

    let mut desktop = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let env = desktop
        .dispatch_slash_command("/hyperplan --dry-run --epic e-ui review", None)
        .unwrap_or_else(|e| panic!("dispatch ok: {e}"))
        .unwrap_or_else(|| panic!("expected envelope"));
    assert_eq!(env.rpc_kind, srx_proto::rpc_kind::PLAN_PROPOSE);

    let mut kiosk = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        true,
        ThemeId::SharbhDark,
    );
    assert_eq!(
        kiosk.dispatch_slash_command("/hyperplan plan", None),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.dispatch_slash_command("/work --epic e-auth", None),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.dispatch_slash_command("/loop --verify \"cargo test\" fix", None),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(
        kiosk
            .dispatch_slash_command("/work --dry-run --epic e-auth", None)
            .unwrap_or_else(|e| panic!("kiosk dry-run work ok: {e}"))
            .is_some()
    );
    assert!(
        kiosk
            .dispatch_slash_command("/map srx-kernel", None)
            .unwrap_or_else(|e| panic!("kiosk map ok: {e}"))
            .is_some()
    );

    let batch = PlanProposalBatch {
        entries: vec![PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: PlanItemId([1u8; 16]),
                key: "t-a".to_owned(),
                kind: PlanKind::Task,
                title: "A".to_owned(),
                priority: None,
                epic: None,
                depends_on: vec![],
                labels: vec![],
                body_cas: None,
            },
        }],
        tainted_sources: vec![ContentDigest([0xCC; 32])],
        bundle_blake3: ContentDigest([0xDD; 32]),
    };
    desktop.open_proposal_review(batch, None);
    let rev = desktop
        .proposal_review
        .as_ref()
        .unwrap_or_else(|| panic!("expected proposal_review"));
    assert!(rev.requires_declassification());
    assert!(rev.build_apply_request(None).is_err());
    desktop.discard_proposal_review();
    assert!(desktop.proposal_review.is_none());
}

#[test]
fn desktop_shell_parts_focus_ring_live_region_hc_border_and_kiosk_guards() {
    use srx_kit::{PartRegion, RenderBudget};

    let mut desktop = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert!(!desktop.parts().any_dirty());
    assert!(desktop.a11y().live_announcements().is_empty());
    assert_eq!(desktop.high_contrast_border(), None);

    // Setting the same theme+cvd pair is a silent no-op.
    desktop.set_theme(ThemeId::SharbhDark, false);
    assert!(!desktop.parts().any_dirty());
    assert!(desktop.a11y().live_announcements().is_empty());

    // Switching to HcDark enables HC border, marks parts dirty, and announces politely.
    desktop.set_theme(ThemeId::HcDark, false);
    assert!(desktop.high_contrast_border().is_some());
    assert!(desktop.parts().any_dirty());
    assert_eq!(desktop.a11y().live_announcements().len(), 1);
    assert_eq!(desktop.theme_id(), ThemeId::HcDark);

    // switch_theme_family preserves CVD-safe mode and routes through set_theme.
    desktop.set_theme(ThemeId::SharbhDark, true);
    let next_id = desktop.switch_theme_family(ThemeFamily::Patra);
    assert_eq!(next_id, ThemeId::PatraDark);
    assert!(desktop.is_cvd_safe());

    // Flush clears visible parts; cycle_focus_landmark advances and flushes focus a11y.
    let budget = RenderBudget::default();
    desktop.begin_render_cycle();
    let flush = desktop
        .flush_dirty_parts(&budget)
        .unwrap_or_else(|e| panic!("flush: {e}"));
    assert_eq!(flush.painted_count, 5);
    assert_eq!(flush.skipped_hidden_count, 1);
    assert!(flush.was_skipped_hidden(PartRegion::TerminalDock));

    let f0 = desktop.focus_ring().current();
    let f1 = desktop
        .cycle_focus_landmark(false)
        .unwrap_or_else(|e| panic!("cycle: {e}"));
    assert_ne!(f0, f1);
    assert_eq!(desktop.a11y().immediate_focus_flushes, 1);

    // CycleFocusLandmark via dispatch_intent respects modal focus traps.
    let open = desktop.dispatch_intent(UiIntent::OpenOverlay(OverlayKind::Modal));
    assert!(open.is_ok());
    assert_eq!(
        desktop.dispatch_intent(UiIntent::CycleFocusLandmark { reverse: false }),
        Ok(IntentEffect::LandmarkFocused(None))
    );
    assert_eq!(
        desktop.dispatch_intent(UiIntent::DismissTopOverlay),
        Ok(IntentEffect::OverlayDismissed(Some(OverlayKind::Modal)))
    );

    // SetDiffScope marks DiffDrawer dirty; SwitchKeymap marks StatusBar dirty.
    desktop.begin_render_cycle();
    let _flush2 = desktop
        .flush_dirty_parts(&budget)
        .unwrap_or_else(|e| panic!("flush2: {e}"));
    assert_eq!(
        desktop.dispatch_intent(UiIntent::SetDiffScope(DiffScopeMode::LastTurnOnly)),
        Ok(IntentEffect::DiffScopeChanged(DiffScopeMode::LastTurnOnly))
    );
    assert!(desktop.parts().is_dirty(PartRegion::DiffDrawer));
    assert_eq!(
        desktop.dispatch_intent(UiIntent::SwitchKeymap(KeymapMode::Vim)),
        Ok(IntentEffect::KeymapSwitched(KeymapMode::Vim))
    );
    assert!(desktop.parts().is_dirty(PartRegion::StatusBar));

    // sync_layout_mode aligns pane visibility without incrementing morph_count.
    let before_morphs = desktop.layout.morph_count;
    desktop.sync_layout_mode(WorkspaceMode::IdeFull);
    assert_eq!(desktop.layout.mode, WorkspaceMode::IdeFull);
    assert_eq!(desktop.layout.morph_count, before_morphs);
    assert!(desktop.parts().is_visible(PartRegion::TerminalDock));

    // TV kiosk hides non-StatusBar parts and blocks morph_workspace, sync_layout_mode, and landmark cycling.
    let mut tv = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        true,
        ThemeId::SharbhDark,
    );
    assert_eq!(tv.parts().visible_regions(), vec![PartRegion::StatusBar]);
    assert_eq!(tv.morph_workspace(), WorkspaceMode::ThreadFirst);
    tv.sync_layout_mode(WorkspaceMode::IdeFull);
    assert_eq!(tv.layout.mode, WorkspaceMode::ThreadFirst);
    assert_eq!(
        tv.cycle_focus_landmark(false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        tv.dispatch_intent(UiIntent::CycleFocusLandmark { reverse: true }),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn workspace_explorer_filters_gitignore_symlinks_and_scores_fuzzy() {
    use srx_ui::{FilePreviewKind, WorkspaceExplorer};

    let dir = std::env::temp_dir().join(format!("srx-ui-ws-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::create_dir_all(dir.join("target")).unwrap_or_else(|e| panic!("mkdir target: {e}"));
    std::fs::create_dir_all(dir.join(".git")).unwrap_or_else(|e| panic!("mkdir .git: {e}"));
    std::fs::write(dir.join(".gitignore"), "ignored.log\n").unwrap_or_else(|e| panic!("gi: {e}"));
    std::fs::write(dir.join("src/main.rs"), "fn main() {}\n")
        .unwrap_or_else(|e| panic!("main.rs: {e}"));
    std::fs::write(dir.join("README.md"), "# Demo\n").unwrap_or_else(|e| panic!("README: {e}"));
    std::fs::write(dir.join("ignored.log"), "secret\n").unwrap_or_else(|e| panic!("log: {e}"));
    std::fs::write(dir.join(".env"), "KEY=1\n").unwrap_or_else(|e| panic!(".env: {e}"));
    std::fs::write(dir.join("target/out.bin"), [0u8, 1, 2])
        .unwrap_or_else(|e| panic!("target: {e}"));
    std::fs::write(dir.join(".git/config"), "[core]\n").unwrap_or_else(|e| panic!("git: {e}"));

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(dir.join("src/main.rs"), dir.join("link.rs"));
    }

    let entries =
        WorkspaceExplorer::scan_dir(&dir).unwrap_or_else(|e| panic!("scan_dir failed: {e}"));
    let paths: Vec<&str> = entries.iter().map(|e| e.rel_path.as_str()).collect();
    assert!(paths.contains(&"src/main.rs"));
    assert!(paths.contains(&"README.md"));
    assert!(!paths.contains(&"ignored.log"));
    assert!(!paths.contains(&".env"));
    assert!(!paths.contains(&"target/out.bin"));
    assert!(!paths.contains(&".git/config"));
    assert!(!paths.contains(&"link.rs"));

    let readme_entry = entries
        .iter()
        .find(|e| e.rel_path == "README.md")
        .unwrap_or_else(|| panic!("expected README.md"));
    assert_eq!(readme_entry.preview_kind, FilePreviewKind::Markdown);

    let ranked = WorkspaceExplorer::quick_open(&entries, "mnrs", 5);
    assert_eq!(ranked[0].0.rel_path, "src/main.rs");
    assert!(ranked[0].1 > 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn editor_document_enforces_confinement_protected_paths_secrets_and_kiosk() {
    use srx_ui::{EditorDocument, is_protected_write_path, resolve_confined_path};

    let dir = std::env::temp_dir().join(format!("srx-ui-ws-edit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
    std::fs::write(dir.join("notes.txt"), "alpha\nbeta\n").unwrap_or_else(|e| panic!("notes: {e}"));
    std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"x\"\n")
        .unwrap_or_else(|e| panic!("cargo: {e}"));
    std::fs::write(dir.join(".srx/config.toml"), "mode = \"strict\"\n")
        .unwrap_or_else(|e| panic!("srx cfg: {e}"));
    std::fs::write(dir.join("bin.dat"), [0u8, 1, 2, 3]).unwrap_or_else(|e| panic!("bin.dat: {e}"));

    assert!(resolve_confined_path(&dir, "../escape").is_err());
    assert!(resolve_confined_path(&dir, ".git/config").is_err());
    assert!(resolve_confined_path(&dir, ".env").is_err());
    assert!(resolve_confined_path(&dir, "/etc/passwd").is_err());
    assert!(is_protected_write_path("Cargo.toml"));
    assert!(is_protected_write_path(".srx/config.toml"));
    assert!(is_protected_write_path(".github/workflows/ci.yml"));
    assert!(is_protected_write_path("deny.toml"));
    assert!(!is_protected_write_path("notes.txt"));

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(dir.join("notes.txt"), dir.join("sym.txt"));
        assert!(resolve_confined_path(&dir, "sym.txt").is_err());
    }

    assert!(EditorDocument::open_confined(&dir, "bin.dat").is_err());

    let mut doc = EditorDocument::open_confined(&dir, "notes.txt")
        .unwrap_or_else(|e| panic!("open notes: {e}"));
    assert_eq!(doc.line_count(), 3); // "alpha\nbeta\n" has trailing empty line slot in ropey
    assert_eq!(doc.encoding_label(), "UTF-8 LF");
    assert_eq!(doc.rev(), 0);
    assert_eq!(doc.search("beta"), 1);

    // TV kiosk blocks edits, revert, and save.
    assert_eq!(
        doc.append_line("gamma", true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(doc.revert(true), Err(SurfaceError::TvKioskReadOnly));
    assert_eq!(
        doc.save_confined(&dir, true),
        Err(SurfaceError::TvKioskReadOnly)
    );

    doc.append_line("gamma", false)
        .unwrap_or_else(|e| panic!("append: {e}"));
    assert!(doc.dirty);
    assert_eq!(doc.rev(), 1);
    doc.revert(false).unwrap_or_else(|e| panic!("revert: {e}"));
    assert!(!doc.dirty);

    doc.append_line("delta", false)
        .unwrap_or_else(|e| panic!("append delta: {e}"));
    let saved = doc
        .save_confined(&dir, false)
        .unwrap_or_else(|e| panic!("save delta: {e}"));
    assert!(saved > 0);
    assert!(!doc.dirty);
    let on_disk = std::fs::read_to_string(dir.join("notes.txt")).unwrap_or_default();
    assert!(on_disk.contains("delta"));

    // Secret canary blocks save.
    doc.append_line("token=ghp_1234567890abcdef1234567890abcdef1234", false)
        .unwrap_or_else(|e| panic!("append secret: {e}"));
    assert_eq!(
        doc.save_confined(&dir, false),
        Err(SurfaceError::SecretBlocked)
    );

    // Protected path blocks save.
    let mut cargo_doc = EditorDocument::open_confined(&dir, "Cargo.toml")
        .unwrap_or_else(|e| panic!("open Cargo.toml: {e}"));
    cargo_doc
        .append_line("# edit", false)
        .unwrap_or_else(|e| panic!("append cargo: {e}"));
    assert!(cargo_doc.save_confined(&dir, false).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn save_confined_rejects_external_change_since_open() {
    use srx_ui::EditorDocument;

    let dir = std::env::temp_dir().join(format!("srx-ui-ws-conflict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let notes = dir.join("notes.txt");
    std::fs::write(&notes, "alpha\n").unwrap_or_else(|e| panic!("notes: {e}"));

    let mut doc = EditorDocument::open_confined(&dir, "notes.txt")
        .unwrap_or_else(|e| panic!("open notes: {e}"));
    doc.append_line("buffer edit", false)
        .unwrap_or_else(|e| panic!("append: {e}"));
    assert!(doc.dirty);

    // Another process changes the file after open; the explicit save must not overwrite it.
    std::fs::write(&notes, "external\n").unwrap_or_else(|e| panic!("external write: {e}"));
    let err = match doc.save_confined(&dir, false) {
        Err(SurfaceError::Platform(msg)) => msg,
        other => panic!("expected save conflict, got {other:?}"),
    };
    assert!(err.contains("conflict"), "unexpected error text: {err}");
    assert!(err.contains("notes.txt"), "error names the file: {err}");
    let on_disk = std::fs::read(&notes).unwrap_or_default();
    assert_eq!(on_disk, b"external\n");
    assert!(doc.dirty, "buffer stays dirty after a refused save");
    assert!(doc.buffer.to_bytes().ends_with(b"buffer edit\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn save_confined_updates_expected_hash_after_save() {
    use srx_ui::EditorDocument;

    let dir = std::env::temp_dir().join(format!("srx-ui-ws-rehash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let notes = dir.join("notes.txt");
    std::fs::write(&notes, "alpha\n").unwrap_or_else(|e| panic!("notes: {e}"));

    let mut doc = EditorDocument::open_confined(&dir, "notes.txt")
        .unwrap_or_else(|e| panic!("open notes: {e}"));
    let open_hash = doc.expected_blake3;
    doc.append_line("first", false)
        .unwrap_or_else(|e| panic!("append first: {e}"));
    let written = doc
        .save_confined(&dir, false)
        .unwrap_or_else(|e| panic!("save first: {e}"));
    let on_disk = std::fs::read(&notes).unwrap_or_default();
    assert_eq!(written, on_disk.len());
    assert_eq!(on_disk, b"alpha\nfirst\n");
    assert_ne!(doc.expected_blake3, open_hash);
    assert_eq!(doc.expected_blake3, *blake3::hash(&on_disk).as_bytes());
    assert_eq!(doc.session.expected_blake3, doc.expected_blake3);
    assert!(!doc.dirty);

    // A second save with no external change succeeds only if the hash moved to the saved bytes.
    doc.append_line("second", false)
        .unwrap_or_else(|e| panic!("append second: {e}"));
    doc.save_confined(&dir, false)
        .unwrap_or_else(|e| panic!("save second: {e}"));
    let on_disk = std::fs::read(&notes).unwrap_or_default();
    assert_eq!(on_disk, b"alpha\nfirst\nsecond\n");
    assert_eq!(doc.expected_blake3, *blake3::hash(&on_disk).as_bytes());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn preview_confined_handles_markdown_mermaid_raw_fallback_png_and_pdf() {
    use srx_ui::{FilePreviewKind, PreviewRenderOutput, preview_confined};

    let dir = std::env::temp_dir().join(format!("srx-ui-ws-prev-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    std::fs::write(
        dir.join("doc.md"),
        "# Hello\n<script>alert(1)</script>Safe\n```mermaid\nflowchart LR\n  A --> B\n```\n",
    )
    .unwrap_or_else(|e| panic!("doc.md: {e}"));
    let md = preview_confined(&dir, "doc.md").unwrap_or_else(|e| panic!("md preview: {e}"));
    assert_eq!(md.kind, FilePreviewKind::Markdown);
    match md.output {
        PreviewRenderOutput::Markdown {
            safe_text,
            mermaid_blocks,
            blocks,
        } => {
            assert!(!safe_text.contains("<script>"));
            assert!(safe_text.contains("Safe"));
            assert_eq!(mermaid_blocks.len(), 1);
            assert!(mermaid_blocks[0].contains("flowchart LR"));
            assert!(!blocks.is_empty());
        }
        other => panic!("unexpected markdown output: {other:?}"),
    }

    // Oversized markdown triggers RawFallback.
    let big = "a".repeat(601 * 1024);
    std::fs::write(dir.join("big.md"), big).unwrap_or_else(|e| panic!("big.md: {e}"));
    let big_prev = preview_confined(&dir, "big.md").unwrap_or_else(|e| panic!("big preview: {e}"));
    assert!(matches!(
        big_prev.output,
        PreviewRenderOutput::RawFallback { .. }
    ));

    // Minimal valid PNG signature + IHDR (32x16).
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&32u32.to_be_bytes());
    png.extend_from_slice(&16u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0]);
    std::fs::write(dir.join("pic.png"), png).unwrap_or_else(|e| panic!("pic.png: {e}"));
    let img = preview_confined(&dir, "pic.png").unwrap_or_else(|e| panic!("img preview: {e}"));
    assert_eq!(
        img.output,
        PreviewRenderOutput::ImageMeta {
            width: 32,
            height: 16,
            format: "png",
        }
    );

    std::fs::write(dir.join("spec.pdf"), b"%PDF-1.7\n%demo\n")
        .unwrap_or_else(|e| panic!("spec.pdf: {e}"));
    let pdf = preview_confined(&dir, "spec.pdf").unwrap_or_else(|e| panic!("pdf preview: {e}"));
    assert_eq!(
        pdf.output,
        PreviewRenderOutput::PdfHeader {
            version: "1.7".to_owned(),
            bytes_len: 15,
        }
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn def005_desktop_shell_a11y_latency_gate_and_zero_webview_deps() {
    use srx_kit::{A11yLatencyBudget, A11ySemanticBlock, LiveRegionPoliteness};

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    for i in 0..400u64 {
        shell.enqueue_a11y_stream_block(A11ySemanticBlock {
            id: i,
            role: "log".to_owned(),
            label: "pty".to_owned(),
            osc133_zone: Some('C'),
            osc7501_state: None,
            collapsed: false,
        });
        let _ = shell.flush_a11y_stream_if_due(i * 4);
    }
    let _ = shell
        .cycle_focus_landmark(false)
        .unwrap_or_else(|e| panic!("cycle focus: {e}"));
    let seq = shell.announce_live_region(LiveRegionPoliteness::Assertive, "Build failed");
    assert!(seq.is_some());

    let report = shell.evaluate_a11y_latency_gate(&A11yLatencyBudget::default());
    assert!(report.passed, "expected a11y gate pass: {report:?}");
    assert!(report.flushed_batches >= 10);
    assert_eq!(report.immediate_focus_flushes, 1);
    assert_eq!(report.immediate_live_flushes, 1);

    // Fail closed when interactive flush latency exceeds budget.
    shell.record_a11y_interactive_flush_us(2_000);
    let breached = shell.evaluate_a11y_latency_gate(&A11yLatencyBudget::default());
    assert!(!breached.passed);

    // Zero libwebkit/libgtk/WebView2 dependencies inside crates/srx-ui/Cargo.toml.
    let manifest = include_str!("../Cargo.toml").to_ascii_lowercase();
    for banned in [
        "libwebkit",
        "webkit2gtk",
        "libgtk",
        "gtk4-sys",
        "wry",
        "tao",
        "webview2",
    ] {
        assert!(
            !manifest.contains(banned),
            "srx-ui/Cargo.toml must not reference {banned}"
        );
    }
}

#[test]
fn srx_media_capability_tokens_and_plan_part_view_culling() {
    use srx_kit::{PlanEdge, PlanNode, PlanViewport};
    use srx_ui::{MediaStreamError, MediaStreamRegistry};
    use std::time::Instant;

    let mut reg = MediaStreamRegistry::new([0x42; 32]);
    let payload = b"0123456789abcdef";
    let tok = reg
        .issue_token("assets/clip.mp4", "video/mp4", payload.len() as u64, 1_000)
        .unwrap_or_else(|e| panic!("issue token: {e}"));

    // Traversal rejected at issuance.
    assert!(matches!(
        reg.issue_token("../etc/passwd", "text/plain", 10, 1_000),
        Err(MediaStreamError::UnsafePath { .. })
    ));

    let uri = format!("srx-media://{}/assets/clip.mp4", tok.token_id);
    let ok = reg
        .serve_slice(&uri, &tok, "bytes=4-9", 500, payload)
        .unwrap_or_else(|e| panic!("serve_slice: {e}"));
    assert_eq!(ok.bytes, b"456789");
    assert_eq!(ok.content_range_header, "bytes 4-9/16");

    // Wrong path, expired token, and tampered MAC all fail closed.
    let bad_uri = format!("srx-media://{}/assets/other.mp4", tok.token_id);
    assert!(matches!(
        reg.serve_slice(&bad_uri, &tok, "bytes=0-3", 500, payload),
        Err(MediaStreamError::ScopeMismatch)
    ));
    assert!(matches!(
        reg.serve_slice(&uri, &tok, "bytes=0-3", 1_000, payload),
        Err(MediaStreamError::Expired)
    ));
    let mut tampered = tok.clone();
    tampered.mac[0] ^= 0xFF;
    assert!(matches!(
        reg.serve_slice(&uri, &tampered, "bytes=0-3", 500, payload),
        Err(MediaStreamError::InvalidMac)
    ));

    // DesktopShell frustum-culled Plan DAG PartView update stays fast.
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    for i in 0..80usize {
        shell.plan_board.nodes.push(PlanNode {
            id: format!("n-{i}"),
            label: format!("Node {i}"),
            epic: "e-1".to_owned(),
            status: "todo".to_owned(),
        });
        if i > 0 {
            shell.plan_board.edges.push(PlanEdge {
                from: format!("n-{}", i - 1),
                to: format!("n-{i}"),
                cycle_conflict: false,
            });
        }
    }
    shell.plan_viewport = PlanViewport {
        pan_x: 0,
        pan_y: 0,
        zoom_bps: 10_000,
        width: 800,
        height: 400,
    };
    let start = Instant::now();
    let frame = shell.visible_plan_frame();
    assert!(start.elapsed().as_millis() < 25);
    assert!(frame.culled_nodes > 50);
}

#[test]
fn srx_media_hardening_redacts_debug_rejects_zero_key_bad_mime_and_len_mismatch() {
    use srx_ui::{MediaStreamError, MediaStreamRegistry};

    let reg_debug = format!("{:?}", MediaStreamRegistry::new([0xAB; 32]));
    assert!(reg_debug.contains("[REDACTED]"));
    assert!(!reg_debug.contains("171"));

    let mut zero_reg = MediaStreamRegistry::new([0u8; 32]);
    assert!(matches!(
        zero_reg.issue_token("assets/clip.mp4", "video/mp4", 16, 1_000),
        Err(MediaStreamError::InvalidMac)
    ));

    let mut reg = MediaStreamRegistry::new([0x42; 32]);
    assert!(matches!(
        reg.issue_token("assets/clip.mp4", "video/mp4\r\nX-Inject: 1", 16, 1_000),
        Err(MediaStreamError::InvalidMimeType)
    ));
    assert!(matches!(
        reg.issue_token("assets\\clip.mp4", "video/mp4", 16, 1_000),
        Err(MediaStreamError::UnsafePath { .. })
    ));
    assert!(matches!(
        reg.issue_token("assets/./clip.mp4", "video/mp4", 16, 1_000),
        Err(MediaStreamError::UnsafePath { .. })
    ));

    let payload = b"0123456789abcdef";
    let tok = reg
        .issue_token("assets/clip.mp4", "video/mp4", payload.len() as u64, 1_000)
        .unwrap_or_else(|e| panic!("issue: {e}"));
    let uri = format!("srx-media://{}/assets/clip.mp4", tok.token_id);
    assert!(matches!(
        zero_reg.serve_slice(&uri, &tok, "bytes=0-3", 500, payload),
        Err(MediaStreamError::InvalidMac)
    ));
    assert!(matches!(
        reg.serve_slice(&uri, &tok, "bytes=0-3", 500, b"short"),
        Err(MediaStreamError::ScopeMismatch)
    ));
}

#[test]
fn desktop_shell_cycles_font_profiles_and_loads_verified_sidecar_bytes() {
    use srx_ui::{
        DesktopFontProfile, SHARBH_GO_EXPECTED_FILES, SHARBH_NF_EXPECTED_FILES,
        load_verified_sidecar_font_bytes,
    };
    use std::fs;

    fn sfnt_checksum(data: &[u8]) -> u32 {
        let mut sum = 0u32;
        let mut i = 0usize;
        while i < data.len() {
            let b0 = data.get(i).copied().unwrap_or(0);
            let b1 = data.get(i + 1).copied().unwrap_or(0);
            let b2 = data.get(i + 2).copied().unwrap_or(0);
            let b3 = data.get(i + 3).copied().unwrap_or(0);
            sum = sum.wrapping_add(u32::from_be_bytes([b0, b1, b2, b3]));
            i += 4;
        }
        sum
    }

    fn synthetic_ttf(license: &str) -> Vec<u8> {
        let mut name = Vec::new();
        let lic_bytes: Vec<u8> = license.encode_utf16().flat_map(u16::to_be_bytes).collect();
        name.extend_from_slice(&0u16.to_be_bytes());
        name.extend_from_slice(&1u16.to_be_bytes());
        name.extend_from_slice(&18u16.to_be_bytes());
        name.extend_from_slice(&3u16.to_be_bytes());
        name.extend_from_slice(&1u16.to_be_bytes());
        name.extend_from_slice(&0x0409u16.to_be_bytes());
        name.extend_from_slice(&13u16.to_be_bytes());
        name.extend_from_slice(&(lic_bytes.len() as u16).to_be_bytes());
        name.extend_from_slice(&0u16.to_be_bytes());
        name.extend_from_slice(&lic_bytes);
        while !name.len().is_multiple_of(4) {
            name.push(0);
        }
        let mut head = vec![0u8; 54];
        head[12..16].copy_from_slice(&0x5F0F_3CF5u32.to_be_bytes());
        let head_off = 12 + 32;
        let name_off = head_off + 56;
        let mut out = vec![0u8; name_off + name.len()];
        out[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        out[4..6].copy_from_slice(&2u16.to_be_bytes());
        out[12..16].copy_from_slice(b"head");
        out[16..20].copy_from_slice(&sfnt_checksum(&head).to_be_bytes());
        out[20..24].copy_from_slice(&(head_off as u32).to_be_bytes());
        out[24..28].copy_from_slice(&54u32.to_be_bytes());
        out[28..32].copy_from_slice(b"name");
        out[32..36].copy_from_slice(&sfnt_checksum(&name).to_be_bytes());
        out[36..40].copy_from_slice(&(name_off as u32).to_be_bytes());
        out[40..44].copy_from_slice(&(name.len() as u32).to_be_bytes());
        out[head_off..head_off + 54].copy_from_slice(&head);
        out[name_off..name_off + name.len()].copy_from_slice(&name);
        let adj = 0xB1B0_AFBAu32.wrapping_sub(sfnt_checksum(&out));
        out[head_off + 8..head_off + 12].copy_from_slice(&adj.to_be_bytes());
        out
    }

    let dir = std::env::temp_dir().join(format!("srx-ui-cycle-fonts-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let mit = synthetic_ttf("Apache-2.0 License");
    let bsd = synthetic_ttf("BSD-3-Clause");
    for file in SHARBH_NF_EXPECTED_FILES {
        fs::write(dir.join(file), &mit).unwrap_or_else(|e| panic!("write {file}: {e}"));
    }
    for file in SHARBH_GO_EXPECTED_FILES {
        fs::write(dir.join(file), &bsd).unwrap_or_else(|e| panic!("write {file}: {e}"));
    }

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let search = [dir.clone()];

    // system-native -> sharbh-nf -> sharbh-nf-mono -> sharbh-go -> system-native
    let p1 = shell.cycle_font_profile(&search);
    assert_eq!(p1.effective, DesktopFontProfile::SharbhNf);
    assert_eq!(p1.sidecar_fonts.len(), 14);
    assert_eq!(
        load_verified_sidecar_font_bytes(p1)
            .unwrap_or_else(|e| panic!("load sharbh-nf: {e}"))
            .len(),
        14
    );

    let p2 = shell.cycle_font_profile(&search);
    assert_eq!(p2.effective, DesktopFontProfile::SharbhNfMono);
    assert_eq!(p2.sidecar_fonts.len(), 14);

    let p3 = shell.cycle_font_profile(&search);
    assert_eq!(p3.effective, DesktopFontProfile::SharbhGo);
    assert_eq!(p3.sidecar_fonts.len(), 4);
    assert_eq!(
        load_verified_sidecar_font_bytes(p3)
            .unwrap_or_else(|e| panic!("load sharbh-go: {e}"))
            .len(),
        4
    );

    let p4 = shell.cycle_font_profile(&search);
    assert_eq!(p4.effective, DesktopFontProfile::SystemNative);
    assert!(p4.sidecar_fonts.is_empty());

    let joined = shell
        .telemetry
        .export_lines()
        .unwrap_or_else(|e| panic!("export telemetry: {e}"))
        .join("\n");
    // SrxCapRing rate-limits non-pinned events to 1 Hz (timestamp_sec: 0), so the first
    // profile switch is recorded with enum-only slugs and zero raw OS font names.
    assert!(joined.contains("requested=sharbh-nf effective=sharbh-nf sidecars=14"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn desktop_shell_icon_path_cache_hits_and_evicts_bounded() {
    use srx_icons::{IconId, IconStyle, OpticalSize, TrinityIcon, UiIcon};
    use srx_ui::{IconCacheKey, MAX_CACHED_ICONS};

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let sample_keys = [
        IconCacheKey::new(
            IconId::Trinity(TrinityIcon::SharbhMark),
            OpticalSize::Size16,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Trinity(TrinityIcon::TaskTodo),
            OpticalSize::Size20,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Trinity(TrinityIcon::AgentCompleted),
            OpticalSize::Size24,
            IconStyle::Filled,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::Folder),
            OpticalSize::Size16,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::FolderOpen),
            OpticalSize::Size16,
            IconStyle::Filled,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::FileCode),
            OpticalSize::Size16,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::GitBranch),
            OpticalSize::Size16,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::Terminal),
            OpticalSize::Size20,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::Search),
            OpticalSize::Size20,
            IconStyle::Outline,
        ),
        IconCacheKey::new(
            IconId::Ui(UiIcon::Settings),
            OpticalSize::Size24,
            IconStyle::Outline,
        ),
    ];

    // Simulate 200 file-tree rows cycling over 10 distinct icons.
    for row in 0..200usize {
        let key = sample_keys[row % sample_keys.len()];
        let tess = shell.icon_cache.get_or_tessellate(key);
        assert!(
            !tess.strokes.is_empty() || !tess.fills.is_empty(),
            "empty tessellation for {:?}",
            key.id
        );
    }
    assert_eq!(shell.icon_cache.misses(), 10);
    assert_eq!(shell.icon_cache.hits(), 190);
    assert_eq!(shell.icon_cache.len(), 10);

    // Bounded eviction when exceeding MAX_CACHED_ICONS (150 * 4 = 600 distinct keys).
    for &ui_icon in &UiIcon::ALL {
        for size in OpticalSize::ALL {
            let key = IconCacheKey::new(IconId::Ui(ui_icon), size, IconStyle::Outline);
            let _ = shell.icon_cache.get_or_tessellate(key);
        }
    }
    assert!(shell.icon_cache.len() <= MAX_CACHED_ICONS);
}

#[test]
fn desktop_shell_morph_policy_slider_pressure_and_status_chip() {
    use srx_kit::{GpuAdapterKind, PowerSource, ProbeHealthMap, RemoteKind, ThermalLevel};
    use srx_proto::{FidelityProfile, PressureLevel, UiPressurePush};
    use srx_ui::SurfaceBackend;

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert!(shell.telemetry.morph_startup_verdict().is_some());
    assert!(shell.morph_slider.auto);
    assert!(shell.morph_status_chip(false).starts_with("FX: Auto ("));
    assert!(shell.morph_status_chip(true).starts_with("FX: A-F"));

    // Simulate a live desktop host capable of Full fidelity at 240 Hz VRR.
    shell.host_snapshot.gpu_kind = GpuAdapterKind::Discrete;
    shell.host_snapshot.power_source = PowerSource::Ac;
    shell.host_snapshot.thermal_state = ThermalLevel::Nominal;
    shell.host_snapshot.remote_session = RemoteKind::Local;
    shell.host_snapshot.available_ram_bytes = Some(16 * 1024 * 1024 * 1024);
    shell.host_snapshot.display_refresh_mhz = 240_000;
    shell.host_snapshot.health = ProbeHealthMap::all_live();

    assert_eq!(
        shell.pacing_tier_native(false, true, true, 240_000),
        PacingTier::InteractiveNative {
            refresh_mhz: 240_000
        }
    );
    let backend = HeadlessDesktopBackend::default();
    assert_eq!(backend.native_tick_hz(false, 240_000), 0);
    assert_eq!(backend.native_tick_hz(true, 240_000), 240);

    // Opt into Auto at t = 0 so Balanced -> Flat demotion records a transition.
    let _ = shell
        .set_morph_slider(true, 100, None, 0)
        .unwrap_or_else(|e| panic!("slider auto: {e}"));
    // Manual slider pin to Flat drops immediately; manual pin to Full steps up on stability.
    let flat_intent = shell
        .set_morph_slider(false, 0, Some(FidelityProfile::Flat), 1_000)
        .unwrap_or_else(|e| panic!("slider flat: {e}"));
    assert_eq!(flat_intent.profile, FidelityProfile::Flat);
    assert_eq!(shell.morph_status_chip(false), "FX: Flat");
    assert_eq!(shell.morph_status_chip(true), "FX: F2");
    assert!(!shell.telemetry.morph_transitions().is_empty());
    assert!(
        shell
            .a11y()
            .live_announcements()
            .iter()
            .any(|a| a.message.starts_with("Morph: flat (manual)"))
    );

    // Backdrop change emits a polite AccessKit announcement.
    let _ = shell
        .set_backdrop_mode(srx_kit::BackdropMode::Opaque, 1_500)
        .unwrap_or_else(|e| panic!("backdrop opaque: {e}"));
    assert!(
        shell
            .a11y()
            .live_announcements()
            .iter()
            .any(|a| a.message == "Backdrop: opaque (next window)")
    );

    // Replay with equal seq is ignored.
    let first_push = UiPressurePush {
        seq: 1,
        pressure: PressureLevel::Nominal,
        psi_some_avg10_bps: 0,
        available_bytes: 16 * 1024 * 1024 * 1024,
        llm_active: false,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
    };
    assert!(
        shell
            .apply_ui_pressure_push(first_push.clone(), 2_000)
            .is_some()
    );
    assert!(shell.apply_ui_pressure_push(first_push, 2_100).is_none());

    // Auto mode + critical memory pressure drops to Flat immediately.
    let _ = shell
        .set_morph_slider(true, 100, None, 2_500)
        .unwrap_or_else(|e| panic!("slider auto: {e}"));
    let crit_push = UiPressurePush {
        seq: 2,
        pressure: PressureLevel::Critical,
        psi_some_avg10_bps: 3_000,
        available_bytes: 512 * 1024 * 1024,
        llm_active: true,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
    };
    let crit_intent = shell
        .apply_ui_pressure_push(crit_push, 3_000)
        .unwrap_or_else(|| panic!("expected critical push intent"));
    assert_eq!(crit_intent.profile, FidelityProfile::Flat);

    // Theme high-contrast update propagates into host_snapshot.
    shell.set_theme(ThemeId::HcDark, false);
    assert!(shell.host_snapshot.high_contrast);

    // TV kiosk enforces Flat ceiling and rejects slider mutation.
    let mut tv = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        true,
        ThemeId::ShunyaDark,
    );
    assert_eq!(tv.morph_engine.active_profile(), FidelityProfile::Flat);
    assert!(tv.host_snapshot.true_black_oled);
    let tv_a11y_before = tv.a11y().live_announcements().len();
    assert_eq!(
        tv.set_morph_slider(false, 100, Some(FidelityProfile::Optical), 100),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        tv.set_backdrop_mode(srx_kit::BackdropMode::Vibrancy, 120),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(tv.a11y().live_announcements().len(), tv_a11y_before);
}

#[test]
fn desktop_shell_handles_ui_effects_yield_and_reclaims_offscreen_targets() {
    use srx_kit::{GpuAdapterKind, PowerSource, ProbeHealthMap, RemoteKind, ThermalLevel};
    use srx_proto::{FidelityProfile, UiEffectsYieldRequest};

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.host_snapshot.gpu_kind = GpuAdapterKind::Discrete;
    shell.host_snapshot.health = ProbeHealthMap::all_live();
    shell.host_snapshot.power_source = PowerSource::Ac;
    shell.host_snapshot.thermal_state = ThermalLevel::Nominal;
    shell.host_snapshot.remote_session = RemoteKind::Local;
    shell.host_snapshot.display_refresh_mhz = 240_000;
    shell.offscreen_targets.allocate(8 * 1024 * 1024);

    let req = UiEffectsYieldRequest {
        seq: 7,
        reclaim_offscreen_targets: true,
        reason: "llm_vram_pressure".to_owned(),
    };
    let ack = shell.handle_ui_effects_yield(&req, 1_000);
    assert_eq!(ack.seq, 7);
    assert_eq!(ack.reclaimed_bytes, 8 * 1024 * 1024);
    assert_eq!(ack.active_profile, FidelityProfile::Flat);
    assert!(ack.effects_paused);
    assert_eq!(shell.offscreen_targets.allocated_bytes(), 0);
    assert_eq!(shell.offscreen_targets.reclaim_count(), 1);
}

#[test]
fn srx_ui_smoke_render_honors_fidelity_and_backdrop_flags() {
    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_srx-ui"))
        .args([
            "--smoke-render",
            "--fidelity-profile",
            "flat",
            "--backdrop-mode",
            "opaque",
        ])
        .env_remove("SRX_RENDER_PROFILE")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-ui: {e}"));
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("fidelity=flat"), "stdout={stdout}");
    assert!(stdout.contains("backdrop=opaque"), "stdout={stdout}");

    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_srx-ui"))
        .args(["--smoke-render", "--fidelity-profile", "ultra"])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-ui bad: {e}"));
    assert!(!bad.status.success());
}

#[test]
fn desktop_shell_live_platform_probes_update_refresh_thermal_and_low_power() {
    use srx_kit::{PowerSource, ProbeHealth, ThermalLevel};
    use srx_proto::FidelityProfile;
    use std::time::Duration;

    assert_eq!(
        DesktopShell::refresh_mhz_from_interval(Duration::ZERO),
        60_000
    );
    let hz60 = DesktopShell::refresh_mhz_from_interval(Duration::from_nanos(16_666_667));
    assert!((59_900..=60_100).contains(&hz60), "hz60={hz60}");
    let hz240 = DesktopShell::refresh_mhz_from_interval(Duration::from_nanos(4_166_667));
    assert!((239_900..=240_100).contains(&hz240), "hz240={hz240}");
    let hz480 = DesktopShell::refresh_mhz_from_interval(Duration::from_nanos(2_083_333));
    assert!((479_900..=480_100).contains(&hz480), "hz480={hz480}");

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let _ = shell.update_display_refresh_mhz(240_000, 100);
    assert_eq!(shell.host_snapshot.display_refresh_mhz, 240_000);
    assert_eq!(shell.host_snapshot.health.display, ProbeHealth::Live);

    let serious = shell.update_platform_thermal_state(ThermalLevel::Serious, 200);
    assert_eq!(serious.profile, FidelityProfile::Flat);
    assert_eq!(shell.host_snapshot.health.thermal, ProbeHealth::Live);

    let _ = shell.update_platform_thermal_state(ThermalLevel::Nominal, 300);
    let low_power = shell.update_platform_low_power(true, 400);
    assert_eq!(shell.host_snapshot.power_source, PowerSource::LowPower);
    assert!((low_power.profile as u8) <= (FidelityProfile::Balanced as u8));
}

#[test]
fn desktop_shell_record_frame_time_us_triggers_hysteresis_step_down() {
    use srx_kit::{GpuAdapterKind, PowerSource, ProbeHealthMap, RemoteKind, ThermalLevel};
    use srx_proto::FidelityProfile;

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.host_snapshot.display_refresh_mhz = 144_000;
    shell.host_snapshot.gpu_kind = GpuAdapterKind::Discrete;
    shell.host_snapshot.supports_verified_backdrop_blur = true;
    shell.host_snapshot.available_ram_bytes = Some(24 * 1024 * 1024 * 1024);
    shell.host_snapshot.power_source = PowerSource::Ac;
    shell.host_snapshot.thermal_state = ThermalLevel::Nominal;
    shell.host_snapshot.remote_session = RemoteKind::Local;
    shell.host_snapshot.health = ProbeHealthMap::all_live();
    shell.morph_engine.reset_backoff();

    // Selecting Auto is an explicit slider action, so it steps to the hardware ceiling at once.
    let selected = shell
        .set_morph_slider(true, 100, None, 0)
        .unwrap_or_else(|e| panic!("slider auto: {e}"));
    assert_eq!(selected.profile, FidelityProfile::Optical);

    // Feed sustained slow frames (30 ms > 144 Hz budget) across 5 seconds.
    let mut now_ms = 6_250u64;
    while now_ms <= 11_250 {
        let _ = shell.record_frame_time_us(30_000, now_ms);
        now_ms += 250;
    }

    assert!(
        (shell.active_effect_intent().profile as u8) < (FidelityProfile::Layered as u8),
        "expected step-down below Layered, got {:?}",
        shell.active_effect_intent().profile
    );
    assert!(!shell.telemetry.morph_transitions().is_empty());
}

#[test]
fn srx_ui_smoke_render_loads_user_global_surface_config_and_respects_cli_override() {
    let xdg = std::env::temp_dir().join(format!("srx-ui-xdg-surface-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&xdg);
    let cfg_dir = xdg.join("srx");
    std::fs::create_dir_all(&cfg_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = cfg_dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        "[surface]\nprofile = \"flat\"\nlevel_pct = 40\nbackdrop_mode = \"opaque\"\n",
    )
    .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let from_cfg = std::process::Command::new(env!("CARGO_BIN_EXE_srx-ui"))
        .args(["--smoke-render"])
        .env("XDG_CONFIG_HOME", &xdg)
        .env_remove("SRX_RENDER_PROFILE")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-ui cfg: {e}"));
    assert!(
        from_cfg.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&from_cfg.stderr)
    );
    let cfg_out = String::from_utf8_lossy(&from_cfg.stdout);
    assert!(cfg_out.contains("fidelity=flat"), "stdout={cfg_out}");
    assert!(cfg_out.contains("backdrop=opaque"), "stdout={cfg_out}");

    let overridden = std::process::Command::new(env!("CARGO_BIN_EXE_srx-ui"))
        .args([
            "--smoke-render",
            "--fidelity-profile",
            "balanced",
            "--backdrop-mode",
            "vibrancy",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .env_remove("SRX_RENDER_PROFILE")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-ui override: {e}"));
    assert!(
        overridden.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&overridden.stderr)
    );
    let ov_out = String::from_utf8_lossy(&overridden.stdout);
    assert!(ov_out.contains("fidelity=balanced"), "stdout={ov_out}");
    assert!(ov_out.contains("backdrop=vibrancy"), "stdout={ov_out}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real = xdg.join("real.toml");
        std::fs::rename(&cfg_path, &real).unwrap_or_else(|e| panic!("rename: {e}"));
        symlink(&real, &cfg_path).unwrap_or_else(|e| panic!("symlink: {e}"));
        let sym_out = std::process::Command::new(env!("CARGO_BIN_EXE_srx-ui"))
            .args(["--smoke-render"])
            .env("XDG_CONFIG_HOME", &xdg)
            .env_remove("SRX_RENDER_PROFILE")
            .output()
            .unwrap_or_else(|e| panic!("spawn srx-ui symlink: {e}"));
        assert!(sym_out.status.success());
        let text = String::from_utf8_lossy(&sym_out.stdout);
        assert!(text.contains("backdrop=auto"), "stdout={text}");
    }

    let _ = std::fs::remove_dir_all(&xdg);
}

#[test]
fn srx_ui_headless_bench_json_reports_percentiles_and_fidelity() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_srx-ui"))
        .args([
            "--headless-bench",
            "--frames",
            "25",
            "--fidelity-profile",
            "balanced",
            "--backdrop-mode",
            "opaque",
            "--json",
        ])
        .env_remove("SRX_RENDER_PROFILE")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-ui bench: {e}"));
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("invalid bench json: {e}"));
    assert_eq!(doc["frames"], 25);
    assert_eq!(doc["fidelity"], "balanced");
    assert_eq!(doc["backdrop"], "opaque");
    assert_eq!(doc["webviews"], 0);
    let p50 = doc["p50_us"]
        .as_u64()
        .unwrap_or_else(|| panic!("missing p50_us"));
    let p95 = doc["p95_us"]
        .as_u64()
        .unwrap_or_else(|| panic!("missing p95_us"));
    let p99 = doc["p99_us"]
        .as_u64()
        .unwrap_or_else(|| panic!("missing p99_us"));
    assert!(p50 <= p95, "p50={p50} p95={p95}");
    assert!(p95 <= p99, "p95={p95} p99={p99}");
    assert!(doc.get("rss_bytes").is_some(), "missing rss_bytes key");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        assert!(
            doc["rss_bytes"].as_u64().is_some_and(|b| b > 0),
            "expected positive rss_bytes, got {}",
            doc["rss_bytes"]
        );
    }
}

#[test]
fn desktop_shell_tracks_viewport_width_and_medium_breakpoint_1301() {
    use srx_kit::{BreakpointClass, LayoutTree};

    let control = LayoutTree::new(900).metrics();
    assert_eq!(control.breakpoint, BreakpointClass::Medium);
    assert_eq!(control.min_touch_target_pt, 44);

    let backend = HeadlessDesktopBackend::new(900, 600, GpuBackend::Metal);
    let mut shell = DesktopShell::new(Box::new(backend), false, ThemeId::SharbhDark);
    assert!(shell.render_frame(0).is_ok());
    let _ = shell.morph_workspace();
    shell.sync_layout_mode(WorkspaceMode::ThreadFirst);

    let m = shell.layout.metrics();
    assert_eq!(shell.layout.width_px, 900);
    assert_eq!(m.breakpoint, BreakpointClass::Medium);
    assert_eq!(m.min_touch_target_pt, 44);

    assert!(shell.update_viewport_width(500));
    assert_eq!(shell.layout.metrics().breakpoint, BreakpointClass::Compact);
    assert!(
        shell
            .focus_ring()
            .current()
            .is_some_and(|cur| shell.parts().visible_regions().contains(&cur))
    );
}

#[test]
fn gfx_m1_zone1_opaque_win_linux_fail_closed_and_honest_zero_yield_ack() {
    use srx_kit::{GpuAdapterKind, RemoteKind};
    use srx_proto::{FidelityProfile, UiEffectsYieldRequest};
    use srx_ui::backend::{track_a_platform_tier_range, track_a_supports_backdrop_blur};
    use srx_ui::shell::zone1_main_stage_alpha;

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert_eq!(zone1_main_stage_alpha(), 1.0);
    assert_eq!(shell.zone1_alpha(), 1.0);

    // Windows and Linux fail closed to <= F3 Balanced and disable backdrop vibrancy.
    assert_eq!(
        track_a_platform_tier_range("windows", false).max,
        FidelityProfile::Balanced
    );
    assert_eq!(
        track_a_platform_tier_range("linux", false).max,
        FidelityProfile::Balanced
    );
    assert!(!track_a_supports_backdrop_blur(
        "windows",
        GpuAdapterKind::Discrete,
        RemoteKind::Local,
        false
    ));
    assert!(!track_a_supports_backdrop_blur(
        "linux",
        GpuAdapterKind::Discrete,
        RemoteKind::Local,
        false
    ));

    // Stock GPUI Track A shell reports reclaimed_bytes == 0 honestly on 0x032B.
    let ack = shell.handle_ui_effects_yield(
        &UiEffectsYieldRequest {
            seq: 42,
            reclaim_offscreen_targets: true,
            reason: "llm_pressure".to_owned(),
        },
        1_000,
    );
    assert_eq!(ack.seq, 42);
    assert_eq!(ack.reclaimed_bytes, 0);
    assert!(ack.effects_paused);

    // High-contrast and ShunyaDark lock chrome opacity to 100% without triggering a Reopen loop.
    for locked_theme in [ThemeId::ShunyaDark, ThemeId::HcDark] {
        let mut locked = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            locked_theme,
        );
        let (effective, reason, reopen_required) =
            locked.set_chrome_opacity_pct(Some(60), None, false);
        assert_eq!(effective, 100, "theme {locked_theme:?} must stay opaque");
        assert_eq!(reason, Some("theme_opaque_locked"));
        assert!(
            !reopen_required,
            "theme {locked_theme:?} must not loop reopen"
        );
    }

    // Default chrome opacity is 80% on macOS (unlocked) and 100% elsewhere.
    let mut default_shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let expected_default = if cfg!(target_os = "macos") { 80 } else { 100 };
    assert_eq!(default_shell.chrome_opacity_effective_pct, expected_default);

    // Kill-switches force shaders off and lock safe_graphics to 100%.
    let _ = default_shell.set_graphics_kill_switches(
        srx_kernel::shader_interop::GraphicsKillSwitches {
            disable_shaders: true,
            disable_hdr: true,
            safe_graphics: false,
        },
        1_000,
    );
    let _ = default_shell.set_phase_b_optical_enabled(true, 1_010);
    assert!(!default_shell.phase_b_optical_enabled);

    let _ = default_shell.set_graphics_kill_switches(
        srx_kernel::shader_interop::GraphicsKillSwitches {
            disable_shaders: false,
            disable_hdr: false,
            safe_graphics: true,
        },
        1_020,
    );
    assert_eq!(default_shell.chrome_opacity_effective_pct, 100);
    assert_eq!(
        default_shell.chrome_opacity_clamp_reason.as_deref(),
        Some("safe_graphics")
    );
    // Kill-switches latch monotonically; a later all-false call cannot clear them.
    let _ = default_shell.set_graphics_kill_switches(
        srx_kernel::shader_interop::GraphicsKillSwitches::default(),
        1_030,
    );
    assert!(default_shell.graphics_kill_switches.disable_shaders);
    assert!(default_shell.graphics_kill_switches.disable_hdr);
    assert!(default_shell.graphics_kill_switches.safe_graphics);
    assert_eq!(default_shell.chrome_opacity_effective_pct, 100);

    // Switching theme at runtime to ShunyaDark or HcDark updates opacity lock immediately.
    let mut switch_shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    switch_shell.set_theme(ThemeId::ShunyaDark, false);
    assert_eq!(switch_shell.chrome_opacity_effective_pct, 100);
    assert_eq!(
        switch_shell.chrome_opacity_clamp_reason.as_deref(),
        Some("theme_opaque_locked")
    );
    switch_shell.set_theme(ThemeId::HcDark, false);
    assert_eq!(switch_shell.chrome_opacity_effective_pct, 100);
    assert_eq!(
        switch_shell.chrome_opacity_clamp_reason.as_deref(),
        Some("theme_opaque_locked")
    );
}
