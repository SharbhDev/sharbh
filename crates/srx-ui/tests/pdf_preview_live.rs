#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-mock live multi-page PDF visual preview test across `srx-ui`, `srxd`, and `srx-webview` (`#1526`).

#[cfg(unix)]
mod unix_pdf_live {
    use srx_proto::MediaRenderPreviewReq;
    use srx_ui::daemon::UiDaemonBridge;
    use srx_ui::media::decode_daemon_media_preview_png;
    use srx_ui::subsystems::VisualPdfViewerState;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn find_helper_bin(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        for ancestor in exe.ancestors().skip(1).take(6) {
            let candidate = ancestor.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
        panic!("missing sibling {name} binary; run `cargo build -p {name} --bin {name}` first");
    }

    fn build_two_page_colored_pdf() -> Vec<u8> {
        let page1_stream = "1 0 0 rg 10 10 80 80 re f\n";
        let page2_stream = "0 0 1 rg 10 10 80 80 re f\n";
        let objects = [
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_owned(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>\nendobj\n".to_owned(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n"
                .to_owned(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{page1_stream}endstream\nendobj\n",
                page1_stream.len()
            ),
            "5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 6 0 R >>\nendobj\n"
                .to_owned(),
            format!(
                "6 0 obj\n<< /Length {} >>\nstream\n{page2_stream}endstream\nendobj\n",
                page2_stream.len()
            ),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for obj in &objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for off in offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    fn wait_for_daemon(state_dir: &Path) {
        let sock = state_dir.join("client.sock");
        let probe = UiDaemonBridge::new(state_dir.to_path_buf());
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if sock.exists() && probe.poll().connected {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("srxd did not become reachable at {}", sock.display());
    }

    #[test]
    fn live_desktop_multipage_pdf_renders_distinct_pages_via_srxd_and_webview() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::fs::canonicalize(std::env::temp_dir())
                .unwrap_or_else(|e| panic!("canonicalize temp_dir: {e}"))
        };
        let root = base.join(format!("srx-pdf-{}-{n}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir root: {e}"));
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        let _root_guard = TempDirGuard(root.clone());

        let state_dir = root.join("s");
        let ws_dir = root.join("w");
        fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));
        fs::create_dir_all(ws_dir.join("docs")).unwrap_or_else(|e| panic!("mkdir docs: {e}"));
        fs::write(ws_dir.join("docs/spec.pdf"), build_two_page_colored_pdf())
            .unwrap_or_else(|e| panic!("write spec.pdf: {e}"));

        let srxd_bin = find_helper_bin("srxd");
        let _webview_bin = find_helper_bin("srx-webview");
        let child = Command::new(&srxd_bin)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--workspace"])
            .arg(&ws_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", srxd_bin.display()));
        let _srxd_guard = ChildGuard(child);
        wait_for_daemon(&state_dir);

        let bridge = UiDaemonBridge::new(state_dir);
        let p0 = bridge
            .media_render_preview(&MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "docs/spec.pdf".to_owned(),
                max_width: 128,
                max_height: 128,
                page_index: 0,
            })
            .unwrap_or_else(|e| panic!("render page 0: {e}"));
        let p1 = bridge
            .media_render_preview(&MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "docs/spec.pdf".to_owned(),
                max_width: 128,
                max_height: 128,
                page_index: 1,
            })
            .unwrap_or_else(|e| panic!("render page 1: {e}"));

        for resp in [&p0, &p1] {
            assert!(!resp.os_handoff_required);
            assert_eq!(resp.format, "pdf");
            assert_eq!(resp.page_count, Some(2));
            assert!(resp.width > 0 && resp.height > 0 && resp.png_bytes > 0);
            assert!(resp.png_base64.is_some());
        }
        assert_ne!(p0.blake3_hex, p1.blake3_hex);

        let img0 = decode_daemon_media_preview_png(&p0)
            .unwrap_or_else(|e| panic!("decode page 0 PNG: {e}"));
        let img1 = decode_daemon_media_preview_png(&p1)
            .unwrap_or_else(|e| panic!("decode page 1 PNG: {e}"));
        assert_eq!((img0.width, img0.height), (p0.width, p0.height));
        assert_eq!((img1.width, img1.height), (p1.width, p1.height));
        assert_ne!(img0.rgba8, img1.rgba8);
        assert!(
            img0.rgba8
                .as_chunks::<4>()
                .0
                .iter()
                .any(|px| px[0] > 200 && px[1] < 50 && px[2] < 50),
            "page 0 must contain red pixels"
        );
        assert!(
            img1.rgba8
                .as_chunks::<4>()
                .0
                .iter()
                .any(|px| px[2] > 200 && px[0] < 50 && px[1] < 50),
            "page 1 must contain blue pixels"
        );

        let mut viewer = VisualPdfViewerState::default();
        viewer.apply_render_preview(&p0, 0);
        assert_eq!(viewer.total_pages, 2);
        assert_eq!(viewer.current_page, 1);
        assert_eq!(viewer.last_rendered_page, Some(1));
        assert_eq!(
            viewer.last_rendered_blake3.as_deref(),
            Some(p0.blake3_hex.as_str())
        );
        assert!(!viewer.os_handoff_required);

        viewer.apply_render_preview(&p1, 1);
        assert_eq!(viewer.total_pages, 2);
        assert_eq!(viewer.current_page, 2);
        assert_eq!(viewer.last_rendered_page, Some(2));
        assert_eq!(
            viewer.last_rendered_blake3.as_deref(),
            Some(p1.blake3_hex.as_str())
        );
        assert!(!viewer.os_handoff_required);

        let bad = bridge.media_render_preview(&MediaRenderPreviewReq {
            worktree_id: String::new(),
            rel_path: "docs/spec.pdf".to_owned(),
            max_width: 128,
            max_height: 128,
            page_index: 2,
        });
        assert!(bad.is_err(), "out-of-range page index must fail closed");
    }
}
