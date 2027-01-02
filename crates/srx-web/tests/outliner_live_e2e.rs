#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live `srxd` + `srx-index` E2E tests for `srx-web` `0x0818..=0x081F` API and authenticated SSR routes.

#[cfg(unix)]
mod unix_web_outliner_live_e2e {
    use serde_json::{Value, json};
    use srx_kit::{
        PdfAnnotKind, PdfAnnotation, PdfAnnotationSidecar, WhiteboardDocument, WhiteboardShape,
        WhiteboardShapeKind, render_pdf_annot_yaml, render_whiteboard_yaml,
    };
    use srx_proto::EgressTier;
    use srx_web::{WebSecurityConfig, WebServer};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

    struct RawResp {
        status: u16,
        head: String,
        body: String,
    }

    fn temp_dir(tag: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000_000;
        let dir = std::env::temp_dir().join(format!("srx-w9-{tag}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        TempDirGuard(dir)
    }

    fn find_bin(name: &str) -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn seed_vault(root: &Path) {
        fs::create_dir_all(root.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        fs::create_dir_all(root.join("journals")).unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::create_dir_all(root.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        fs::write(root.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        fs::write(
            root.join("journals/2026_12_27.md"),
            "- TODO Ship Wave 9 #card\n  - See [[arch]]\n",
        )
        .unwrap_or_else(|e| panic!("write journal: {e}"));
        fs::write(
            root.join("pages/arch.md"),
            "- Architecture overview\n  - Back to [[2026_12_27]]\n",
        )
        .unwrap_or_else(|e| panic!("write arch.md: {e}"));
    }

    fn send_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream
            .write_all(req.as_bytes())
            .unwrap_or_else(|e| panic!("write: {e}"));
        let mut raw_bytes = Vec::new();
        stream
            .read_to_end(&mut raw_bytes)
            .unwrap_or_else(|e| panic!("read: {e}"));
        let raw = String::from_utf8_lossy(&raw_bytes);
        let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_ref(), ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        RawResp {
            status,
            head: head.to_owned(),
            body: body_part.to_owned(),
        }
    }

    fn call_one_shot(
        server: &Arc<WebServer>,
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        let srv = Arc::clone(server);
        let h = thread::spawn(move || {
            let _ = srv.serve_once();
        });
        let resp = send_http(addr, method, path, headers, body);
        let _ = h.join();
        resp
    }

    fn extract_form_token(html: &str) -> String {
        let marker = "name=\"session_token\" value=\"";
        let start = html
            .find(marker)
            .map(|i| i + marker.len())
            .unwrap_or_else(|| panic!("missing session_token in HTML"));
        let end = html[start..].find('"').map(|i| start + i).unwrap_or(start);
        html[start..end].to_owned()
    }

    fn assert_strict_zero_js_csp(resp: &RawResp, label: &str) {
        assert_eq!(resp.status, 200, "{label} status: {}", resp.body);
        assert!(
            resp.head.to_ascii_lowercase().contains("script-src 'none'"),
            "{label} missing strict CSP: {}",
            resp.head
        );
        assert!(
            !resp.body.to_ascii_lowercase().contains("<script"),
            "{label} emitted <script>"
        );
    }

    fn percent_encode(input: &str) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(input.len() * 2);
        for b in input.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(b));
            } else {
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
        out
    }

    fn notes_href(catalog: &str, want: &str) -> String {
        for seg in catalog.split("href=\"/notes/").skip(1) {
            let slug = seg.split('"').next().unwrap_or("");
            if slug.contains(want) {
                return slug.to_owned();
            }
        }
        panic!("no catalog /notes href containing {want:?}");
    }

    fn form_value(html: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let s = html
            .find(&marker)
            .map(|i| i + marker.len())
            .unwrap_or_else(|| panic!("missing {name} in form"));
        let e = html[s..].find('"').map(|i| s + i).unwrap_or(s);
        html[s..e].to_owned()
    }

    fn page_files(vault: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(vault.join("pages"))
            .unwrap_or_else(|e| panic!("read pages: {e}"))
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn live_web_journal_append_dedupes_double_submit() {
        // A double click or a page reload must not append the same bullet twice.
        // A fresh form, an intended repeat from a reloaded page, and an append
        // after an outside change must all still add text.
        let Some(srxd_bin) = find_bin("srxd") else {
            panic!(
                "missing srxd binary; run `cargo build -p srxd --no-default-features -p srx-index`"
            );
        };
        let state = temp_dir("apstate");
        let vault = temp_dir("apvault");
        fs::create_dir_all(vault.0.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        fs::create_dir_all(vault.0.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::write(vault.0.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        fs::write(vault.0.join("journals/t.md"), "- existing bullet\n")
            .unwrap_or_else(|e| panic!("seed journal: {e}"));

        let vault_root = vault.0.to_string_lossy().into_owned();
        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &vault_root,
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(vault.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();
        let op_page = call_one_shot(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(op_page.status, 200);
        let op_bearer = format!("Bearer {}", extract_form_token(&op_page.body));

        let rel = "journals/t.md";
        // Reads the append form session token and its digest. The digest is empty
        // on unfixed code, which keeps every POST a fresh append.
        let append_form = |html: &str| -> (String, String) {
            let i = html
                .find("action=\"/outliner/journal/append\"")
                .unwrap_or_else(|| panic!("no append form"));
            let seg = &html[i..];
            let tok = form_value(seg, "session_token");
            let marker = "name=\"expected_blake3\" value=\"";
            let hex = seg.find(marker).map_or_else(String::new, |p| {
                let s = p + marker.len();
                let rest = &seg[s..];
                let e = rest.find('"').unwrap_or(0);
                rest[..e].to_owned()
            });
            (tok, hex)
        };
        let count = |needle: &str| -> usize {
            fs::read_to_string(vault.0.join(rel))
                .unwrap_or_else(|e| panic!("read journal: {e}"))
                .matches(needle)
                .count()
        };
        let post_append = |tok: &str, hex: &str, text: &str| -> RawResp {
            let body = format!(
                "session_token={}&rel_path={}&expected_blake3={hex}&text={}",
                percent_encode(tok),
                percent_encode(rel),
                percent_encode(text)
            );
            call_one_shot(
                &server,
                addr,
                "POST",
                "/outliner/journal/append",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                &body,
            )
        };

        let page0 = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=journals%2Ft.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(page0.status, 200);
        assert!(
            page0.body.contains("action=\"/outliner/journal/append\""),
            "missing append form"
        );
        let (tok0, hex0) = append_form(&page0.body);

        // 1. The first submit appends the bullet.
        let r1 = post_append(&tok0, &hex0, "first");
        assert_eq!(r1.status, 200, "{}", r1.body);
        assert_eq!(count("- first\n"), 1, "first append missing");

        // 2. A double click resubmits the same stale form and must not add it again.
        let r2 = post_append(&tok0, &hex0, "first");
        assert_eq!(r2.status, 200, "{}", r2.body);
        assert_eq!(count("- first\n"), 1, "double click duplicated the bullet");
        assert!(
            r2.body.contains("already the latest entry"),
            "missing dedup notice"
        );

        // 3. A fresh page carries a fresh digest and appends a new bullet.
        let (tok1, hex1) = append_form(&r1.body);
        let r3 = post_append(&tok1, &hex1, "second");
        assert_eq!(r3.status, 200, "{}", r3.body);
        assert_eq!(count("- second\n"), 1, "fresh append missing");

        // 4. An intended repeat from a fresh page appends the same text again.
        let (tok2, hex2) = append_form(&r3.body);
        let r4 = post_append(&tok2, &hex2, "second");
        assert_eq!(r4.status, 200, "{}", r4.body);
        assert_eq!(count("- second\n"), 2, "intended repeat was blocked");

        // 5. A stale form with a different bullet (two tabs or an outside change)
        // still appends, so no typed text is lost.
        let r5 = post_append(&tok0, &hex0, "tabB");
        assert_eq!(r5.status, 200, "{}", r5.body);
        assert_eq!(count("- tabB\n"), 1, "stale-form distinct append was lost");
    }

    #[test]
    fn live_srxd_web_outliner_api_and_authenticated_ssr_zero_leak() {
        let Some(srxd_bin) = find_bin("srxd") else {
            panic!(
                "missing srxd binary; run `cargo build -p srxd --no-default-features -p srx-index`"
            );
        };
        let state = temp_dir("state");
        let vault = temp_dir("vault");
        seed_vault(&vault.0);
        // Namespace notes: a flat page, a nested page, and a flat oversize page.
        fs::write(vault.0.join("pages/alpha___flat.md"), "- Flat body\n")
            .unwrap_or_else(|e| panic!("write flat: {e}"));
        fs::create_dir_all(vault.0.join("pages/beta"))
            .unwrap_or_else(|e| panic!("mkdir beta: {e}"));
        fs::write(vault.0.join("pages/beta/nested.md"), "- Nested body\n")
            .unwrap_or_else(|e| panic!("write nested: {e}"));
        fs::write(
            vault.0.join("pages/over___size.md"),
            format!("- {}\n", "X".repeat(650 * 1024)),
        )
        .unwrap_or_else(|e| panic!("write oversize: {e}"));
        // Notes whose name has a space or a special character, plus a stray double-encoded twin,
        // plus a namespace name with a space stored flat and nested.
        for (n, b) in [
            ("my note", "SPACED"),
            ("café", "CAFE"),
            ("100%", "PERCENT"),
            ("my%20note", "STRAY"),
            ("my project___design", "FLATNS"),
        ] {
            fs::write(vault.0.join(format!("pages/{n}.md")), format!("- {b}\n"))
                .unwrap_or_else(|e| panic!("seed {n}: {e}"));
        }
        for (d, n, b) in [("my project", "plan", "NESTEDNS"), ("a", "b", "ABNS")] {
            fs::create_dir_all(vault.0.join(format!("pages/{d}")))
                .unwrap_or_else(|e| panic!("mkdir {d}: {e}"));
            fs::write(
                vault.0.join(format!("pages/{d}/{n}.md")),
                format!("- {b}\n"),
            )
            .unwrap_or_else(|e| panic!("seed {d}/{n}: {e}"));
        }
        let vault_root = vault.0.to_string_lossy().into_owned();

        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &vault_root,
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(vault.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();

        let op_page = call_one_shot(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(op_page.status, 200);
        let op_bearer = format!("Bearer {}", extract_form_token(&op_page.body));

        let inv = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/workspace/invite",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"role":"Observer","ttl_secs":60}"#,
        );
        assert_eq!(inv.status, 200);
        let iv: Value = serde_json::from_str(&inv.body).unwrap_or_else(|e| panic!("inv json: {e}"));
        let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();
        let obs_page = call_one_shot(&server, addr, "POST", &handoff, &[], "");
        assert_eq!(obs_page.status, 200);
        let obs_bearer = format!("Bearer {}", extract_form_token(&obs_page.body));

        // 1. Whiteboard load -> patch (Operator 200, Observer 403) -> SSR leak check.
        let wb_empty_resp = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/whiteboard/load",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({ "vault_root": vault_root, "slug": "arch" }).to_string(),
        );
        assert_eq!(wb_empty_resp.status, 200, "{}", wb_empty_resp.body);
        let wb_empty: Value =
            serde_json::from_str(&wb_empty_resp.body).unwrap_or_else(|e| panic!("{e}"));
        let wb_yaml = render_whiteboard_yaml(&WhiteboardDocument {
            version: 1,
            title: "Wave9Board".to_owned(),
            shapes: vec![WhiteboardShape {
                id: "s1".to_owned(),
                kind: WhiteboardShapeKind::Rect,
                x_bp: 500,
                y_bp: 500,
                w_bp: 1600,
                h_bp: 900,
                label: "Wave9Node".to_owned(),
                target: "arch".to_owned(),
                from_id: None,
                to_id: None,
                color: None,
            }],
        })
        .unwrap_or_else(|e| panic!("wb yaml: {e}"));
        let wb_patch_body = json!({
            "vault_root": vault_root,
            "slug": "arch",
            "expected_blake3": wb_empty["blake3"],
            "yaml_body": wb_yaml,
        })
        .to_string();

        let obs_wb_patch = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/whiteboard/patch",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            &wb_patch_body,
        );
        assert_eq!(obs_wb_patch.status, 403);

        let op_wb_patch = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/whiteboard/patch",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &wb_patch_body,
        );
        assert_eq!(op_wb_patch.status, 200, "{}", op_wb_patch.body);

        let wb_loaded = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/whiteboard/load",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({ "vault_root": vault_root, "slug": "arch" }).to_string(),
        );
        assert_eq!(wb_loaded.status, 200);
        assert!(wb_loaded.body.contains("\"exists\":true"));

        let wb_ssr_unauth = call_one_shot(&server, addr, "GET", "/whiteboard?slug=arch", &[], "");
        assert_strict_zero_js_csp(&wb_ssr_unauth, "GET /whiteboard unauth");
        assert!(wb_ssr_unauth.body.contains("No whiteboard loaded"));
        assert!(!wb_ssr_unauth.body.contains("Wave9Node"));

        let wb_ssr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/whiteboard?slug=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&wb_ssr_auth, "GET /whiteboard auth");
        assert!(wb_ssr_auth.body.contains("<svg "));
        assert!(wb_ssr_auth.body.contains("Wave9Node"));

        // 2. PDF sidecar list -> upsert (Operator 200, Observer 403) -> SSR leak check.
        let pdf_empty_resp = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/pdf/list",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({ "vault_root": vault_root, "pdf_stem": "paper" }).to_string(),
        );
        assert_eq!(pdf_empty_resp.status, 200);
        let pdf_empty: Value =
            serde_json::from_str(&pdf_empty_resp.body).unwrap_or_else(|e| panic!("{e}"));
        let pdf_yaml = render_pdf_annot_yaml(&PdfAnnotationSidecar {
            version: 1,
            pdf_stem: "paper".to_owned(),
            annotations: vec![PdfAnnotation {
                id: "a1".to_owned(),
                page: 1,
                kind: PdfAnnotKind::Highlight,
                x_bp: 1000,
                y_bp: 1000,
                w_bp: 3000,
                h_bp: 500,
                color: "#f5c542".to_owned(),
                note_redacted: "Wave9Lemma".to_owned(),
                quote_redacted: None,
                block_uuid: None,
            }],
        })
        .unwrap_or_else(|e| panic!("pdf yaml: {e}"));
        let pdf_upsert_body = json!({
            "vault_root": vault_root,
            "pdf_stem": "paper",
            "expected_blake3": pdf_empty["blake3"],
            "yaml_body": pdf_yaml,
        })
        .to_string();

        let obs_pdf_up = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/pdf/upsert",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            &pdf_upsert_body,
        );
        assert_eq!(obs_pdf_up.status, 403);

        let op_pdf_up = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/pdf/upsert",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &pdf_upsert_body,
        );
        assert_eq!(op_pdf_up.status, 200, "{}", op_pdf_up.body);

        let pdf_loaded = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/pdf/list",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({ "vault_root": vault_root, "pdf_stem": "paper" }).to_string(),
        );
        assert_eq!(pdf_loaded.status, 200);
        assert!(pdf_loaded.body.contains("\"exists\":true"));

        let pdf_ssr_unauth = call_one_shot(&server, addr, "GET", "/pdf?stem=paper", &[], "");
        assert_strict_zero_js_csp(&pdf_ssr_unauth, "GET /pdf unauth");
        assert!(
            pdf_ssr_unauth
                .body
                .contains("No PDF annotation sidecar loaded")
        );
        assert!(!pdf_ssr_unauth.body.contains("Wave9Lemma"));

        let pdf_ssr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/pdf?stem=paper",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&pdf_ssr_auth, "GET /pdf auth");
        assert!(pdf_ssr_auth.body.contains("Source PDF read-only"));
        assert!(pdf_ssr_auth.body.contains("Wave9Lemma"));

        // 3. Datalog API + authenticated SSR leak check.
        let query_expr =
            "#+BEGIN_QUERY {:query [:find ?b :where [?b :block/marker \"TODO\"]]} #+END_QUERY";
        let dl_api = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/datalog",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({
                "vault_root": vault_root,
                "query_expr": query_expr,
                "preset": "compact",
                "limit": 20,
            })
            .to_string(),
        );
        assert_eq!(dl_api.status, 200, "{}", dl_api.body);
        assert!(dl_api.body.contains("Ship Wave 9"), "{}", dl_api.body);

        let dl_path = format!("/datalog?q={}", percent_encode(query_expr));
        let dl_ssr_unauth = call_one_shot(&server, addr, "GET", &dl_path, &[], "");
        assert_strict_zero_js_csp(&dl_ssr_unauth, "GET /datalog unauth");
        assert!(!dl_ssr_unauth.body.contains("Ship Wave 9"));

        let dl_ssr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            &dl_path,
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&dl_ssr_auth, "GET /datalog auth");
        assert!(
            dl_ssr_auth.body.contains("Ship Wave 9"),
            "{}",
            dl_ssr_auth.body
        );

        // 4. SRS SSR unauth/auth checks, then API due/review (Operator 200, Observer 403), and Graph force layout.
        let srs_ssr_unauth = call_one_shot(&server, addr, "GET", "/srs", &[], "");
        assert_strict_zero_js_csp(&srs_ssr_unauth, "GET /srs unauth");
        assert!(srs_ssr_unauth.body.contains("No cards due."));
        assert!(!srs_ssr_unauth.body.contains("Ship Wave 9"));

        let srs_ssr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/srs",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&srs_ssr_auth, "GET /srs auth");
        assert!(
            srs_ssr_auth.body.contains("Ship Wave 9"),
            "{}",
            srs_ssr_auth.body
        );

        let now_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        let srs_due = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/srs/due",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({
                "vault_root": vault_root,
                "now_epoch_s": now_epoch_s,
                "limit": 20,
            })
            .to_string(),
        );
        assert_eq!(srs_due.status, 200, "{}", srs_due.body);
        let due_json: Value = serde_json::from_str(&srs_due.body).unwrap_or_else(|e| panic!("{e}"));
        let block_id = due_json["cards"][0]["block_id"].as_i64().unwrap_or(0);
        assert!(block_id > 0, "expected due card: {}", srs_due.body);

        let review_body = json!({
            "vault_root": vault_root,
            "block_id": block_id,
            "rating": "good",
            "now_epoch_s": now_epoch_s,
        })
        .to_string();
        let obs_review = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/srs/review",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            &review_body,
        );
        assert_eq!(obs_review.status, 403);
        let op_review = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/srs/review",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &review_body,
        );
        assert_eq!(op_review.status, 200, "{}", op_review.body);

        let graph_api = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/graph",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({
                "vault_root": vault_root,
                "max_nodes": 64,
                "max_edges": 128,
                "iterations": 20,
            })
            .to_string(),
        );
        assert_eq!(graph_api.status, 200, "{}", graph_api.body);
        let graph_json: Value =
            serde_json::from_str(&graph_api.body).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            graph_json["nodes"].as_array().is_some_and(|n| n.len() >= 2),
            "{}",
            graph_api.body
        );

        // Verify GET /graph enforces zero-leak unauthenticated fallback and live authenticated SVG.
        let graph_ssr_unauth = call_one_shot(&server, addr, "GET", "/graph", &[], "");
        assert_strict_zero_js_csp(&graph_ssr_unauth, "GET /graph unauth");
        assert!(graph_ssr_unauth.body.contains("0 node(s)"));
        assert!(!graph_ssr_unauth.body.contains("arch"));

        let graph_ssr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/graph",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&graph_ssr_auth, "GET /graph auth");
        assert!(graph_ssr_auth.body.contains("<svg "));
        assert!(
            graph_ssr_auth.body.contains("arch"),
            "{}",
            graph_ssr_auth.body
        );

        // 5. Verify GET /notes, /agenda, and /neighbors enforce zero-leak unauth and live auth SSR.
        let notes_unauth = call_one_shot(&server, addr, "GET", "/notes", &[], "");
        assert_strict_zero_js_csp(&notes_unauth, "GET /notes unauth");
        assert!(
            notes_unauth
                .body
                .contains("No indexed pages in this vault.")
        );
        assert!(!notes_unauth.body.contains("arch"));

        let notes_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&notes_auth, "GET /notes auth");
        assert!(
            notes_auth.body.contains("arch") && notes_auth.body.contains("2026_12_27"),
            "{}",
            notes_auth.body
        );

        let agenda_unauth = call_one_shot(&server, addr, "GET", "/agenda", &[], "");
        assert_strict_zero_js_csp(&agenda_unauth, "GET /agenda unauth");
        assert!(agenda_unauth.body.contains("No matching tasks."));
        assert!(!agenda_unauth.body.contains("Ship Wave 9"));

        let agenda_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/agenda",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&agenda_auth, "GET /agenda auth");
        assert!(
            agenda_auth.body.contains("Ship Wave 9"),
            "{}",
            agenda_auth.body
        );

        let nbr_unauth = call_one_shot(
            &server,
            addr,
            "GET",
            "/neighbors?slug=arch&depth=2",
            &[],
            "",
        );
        assert_strict_zero_js_csp(&nbr_unauth, "GET /neighbors unauth");
        assert!(nbr_unauth.body.contains("0 node(s)"));
        assert!(!nbr_unauth.body.contains("2026_12_27"));

        let nbr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/neighbors?slug=arch&depth=2",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&nbr_auth, "GET /neighbors auth");
        assert!(nbr_auth.body.contains("2026_12_27"), "{}", nbr_auth.body);

        // 6. Verify GET /journal and GET /notes/:slug zero-leak unauth + live auth + backlinks.
        let op_tok = extract_form_token(&op_page.body);
        let obs_tok = extract_form_token(&obs_page.body);
        let j_unauth = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=journals/2026_12_27.md",
            &[],
            "",
        );
        assert_strict_zero_js_csp(&j_unauth, "GET /journal unauth");
        assert!(!j_unauth.body.contains("Ship Wave 9"));

        let j_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=journals/2026_12_27.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&j_auth, "GET /journal auth");
        assert!(
            j_auth.body.contains("Ship Wave 9") && j_auth.body.contains("arch"),
            "{}",
            j_auth.body
        );

        let n_unauth = call_one_shot(&server, addr, "GET", "/notes/arch", &[], "");
        assert_strict_zero_js_csp(&n_unauth, "GET /notes/arch unauth");
        assert!(!n_unauth.body.contains("Architecture overview"));

        let n_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&n_auth, "GET /notes/arch auth");
        assert!(
            n_auth.body.contains("Architecture overview") && n_auth.body.contains("2026_12_27"),
            "{}",
            n_auth.body
        );

        // 7. Verify POST /api/v1/outliner/read and /reindex (Operator 200, Observer 403 on reindex).
        let read_resp = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/read",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({
                "vault_root": vault_root,
                "rel_path": "journals/2026_12_27.md",
            })
            .to_string(),
        );
        assert_eq!(read_resp.status, 200, "{}", read_resp.body);
        let read_json: Value =
            serde_json::from_str(&read_resp.body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_json["exists"], true);
        assert_eq!(read_json["secret_blocked"], false);
        let blake_arr = read_json["blake3"].clone();
        let blake_hex = read_json["blake3_hex"].as_str().unwrap_or("").to_owned();
        let orig_len = read_json["bytes_len"].as_u64().unwrap_or(0);

        let reindex_body = json!({
            "vault_root": vault_root,
            "rel_path": "journals/2026_12_27.md",
            "expected_blake3": blake_arr,
        })
        .to_string();
        let obs_reindex = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/reindex",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            &reindex_body,
        );
        assert_eq!(obs_reindex.status, 403);
        let op_reindex = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/reindex",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &reindex_body,
        );
        assert_eq!(op_reindex.status, 200, "{}", op_reindex.body);

        // 8. Verify GET /outliner form + POST /outliner/save (Observer 403, Operator 200 persists to disk).
        let ed_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner?path=journals/2026_12_27.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(ed_auth.status, 200);
        assert!(ed_auth.body.contains("action=\"/outliner/save\""));
        assert!(ed_auth.body.contains(&blake_hex));

        let updated_md = "- TODO Ship Wave 15 #card\n  - See [[arch]]\n";
        let obs_save = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/save",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path={}&expected_blake3={blake_hex}&expected_len={orig_len}&markdown={}",
                percent_encode(&obs_tok),
                percent_encode("journals/2026_12_27.md"),
                percent_encode(updated_md),
            ),
        );
        assert_eq!(obs_save.status, 403);
        let op_save = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/save",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path={}&expected_blake3={blake_hex}&expected_len={orig_len}&markdown={}",
                percent_encode(&op_tok),
                percent_encode("journals/2026_12_27.md"),
                percent_encode(updated_md),
            ),
        );
        assert_eq!(op_save.status, 200, "{}", op_save.body);
        assert!(op_save.body.contains("Saved journals/2026_12_27.md"));
        let disk_after = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read disk: {e}"));
        assert!(disk_after.contains("Ship Wave 15"), "disk={disk_after:?}");

        // 9. Verify POST /outliner/srs/review (Observer 403, Operator 200).
        let srs_due = call_one_shot(
            &server,
            addr,
            "POST",
            "/api/v1/outliner/srs/due",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &json!({
                "vault_root": vault_root,
                "now_epoch_s": 4_102_444_800i64,
                "limit": 10,
            })
            .to_string(),
        );
        assert_eq!(srs_due.status, 200, "{}", srs_due.body);
        let srs_json: Value = serde_json::from_str(&srs_due.body).unwrap_or_else(|e| panic!("{e}"));
        let block_id = srs_json["cards"][0]["block_id"].as_i64().unwrap_or(0);
        assert!(block_id > 0, "{}", srs_due.body);
        let obs_srs = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/srs/review",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&block_id={block_id}&rating=Good",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_srs.status, 403);
        let op_srs = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/srs/review",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&block_id={block_id}&rating=Good",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(op_srs.status, 200, "{}", op_srs.body);
        assert!(op_srs.body.contains("Reviewed"));

        // 10. Verify POST /outliner/journal/append (Observer 403, Operator 200 persists to disk).
        let obs_japp = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/journal/append",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path={}&text=Blocked",
                percent_encode(&obs_tok),
                percent_encode("journals/2026_12_27.md"),
            ),
        );
        assert_eq!(obs_japp.status, 403);
        let op_japp = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/journal/append",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path={}&text={}",
                percent_encode(&op_tok),
                percent_encode("journals/2026_12_27.md"),
                percent_encode("Wave16 SSR append"),
            ),
        );
        assert_strict_zero_js_csp(&op_japp, "POST /outliner/journal/append");
        assert!(op_japp.body.contains("Wave16 SSR append"));
        let disk_j = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read disk: {e}"));
        assert!(disk_j.contains("- Wave16 SSR append"), "disk={disk_j:?}");

        // 11. Verify POST /outliner/whiteboard/add & remove (Observer 403, Operator 200 CAS).
        let wb_get = call_one_shot(
            &server,
            addr,
            "GET",
            "/whiteboard?slug=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&wb_get, "GET /whiteboard interactive");
        assert!(wb_get.body.contains("action=\"/outliner/whiteboard/add\""));
        let wb_hash_marker = "name=\"expected_blake3\" value=\"";
        let wb_h_start = wb_get
            .body
            .find(wb_hash_marker)
            .map(|i| i + wb_hash_marker.len())
            .unwrap_or_else(|| panic!("missing wb expected_blake3"));
        let wb_h_end = wb_get.body[wb_h_start..]
            .find('"')
            .map(|i| wb_h_start + i)
            .unwrap_or(wb_h_start);
        let wb_hex = wb_get.body[wb_h_start..wb_h_end].to_owned();

        let obs_wb_add = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/whiteboard/add",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&slug=arch&expected_blake3={wb_hex}&kind=rect&label=No",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_wb_add.status, 403);
        let op_wb_add = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/whiteboard/add",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&slug=arch&expected_blake3={wb_hex}&kind=rect&label=Wave16Box",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_wb_add, "POST /outliner/whiteboard/add");
        assert!(op_wb_add.body.contains("Wave16Box"));

        let wb_h2_start = op_wb_add
            .body
            .find(wb_hash_marker)
            .map(|i| i + wb_hash_marker.len())
            .unwrap_or(0);
        let wb_h2_end = op_wb_add.body[wb_h2_start..]
            .find('"')
            .map(|i| wb_h2_start + i)
            .unwrap_or(wb_h2_start);
        let wb_hex2 = op_wb_add.body[wb_h2_start..wb_h2_end].to_owned();
        let op_wb_rm = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/whiteboard/remove",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&slug=arch&expected_blake3={wb_hex2}&shape_id=s2",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_wb_rm, "POST /outliner/whiteboard/remove");
        assert!(!op_wb_rm.body.contains("Wave16Box"));

        // 12. Verify POST /outliner/pdf/add & remove (Observer 403, Operator 200 CAS).
        let pdf_get = call_one_shot(
            &server,
            addr,
            "GET",
            "/pdf?stem=paper",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&pdf_get, "GET /pdf interactive");
        assert!(pdf_get.body.contains("action=\"/outliner/pdf/add\""));
        let p_h_start = pdf_get
            .body
            .find(wb_hash_marker)
            .map(|i| i + wb_hash_marker.len())
            .unwrap_or_else(|| panic!("missing pdf expected_blake3"));
        let p_h_end = pdf_get.body[p_h_start..]
            .find('"')
            .map(|i| p_h_start + i)
            .unwrap_or(p_h_start);
        let pdf_hex = pdf_get.body[p_h_start..p_h_end].to_owned();

        let obs_pdf_add = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/pdf/add",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&stem=paper&expected_blake3={pdf_hex}&page=2&kind=sticky_note&note=No",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_pdf_add.status, 403);
        let op_pdf_add = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/pdf/add",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&stem=paper&expected_blake3={pdf_hex}&page=2&kind=sticky_note&note=Wave16Annot",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_pdf_add, "POST /outliner/pdf/add");
        assert!(op_pdf_add.body.contains("Wave16Annot"));

        let p_h2_start = op_pdf_add
            .body
            .find(wb_hash_marker)
            .map(|i| i + wb_hash_marker.len())
            .unwrap_or(0);
        let p_h2_end = op_pdf_add.body[p_h2_start..]
            .find('"')
            .map(|i| p_h2_start + i)
            .unwrap_or(p_h2_start);
        let pdf_hex2 = op_pdf_add.body[p_h2_start..p_h2_end].to_owned();
        let op_pdf_rm = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/pdf/remove",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&stem=paper&expected_blake3={pdf_hex2}&annot_id=a2",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_pdf_rm, "POST /outliner/pdf/remove");
        assert!(!op_pdf_rm.body.contains("Wave16Annot"));

        // 13. Wave 17: dated GET /journal default nav, /notes filter + Favorites, interactive /notes/:slug, /agenda form, /graph links.
        fs::write(
            vault.0.join(".srx/logseq.toml"),
            "[outliner]\nfavorites = [\"arch\"]\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));

        let j_default = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&j_default, "GET /journal default dated");
        assert!(j_default.body.contains(">Prev</a>"));
        assert!(j_default.body.contains(">Today</a>"));
        assert!(j_default.body.contains(">Next</a>"));
        assert!(j_default.body.contains("Edit in Outliner"));

        let notes_filtered = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes?q=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&notes_filtered, "GET /notes?q=arch");
        assert!(notes_filtered.body.contains("Favorites"));
        assert!(notes_filtered.body.contains("href=\"/notes/arch\""));
        assert!(notes_filtered.body.contains("action=\"/notes\""));

        let note_detail = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&note_detail, "GET /notes/arch interactive");
        assert!(
            note_detail
                .body
                .contains("action=\"/outliner/journal/append\"")
        );
        assert!(note_detail.body.contains("Edit in Outliner"));

        let agenda_get = call_one_shot(
            &server,
            addr,
            "GET",
            "/agenda?q=%28task%20TODO%29",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&agenda_get, "GET /agenda form");
        assert!(agenda_get.body.contains("action=\"/agenda\""));

        let graph_get = call_one_shot(
            &server,
            addr,
            "GET",
            "/graph",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&graph_get, "GET /graph clickable nodes");
        assert!(graph_get.body.contains("<svg "));
        assert!(graph_get.body.contains("href=\"/notes/arch\""));

        // 14. Wave 18: rich 0 B JS block rendering & Operator-only POST /outliner/task/toggle.
        let j_rich = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=journals/2026_12_27.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&j_rich, "GET /journal rich blocks");
        assert!(j_rich.body.contains("outliner-blocks"));
        assert!(j_rich.body.contains("href=\"/notes/arch\""));
        assert!(j_rich.body.contains("href=\"/agenda?q=%28tag%20card%29\""));
        assert!(j_rich.body.contains("action=\"/outliner/task/toggle\""));
        let jh_start = j_rich
            .body
            .find(wb_hash_marker)
            .map(|i| i + wb_hash_marker.len())
            .unwrap_or_else(|| panic!("missing task toggle expected_blake3"));
        let jh_end = j_rich.body[jh_start..]
            .find('"')
            .map(|i| jh_start + i)
            .unwrap_or(jh_start);
        let j_hex = j_rich.body[jh_start..jh_end].to_owned();

        let obs_toggle = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/task/toggle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={j_hex}&block_idx=0",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_toggle.status, 403);

        let op_toggle = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/task/toggle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={j_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_toggle, "POST /outliner/task/toggle");
        assert!(op_toggle.body.contains("Toggled task on block #0."));
        let toggled_disk = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read toggled journal: {e}"));
        assert!(
            toggled_disk.contains("DOING Ship Wave 15")
                || toggled_disk.contains("NOW Ship Wave 15"),
            "toggled_disk={toggled_disk:?}"
        );

        // 15. Wave 19: template selector dropdown & Operator-only POST /outliner/template/apply.
        fs::write(
            vault.0.join("pages/templates.md"),
            "- Standup\n  template:: standup\n  template-including-parent:: false\n  - Focus <% today %>\n  - Blockers\n",
        )
        .unwrap_or_else(|e| panic!("write templates.md: {e}"));
        let j_tpl = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=journals/2026_12_27.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&j_tpl, "GET /journal with template selector");
        assert!(j_tpl.body.contains("action=\"/outliner/template/apply\""));
        assert!(
            j_tpl
                .body
                .contains("<option value=\"standup\">standup</option>")
        );
        let tpl_form_pos = j_tpl
            .body
            .find("action=\"/outliner/template/apply\"")
            .unwrap_or(0);
        let tpl_slice = &j_tpl.body[tpl_form_pos..];
        let th_start = tpl_slice
            .find(wb_hash_marker)
            .map(|i| i + wb_hash_marker.len())
            .unwrap_or_else(|| panic!("missing template expected_blake3"));
        let th_end = tpl_slice[th_start..]
            .find('"')
            .map(|i| th_start + i)
            .unwrap_or(th_start);
        let tpl_hex = tpl_slice[th_start..th_end].to_owned();

        let obs_tpl = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/template/apply",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={tpl_hex}&template=standup",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_tpl.status, 403);

        let op_tpl = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/template/apply",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={tpl_hex}&template=standup",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_tpl, "POST /outliner/template/apply");
        assert!(op_tpl.body.contains("Inserted template"));
        let after_tpl_disk = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read after template apply: {e}"));
        assert!(
            after_tpl_disk.contains("Focus [["),
            "after_tpl_disk={after_tpl_disk:?}"
        );
        assert!(
            after_tpl_disk.contains("Blockers"),
            "after_tpl_disk={after_tpl_disk:?}"
        );

        {
            // Namespace notes open from their catalog link for both flat and nested layouts.
            let get = |p: &str| {
                call_one_shot(
                    &server,
                    addr,
                    "GET",
                    p,
                    &[("Authorization", &op_bearer)],
                    "",
                )
            };
            let cat = get("/notes");
            assert_eq!(cat.status, 200);
            let flat = get(&format!("/notes/{}", notes_href(&cat.body, "flat")));
            assert!(
                flat.status == 200 && flat.body.contains("Flat body"),
                "flat {}: {}",
                flat.status,
                flat.body
            );
            let nested = get(&format!("/notes/{}", notes_href(&cat.body, "nested")));
            assert!(
                nested.status == 200 && nested.body.contains("Nested body"),
                "nested {}: {}",
                nested.status,
                nested.body
            );
            // An append writes the real nested file and makes no flat twin.
            let append = call_one_shot(
                &server,
                addr,
                "POST",
                "/outliner/journal/append",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                &format!(
                    "session_token={}&rel_path={}&text=Zeta",
                    percent_encode(&form_value(&nested.body, "session_token")),
                    percent_encode(&form_value(&nested.body, "rel_path"))
                ),
            );
            assert_eq!(append.status, 200, "{}", append.body);
            let nd = fs::read_to_string(vault.0.join("pages/beta/nested.md"))
                .unwrap_or_else(|e| panic!("read nested: {e}"));
            assert!(
                nd.contains("Zeta") && nd.contains("Nested body"),
                "append missed nested: {nd:?}"
            );
            assert!(
                !vault.0.join("pages/beta___nested.md").exists(),
                "append made a flat twin"
            );
            // A missing note and an oversize note return an error, never a blank page.
            for (path, message) in [
                ("/notes/zzz/yyy", "Note not found."),
                ("/notes/over/size", "Note exceeds 600 KiB"),
            ] {
                let resp = get(path);
                assert_eq!(resp.status, 400, "{path}: {}", resp.body);
                assert!(resp.body.contains(message), "{path}: {}", resp.body);
            }
            // A new note without a slash still opens as a blank page.
            let new_note = get("/notes/brand_new");
            assert_eq!(new_note.status, 200, "{}", new_note.body);
            assert_eq!(form_value(&new_note.body, "rel_path"), "pages/brand_new.md");
            // A space or a special character in a note name opens from its catalog link.
            for (want, text) in [
                ("my%20note", "SPACED"),
                ("caf%C3%A9", "CAFE"),
                ("100%25", "PERCENT"),
            ] {
                let r = get(&format!("/notes/{}", notes_href(&cat.body, want)));
                assert!(
                    r.status == 200 && r.body.contains(text),
                    "{want}: {}",
                    r.body
                );
            }
            // A namespace name with a space opens, flat or nested; `%2F` acts as a real slash,
            // so the encoded and the plain form open the same note.
            for (p, m) in [
                ("/notes/my%20project/design", "FLATNS"),
                ("/notes/my%20project/plan", "NESTEDNS"),
                ("/notes/a%2Fb", "ABNS"),
                ("/notes/a/b", "ABNS"),
            ] {
                assert!(get(p).body.contains(m), "{p}");
            }
            // A new note with a space opens a blank page for the decoded name.
            assert_eq!(
                form_value(&get("/notes/brand%20new").body, "rel_path"),
                "pages/brand new.md"
            );
            // The stray double-encoded twin stays separate; the fix merges neither note.
            let real = get("/notes/my%20note");
            assert!(real.body.contains("SPACED") && !real.body.contains("STRAY"));
            let stray = get("/notes/my%2520note");
            assert!(stray.body.contains("STRAY") && !stray.body.contains("SPACED"));
            // An append writes the real file and adds no new file to pages/.
            let before = page_files(&vault.0);
            let ap = call_one_shot(
                &server,
                addr,
                "POST",
                "/outliner/journal/append",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                &format!(
                    "session_token={}&rel_path={}&text=ADDED",
                    percent_encode(&form_value(&real.body, "session_token")),
                    percent_encode(&form_value(&real.body, "rel_path"))
                ),
            );
            assert_eq!(ap.status, 200, "{}", ap.body);
            let md = fs::read_to_string(vault.0.join("pages/my note.md")).unwrap_or_default();
            assert!(
                md.contains("ADDED") && page_files(&vault.0) == before,
                "append: {md:?}"
            );
            // The decoded name is HTML-escaped, signed in and signed out.
            let xss = "/notes/%22%3E%3Cimg%20src=x%3E";
            for resp in [get(xss), call_one_shot(&server, addr, "GET", xss, &[], "")] {
                assert!(!resp.body.contains("\"><img"), "unescaped: {}", resp.body);
                assert!(resp.body.contains("&quot;&gt;&lt;img"), "not escaped");
            }
            // Traversal, an empty segment, a separator, control, bidi, and bad escapes give 400;
            // a raw percent such as /notes/100% now gives 400 where it opened a note before.
            for p in [
                "/notes/a/%2e%2e",
                "/notes/%2F..",
                "/notes/a%2F%2Fb",
                "/notes/a%5Cb",
                "/notes/%00",
                "/notes/%E2%80%AE",
                "/notes/%",
                "/notes/%zz",
                "/notes/%FF",
                "/notes/100%",
            ] {
                assert_eq!(get(p).status, 400, "{p} must be rejected");
            }
        }

        // Wave 21: default_home link on GET /notes and Operator-only POST /outliner/favorite/toggle.
        fs::write(
            vault.0.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"arch\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));
        let notes_home = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&notes_home, "GET /notes with default_home");
        assert!(
            notes_home.body.contains("href=\"/notes/arch\""),
            "notes_home={}",
            notes_home.body
        );

        let obs_fav = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/favorite/toggle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&slug=arch&rel_path=pages/arch.md",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_fav.status, 403);

        let op_fav_add = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/favorite/toggle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&slug=arch&rel_path=pages/arch.md",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_fav_add, "POST /outliner/favorite/toggle add");
        assert!(
            op_fav_add.body.contains("Added &#x27;arch&#x27;")
                || op_fav_add.body.contains("Added 'arch'")
        );
        let toml_after_add = fs::read_to_string(vault.0.join(".srx/logseq.toml"))
            .unwrap_or_else(|e| panic!("read logseq.toml: {e}"));
        assert!(
            toml_after_add.contains("favorites = [\"arch\"]"),
            "{toml_after_add}"
        );

        let op_fav_rem = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/favorite/toggle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&slug=arch&rel_path=pages/arch.md",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_fav_rem, "POST /outliner/favorite/toggle remove");
        assert!(op_fav_rem.body.contains("Removed"));

        // Wave 22: Operator-only 0 B JS POST /outliner/block/delete removes "Blockers" from disk.
        let j_del = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=journals/2026_12_27.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&j_del, "GET /journal before block delete");
        assert!(j_del.body.contains("action=\"/outliner/block/delete\""));
        let disk_before_del = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read before delete: {e}"));
        let del_hash = srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(
            &disk_before_del,
        ));
        let mut del_hex = String::with_capacity(64);
        for b in del_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut del_hex, "{b:02x}");
        }
        let tree_before =
            srx_editor::outliner::parse_outliner("journals/2026_12_27.md", true, &disk_before_del);
        let blockers_idx = tree_before
            .blocks
            .iter()
            .position(|b| {
                let s = b.content_range.start.0 as usize;
                let e = (b.content_range.end.0 as usize).min(disk_before_del.len());
                disk_before_del
                    .get(s..e)
                    .is_some_and(|t| t.contains("Blockers"))
            })
            .unwrap_or_else(|| panic!("expected Blockers block: {disk_before_del:?}"));

        let obs_del = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/delete",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={del_hex}&block_idx={blockers_idx}",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_del.status, 403);

        let op_del = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/delete",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={del_hex}&block_idx={blockers_idx}",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_del, "POST /outliner/block/delete");
        assert!(op_del.body.contains("Deleted block"));
        let disk_after_del = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read after delete: {e}"));
        assert!(
            !disk_after_del.contains("Blockers"),
            "disk_after_del={disk_after_del:?}"
        );

        // Wave 23: Operator-only 0 B JS POST /outliner/priority/cycle adds [#A] to block 0.
        let prio_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&disk_after_del));
        let mut prio_hex = String::with_capacity(64);
        for b in prio_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut prio_hex, "{b:02x}");
        }
        let obs_prio = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/priority/cycle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={prio_hex}&block_idx=0",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_prio.status, 403);

        let op_prio = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/priority/cycle",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={prio_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_prio, "POST /outliner/priority/cycle");
        assert!(op_prio.body.contains("Cycled priority"));
        let disk_after_prio = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read after priority cycle: {e}"));
        assert!(
            disk_after_prio.contains("[#A]"),
            "disk_after_prio={disk_after_prio:?}"
        );

        // Wave 24: Operator-only 0 B JS POST /outliner/block/indent and /outdent round-trip.
        let ind_hash = srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(
            &disk_after_prio,
        ));
        let mut ind_hex = String::with_capacity(64);
        for b in ind_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut ind_hex, "{b:02x}");
        }
        let obs_ind = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/indent",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={ind_hex}&block_idx=1",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_ind.status, 403);

        let op_ind = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/indent",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={ind_hex}&block_idx=1",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_ind, "POST /outliner/block/indent");
        assert!(op_ind.body.contains("Indented block"));
        let disk_after_ind = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read after indent: {e}"));
        let out_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&disk_after_ind));
        let mut out_hex = String::with_capacity(64);
        for b in out_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut out_hex, "{b:02x}");
        }
        let op_out = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/outdent",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=journals/2026_12_27.md&expected_blake3={out_hex}&block_idx=1",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_out, "POST /outliner/block/outdent");
        assert!(op_out.body.contains("Outdented block"));
        let disk_after_out = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read after outdent: {e}"));
        assert_eq!(disk_after_out, disk_after_prio);

        // Wave 25: Operator-only 0 B JS POST /outliner/block/move up/down + labeled external link.
        let move_initial = "- First\n- Second\n";
        fs::write(vault.0.join("pages/move_e2e.md"), move_initial)
            .unwrap_or_else(|e| panic!("write move_e2e: {e}"));
        let mv_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(move_initial));
        let mut mv_hex = String::with_capacity(64);
        for b in mv_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut mv_hex, "{b:02x}");
        }
        let obs_mv = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/move",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/move_e2e.md&expected_blake3={mv_hex}&block_idx=1&direction=up",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_mv.status, 403);

        let bad_dir = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/move",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/move_e2e.md&expected_blake3={mv_hex}&block_idx=1&direction=sideways",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(bad_dir.status, 400);

        let op_mv_noop = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/move",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/move_e2e.md&expected_blake3={mv_hex}&block_idx=0&direction=up",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_mv_noop, "POST /outliner/block/move top noop");
        assert!(op_mv_noop.body.contains("Block cannot move further."));
        let disk_after_noop = fs::read_to_string(vault.0.join("pages/move_e2e.md"))
            .unwrap_or_else(|e| panic!("read after move noop: {e}"));
        assert_eq!(disk_after_noop, move_initial);

        let op_mv_up = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/move",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/move_e2e.md&expected_blake3={mv_hex}&block_idx=1&direction=up",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_mv_up, "POST /outliner/block/move up");
        assert!(op_mv_up.body.contains("Moved block up."));
        let disk_after_up = fs::read_to_string(vault.0.join("pages/move_e2e.md"))
            .unwrap_or_else(|e| panic!("read after move up: {e}"));
        assert_eq!(disk_after_up, "- Second\n- First\n");

        let dn_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&disk_after_up));
        let mut dn_hex = String::with_capacity(64);
        for b in dn_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut dn_hex, "{b:02x}");
        }
        let op_mv_dn = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/move",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/move_e2e.md&expected_blake3={dn_hex}&block_idx=0&direction=down",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_mv_dn, "POST /outliner/block/move down");
        assert!(op_mv_dn.body.contains("Moved block down."));
        let disk_after_dn = fs::read_to_string(vault.0.join("pages/move_e2e.md"))
            .unwrap_or_else(|e| panic!("read after move down: {e}"));
        assert_eq!(disk_after_dn, move_initial);

        fs::write(
            vault.0.join("pages/extlinks.md"),
            "- See [Sharbh Docs](https://sharbh.dev) and [bad](javascript:alert(1))\n",
        )
        .unwrap_or_else(|e| panic!("write extlinks: {e}"));
        let ext_res = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=pages/extlinks.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&ext_res, "GET /journal?path=pages/extlinks.md");
        assert!(ext_res.body.contains(
            "<a href=\"https://sharbh.dev\" rel=\"noreferrer noopener\">Sharbh Docs</a>"
        ));
        assert!(!ext_res.body.contains("href=\"javascript:"));

        // Wave 26: Operator-only 0 B JS POST /outliner/block/collapse round-trip.
        let fold_initial = "- Parent\n  - Hidden child\n";
        fs::write(vault.0.join("pages/collapse_e2e.md"), fold_initial)
            .unwrap_or_else(|e| panic!("write collapse_e2e: {e}"));
        let f_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(fold_initial));
        let mut f_hex = String::with_capacity(64);
        for b in f_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut f_hex, "{b:02x}");
        }
        let obs_fold = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/collapse",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/collapse_e2e.md&expected_blake3={f_hex}&block_idx=0",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_fold.status, 403);

        let op_fold = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/collapse",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/collapse_e2e.md&expected_blake3={f_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_fold, "POST /outliner/block/collapse fold");
        assert!(op_fold.body.contains("Collapsed block."));
        assert!(op_fold.body.contains("data-collapsed=\"true\""));
        assert!(op_fold.body.contains("(+1 hidden)"));
        let disk_folded = fs::read_to_string(vault.0.join("pages/collapse_e2e.md"))
            .unwrap_or_else(|e| panic!("read after fold: {e}"));
        assert!(disk_folded.contains("collapsed:: true"));

        let uf_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&disk_folded));
        let mut uf_hex = String::with_capacity(64);
        for b in uf_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut uf_hex, "{b:02x}");
        }
        let op_unfold = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/collapse",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/collapse_e2e.md&expected_blake3={uf_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_unfold, "POST /outliner/block/collapse unfold");
        assert!(op_unfold.body.contains("Expanded block."));
        let disk_unfolded = fs::read_to_string(vault.0.join("pages/collapse_e2e.md"))
            .unwrap_or_else(|e| panic!("read after unfold: {e}"));
        assert_eq!(disk_unfolded, fold_initial);

        // Wave 27: Operator-only 0 B JS POST /outliner/block/edit preserves continuation properties.
        let edit_initial = "- Old text\n  id:: keep-me\n";
        fs::write(vault.0.join("pages/edit_e2e.md"), edit_initial)
            .unwrap_or_else(|e| panic!("write edit_e2e: {e}"));
        let e_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(edit_initial));
        let mut e_hex = String::with_capacity(64);
        for b in e_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut e_hex, "{b:02x}");
        }
        let obs_edit = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/edit",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/edit_e2e.md&expected_blake3={e_hex}&block_idx=0&body=Nope",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_edit.status, 403);

        let bad_ml = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/edit",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/edit_e2e.md&expected_blake3={e_hex}&block_idx=0&body=Line1%0ALine2",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(bad_ml.status, 400);

        let bad_sec = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/edit",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/edit_e2e.md&expected_blake3={e_hex}&block_idx=0&body=sk-ant-api03-1234567890abcdef1234567890abcdef",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(bad_sec.status, 403);

        let op_edit = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/edit",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/edit_e2e.md&expected_blake3={e_hex}&block_idx=0&body=Updated%20text",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_edit, "POST /outliner/block/edit");
        assert!(op_edit.body.contains("Saved block edit."));
        let disk_edited = fs::read_to_string(vault.0.join("pages/edit_e2e.md"))
            .unwrap_or_else(|e| panic!("read after edit: {e}"));
        assert_eq!(disk_edited, "- Updated text\n  id:: keep-me\n");

        // Wave 27: Operator-only 0 B JS POST /outliner/mention/link converts unlinked mention to [[arch]].
        fs::write(
            vault.0.join("pages/mention_src.md"),
            "- Discuss arch roadmap\n",
        )
        .unwrap_or_else(|e| panic!("write mention_src: {e}"));
        let obs_link = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/mention/link",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&src_rel_path=pages/mention_src.md&block_idx=0&target=arch&return_path=pages/arch.md",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_link.status, 403);

        let op_link = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/mention/link",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&src_rel_path=pages/mention_src.md&block_idx=0&target=arch&return_path=pages/arch.md",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_link, "POST /outliner/mention/link");
        assert!(
            op_link
                .body
                .contains("Linked mention in pages/mention_src.md.")
        );
        assert!(op_link.body.contains("[linked]"));
        let disk_linked = fs::read_to_string(vault.0.join("pages/mention_src.md"))
            .unwrap_or_else(|e| panic!("read after mention link: {e}"));
        assert_eq!(disk_linked, "- Discuss [[arch]] roadmap\n");

        // Wave 28: Operator-only 0 B JS POST /outliner/page/create creates namespaced page safely.
        let obs_create = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&title=Project/Spec",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_create.status, 403);

        let bad_trav = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!("session_token={}&title=../escape", percent_encode(&op_tok)),
        );
        assert_eq!(bad_trav.status, 400);

        let bad_sec_title = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&title=sk-ant-api03-1234567890abcdef1234567890abcdef",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(bad_sec_title.status, 403);

        let op_create = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&title=Project/Spec",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_create, "POST /outliner/page/create");
        assert!(op_create.body.contains("Created pages/project___spec.md."));
        let disk_created = fs::read_to_string(vault.0.join("pages/project___spec.md"))
            .unwrap_or_else(|e| panic!("read created page: {e}"));
        assert_eq!(disk_created, "title:: Project/Spec\n- \n");

        let op_reopen = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&title=Project/Spec",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_reopen, "POST /outliner/page/create reopen");
        assert!(
            op_reopen
                .body
                .contains("Opened existing page pages/project___spec.md.")
        );

        // A page whose first line is non-ASCII must rename without panicking the route.
        let uni_src = "# 2026年の計画\n- Body\n";
        fs::write(vault.0.join("pages/uni_src.md"), uni_src)
            .unwrap_or_else(|e| panic!("write uni_src: {e}"));
        let uni_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(uni_src));
        let mut uni_hex = String::with_capacity(64);
        for b in uni_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut uni_hex, "{b:02x}");
        }
        let uni_ren = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/rename",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/uni_src.md&expected_blake3={uni_hex}&new_title=Uni+Dst",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(
            uni_ren.status, 200,
            "non-ASCII rename status: {}",
            uni_ren.body
        );
        assert!(!vault.0.join("pages/uni_src.md").exists());
        assert_eq!(
            fs::read_to_string(vault.0.join("pages/uni dst.md")).unwrap_or_default(),
            uni_src
        );

        // Wave 29: Operator-only 0 B JS POST /outliner/block/uuid and /outliner/block/clock.
        let clk_init = "- TODO Benchmark parser\n";
        fs::write(vault.0.join("pages/clock_e2e.md"), clk_init)
            .unwrap_or_else(|e| panic!("write clock_e2e: {e}"));
        let c0_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(clk_init));
        let mut c0_hex = String::with_capacity(64);
        for b in c0_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut c0_hex, "{b:02x}");
        }
        let obs_u = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/uuid",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/clock_e2e.md&expected_blake3={c0_hex}&block_idx=0",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_u.status, 403);
        let obs_c = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/clock",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/clock_e2e.md&expected_blake3={c0_hex}&block_idx=0",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_c.status, 403);

        let op_u1 = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/uuid",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/clock_e2e.md&expected_blake3={c0_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_u1, "POST /outliner/block/uuid first");
        assert!(op_u1.body.contains("Block ref: (("));
        let disk_u1 = fs::read_to_string(vault.0.join("pages/clock_e2e.md"))
            .unwrap_or_else(|e| panic!("read u1: {e}"));
        assert_eq!(disk_u1.matches("id:: ").count(), 1);

        let u1_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&disk_u1));
        let mut u1_hex = String::with_capacity(64);
        for b in u1_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut u1_hex, "{b:02x}");
        }
        let op_u2 = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/uuid",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/clock_e2e.md&expected_blake3={u1_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_u2, "POST /outliner/block/uuid second");
        let disk_u2 = fs::read_to_string(vault.0.join("pages/clock_e2e.md"))
            .unwrap_or_else(|e| panic!("read u2: {e}"));
        assert_eq!(disk_u2, disk_u1);

        let op_clk_start = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/clock",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/clock_e2e.md&expected_blake3={u1_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_clk_start, "POST /outliner/block/clock start");
        assert!(op_clk_start.body.contains("Started clock."));
        assert!(op_clk_start.body.contains("⏱ running"));
        let disk_clk1 = fs::read_to_string(vault.0.join("pages/clock_e2e.md"))
            .unwrap_or_else(|e| panic!("read clk1: {e}"));
        assert!(disk_clk1.contains(":LOGBOOK:"));
        assert!(disk_clk1.contains("CLOCK: ["));

        let clk1_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(&disk_clk1));
        let mut clk1_hex = String::with_capacity(64);
        for b in clk1_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut clk1_hex, "{b:02x}");
        }
        let op_clk_stop = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/clock",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/clock_e2e.md&expected_blake3={clk1_hex}&block_idx=0",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_clk_stop, "POST /outliner/block/clock stop");
        assert!(op_clk_stop.body.contains("Stopped clock."));
        let disk_clk2 = fs::read_to_string(vault.0.join("pages/clock_e2e.md"))
            .unwrap_or_else(|e| panic!("read clk2: {e}"));
        assert!(disk_clk2.contains("--["));
        assert!(disk_clk2.contains("=> "));

        // Wave 30: Operator-only 0 B JS POST /outliner/page/rename with backlink refactor.
        let ren_src = "title:: Rename Src\n- Body\n";
        let ren_ref = "- Points to [[Rename Src]] and `[[Rename Src]]`\n";
        fs::write(vault.0.join("pages/rename_src.md"), ren_src)
            .unwrap_or_else(|e| panic!("write rename_src: {e}"));
        fs::write(vault.0.join("pages/rename_ref.md"), ren_ref)
            .unwrap_or_else(|e| panic!("write rename_ref: {e}"));
        fs::write(vault.0.join("pages/rename existing.md"), "- Keep me\n")
            .unwrap_or_else(|e| panic!("write rename existing: {e}"));
        let rs_hash =
            srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(ren_src));
        let mut rs_hex = String::with_capacity(64);
        for b in rs_hash {
            use std::fmt::Write as _;
            let _ = write!(&mut rs_hex, "{b:02x}");
        }
        let obs_ren = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/rename",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/rename_src.md&expected_blake3={rs_hex}&new_title=Rename+Dst",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_ren.status, 403);

        let col_ren = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/rename",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/rename_src.md&expected_blake3={rs_hex}&new_title=Rename+Existing",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(col_ren.status, 409);
        assert!(col_ren.body.contains("already exists"));
        assert!(vault.0.join("pages/rename_src.md").exists());

        let ok_ren = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/rename",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/rename_src.md&expected_blake3={rs_hex}&new_title=Rename+Dst",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&ok_ren, "POST /outliner/page/rename");
        assert!(ok_ren.body.contains("pages/rename dst.md"));
        assert!(!vault.0.join("pages/rename_src.md").exists());
        assert_eq!(
            fs::read_to_string(vault.0.join("pages/rename dst.md")).unwrap_or_default(),
            "title:: Rename Dst\n- Body\n"
        );
        assert_eq!(
            fs::read_to_string(vault.0.join("pages/rename_ref.md")).unwrap_or_default(),
            "- Points to [[Rename Dst]] and `[[Rename Src]]`\n"
        );

        // Wave 31: Operator-only 0 B JS planning dates, block properties, and callouts.
        let plan_init = "- TODO Release checklist\n- #+BEGIN_TIP\n  Use pure Rust\n  #+END_TIP\n";
        fs::write(vault.0.join("pages/plan_e2e.md"), plan_init)
            .unwrap_or_else(|e| panic!("write plan_e2e: {e}"));
        let hex_of = |s: &str| {
            let h = srx_editor::compute_streamed_blake3(&srx_editor::RopeBuffer::from_str(s));
            let mut out = String::with_capacity(64);
            for b in h {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        };
        let p0_hex = hex_of(plan_init);
        let obs_plan = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/plan",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p0_hex}&block_idx=0&kind=scheduled&date=2026-12-30&repeater=%2B1w",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_plan.status, 403);
        let obs_prop = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p0_hex}&block_idx=0&key=owner&value=sarvex",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_prop.status, 403);

        let op_plan_set = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/plan",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p0_hex}&block_idx=0&kind=scheduled&date=2026-12-30&repeater=%2B1w",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_plan_set, "POST /outliner/block/plan set");
        assert!(op_plan_set.body.contains("callout-tip"));
        let disk_p1 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read p1: {e}"));
        assert!(disk_p1.contains("SCHEDULED: <2026-12-30 Wed +1w>"));

        let p1_hex = hex_of(&disk_p1);
        let op_plan_clr = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/plan",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p1_hex}&block_idx=0&kind=scheduled&date=&repeater=",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_plan_clr, "POST /outliner/block/plan clear");
        let disk_p2 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read p2: {e}"));
        assert!(!disk_p2.contains("SCHEDULED:"));

        let p2_hex = hex_of(&disk_p2);
        let op_prop_set = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p2_hex}&block_idx=0&key=owner&value=sarvex",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_prop_set, "POST /outliner/block/property set");
        let disk_p3 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read p3: {e}"));
        assert!(disk_p3.contains("owner:: sarvex"));

        let p3_hex = hex_of(&disk_p3);
        let op_prop_clr = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p3_hex}&block_idx=0&key=owner&value=",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_prop_clr, "POST /outliner/block/property clear");
        let disk_p4 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read p4: {e}"));
        assert!(!disk_p4.contains("owner::"));

        // Reject invalid planning kind, BiDi char in date, zero-width-split secret, and plain secret.
        let p4_hex = hex_of(&disk_p4);
        let bad_kind = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/plan",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p4_hex}&block_idx=0&kind=bogus&date=2026-12-30",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(bad_kind.status, 400);

        let bidi_date = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/plan",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p4_hex}&block_idx=0&kind=scheduled&date={}",
                percent_encode(&op_tok),
                percent_encode("2026-12-30\u{202e}")
            ),
        );
        assert_eq!(bidi_date.status, 400);

        let split_secret = format!(
            "{}{}\u{200b}{}",
            "ghp", "_", "1234567890abcdefghijklmnopqrstuvwxyz"
        );
        let bad_split = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p4_hex}&block_idx=0&key=tok&value={}",
                percent_encode(&op_tok),
                percent_encode(&split_secret)
            ),
        );
        assert_eq!(bad_split.status, 400);

        let plain_secret = format!("{}{}", "ghp_", "1234567890abcdefghijklmnopqrstuvwxyz");
        let bad_secret = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p4_hex}&block_idx=0&key=tok&value={}",
                percent_encode(&op_tok),
                percent_encode(&plain_secret)
            ),
        );
        assert_eq!(bad_secret.status, 403);

        let disk_after = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read after: {e}"));
        assert_eq!(disk_after, disk_p4);

        // Wave 33: page-level property upsert/delete & inline/display math rendering (0 B JS).
        let obs_page_prop = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p4_hex}&key=alias&value=mvp",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_page_prop.status, 403);

        let op_page_prop = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={p4_hex}&key=alias&value=mvp",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_page_prop, "POST /outliner/page/property set alias");
        assert!(op_page_prop.body.contains("<dt>alias</dt><dd>mvp"));
        let disk_pp1 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read pp1: {e}"));
        assert!(disk_pp1.starts_with("alias:: mvp\n"));

        let pp1_hex = hex_of(&disk_pp1);
        let op_page_tags = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={pp1_hex}&key=tags&value=rust,%20logseq",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_page_tags, "POST /outliner/page/property set tags");
        let disk_pp2 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read pp2: {e}"));
        assert!(disk_pp2.contains("tags:: rust, logseq\n"));

        let pp2_hex = hex_of(&disk_pp2);
        let op_page_del = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/plan_e2e.md&expected_blake3={pp2_hex}&key=alias&value=",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_page_del, "POST /outliner/page/property del alias");
        let disk_pp3 = fs::read_to_string(vault.0.join("pages/plan_e2e.md"))
            .unwrap_or_else(|e| panic!("read pp3: {e}"));
        assert!(!disk_pp3.contains("alias::"));

        let math_src = "- Inline $x^2$ and $$E=mc^2$$\n";
        fs::write(vault.0.join("pages/math_e2e.md"), math_src)
            .unwrap_or_else(|e| panic!("write math_e2e: {e}"));
        let math_hex = hex_of(math_src);
        let math_get = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/property",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/math_e2e.md&expected_blake3={math_hex}&key=title&value=Math",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&math_get, "POST /outliner/page/property math_e2e");
        assert!(
            math_get
                .body
                .contains("<code class=\"math-inline\">x^2</code>")
        );
        assert!(
            math_get
                .body
                .contains("<pre class=\"math-display\"><code>E=mc^2</code></pre>")
        );

        // Wave 32: 0 B JS Outliner Settings GET/POST enforcing Operator-only writes and preserving favorites.
        let _ = fs::create_dir_all(vault.0.join(".srx"));
        fs::write(
            vault.0.join(".srx/logseq.toml"),
            "[outliner]\nfavorites = [\"arch\"]\n",
        )
        .unwrap_or_else(|e| panic!("seed logseq.toml: {e}"));
        let obs_get_set = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/settings",
            &[("Authorization", &format!("Bearer {obs_tok}"))],
            "",
        );
        assert_strict_zero_js_csp(&obs_get_set, "GET /outliner/settings observer");
        assert!(!obs_get_set.body.contains("action=\"/outliner/settings\""));

        let op_get_set = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/settings",
            &[("Authorization", &format!("Bearer {op_tok}"))],
            "",
        );
        assert_strict_zero_js_csp(&op_get_set, "GET /outliner/settings operator");
        assert!(op_get_set.body.contains("action=\"/outliner/settings\""));

        let obs_post_set = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/settings",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&preferred_format=org&preferred_workflow=now&default_home=Dashboard&pages_directory=notes&journals_directory=daily",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_post_set.status, 403);

        let op_post_set = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/settings",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&preferred_format=org&preferred_workflow=now&default_home=Dashboard&pages_directory=notes&journals_directory=daily",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&op_post_set, "POST /outliner/settings operator");
        assert!(op_post_set.body.contains("Saved outliner settings."));
        let persisted = srx_web::outliner::read_web_vault_settings(&vault.0);
        assert_eq!(persisted.preferred_format, "org");
        assert!(persisted.preferred_workflow_later);
        assert_eq!(persisted.default_home.as_deref(), Some("Dashboard"));
        assert_eq!(persisted.pages_dir, "notes");
        assert_eq!(persisted.journals_dir, "daily");
        assert_eq!(persisted.favorites, vec!["arch".to_owned()]);

        // Wave 34: safe atomic page delete (0x0821) — 403 Observer, 400 mismatch, 200 delete + backlink count.
        let del_src = "title:: Delete E2E\n- Temp page\n";
        let del_hex = hex_of(del_src);
        fs::write(vault.0.join("pages/delete_e2e.md"), del_src)
            .unwrap_or_else(|e| panic!("write delete_e2e: {e}"));
        let del_ref_dir = vault.0.join(&persisted.pages_dir);
        fs::create_dir_all(&del_ref_dir).unwrap_or_else(|e| panic!("mkdir del_ref_dir: {e}"));
        fs::write(del_ref_dir.join("delete_ref.md"), "- Ref [[Delete E2E]]\n")
            .unwrap_or_else(|e| panic!("write delete_ref: {e}"));
        let obs_del = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/delete",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/delete_e2e.md&expected_blake3={del_hex}&confirm_title=Delete%20E2E",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_del.status, 403);
        let bad_del = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/delete",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/delete_e2e.md&expected_blake3={del_hex}&confirm_title=Wrong",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(bad_del.status, 400);
        assert!(vault.0.join("pages/delete_e2e.md").exists());
        let ok_del = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/page/delete",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/delete_e2e.md&expected_blake3={del_hex}&confirm_title=Delete%20E2E",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&ok_del, "POST /outliner/page/delete operator");
        assert!(ok_del.body.contains("Page Deleted"));
        assert!(ok_del.body.contains("<strong>1</strong>"));
        assert!(!vault.0.join("pages/delete_e2e.md").exists());

        // Wave 35: safe declarative macros, {{video}}, and {{renderer}} spans.
        let obs_macro = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/macros",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&name=badge&template=%5B%241%5D%20%242",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_macro.status, 403);
        let bad_macro = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/macros",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&name=xss&template={}",
                percent_encode(&op_tok),
                percent_encode("<script>alert(1)</script>")
            ),
        );
        assert_eq!(bad_macro.status, 400);
        let ok_macro = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/macros",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&name=badge&template={}",
                percent_encode(&op_tok),
                percent_encode("[$1] $2")
            ),
        );
        assert_strict_zero_js_csp(&ok_macro, "POST /outliner/macros operator");
        assert!(ok_macro.body.contains("Updated outliner macro."));
        assert!(ok_macro.body.contains("badge"));

        fs::write(
            vault.0.join("pages/macro_e2e.md"),
            "- {{badge MVP, Ready}} {{video https://example.com/demo.mp4}} {{renderer :toc}}\n",
        )
        .unwrap_or_else(|e| panic!("write macro_e2e: {e}"));
        let macro_page = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=pages/macro_e2e.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&macro_page, "GET /journal?path=pages/macro_e2e.md");
        assert!(
            macro_page
                .body
                .contains("<span class=\"macro-expanded\">[MVP] Ready</span>")
        );
        assert!(macro_page.body.contains("class=\"video-link\""));
        assert!(macro_page.body.contains("class=\"renderer-badge\""));

        // Wave 36: safe inline vault raster assets and sandboxed /outliner/asset/* serving.
        let assets_dir = vault.0.join("assets");
        fs::create_dir_all(&assets_dir).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        fs::write(
            assets_dir.join("diagram.png"),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        )
        .unwrap_or_else(|e| panic!("write diagram.png: {e}"));
        fs::write(assets_dir.join("evil.svg"), b"<svg></svg>")
            .unwrap_or_else(|e| panic!("write evil.svg: {e}"));
        fs::write(
            vault.0.join("pages/asset_e2e.md"),
            "- ![Architecture](../assets/diagram.png) ![Bad](../assets/evil.svg) ![Remote](https://example.com/p.png)\n",
        )
        .unwrap_or_else(|e| panic!("write asset_e2e: {e}"));

        let unauth_asset =
            call_one_shot(&server, addr, "GET", "/outliner/asset/diagram.png", &[], "");
        assert_eq!(unauth_asset.status, 401);
        let ok_asset = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/asset/diagram.png",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(ok_asset.status, 200);
        let head_lower = ok_asset.head.to_ascii_lowercase();
        assert!(head_lower.contains("content-type: image/png"));
        assert!(head_lower.contains("x-content-type-options: nosniff"));
        assert!(head_lower.contains("content-security-policy: sandbox"));
        assert!(ok_asset.body.contains("PNG"));
        let svg_asset = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/asset/evil.svg",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(svg_asset.status, 400);
        let missing_asset = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/asset/missing.png",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(missing_asset.status, 404);
        let asset_page = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=pages/asset_e2e.md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&asset_page, "GET /journal?path=pages/asset_e2e.md");
        assert!(
            asset_page
                .body
                .contains("<img src=\"/outliner/asset/diagram.png\" alt=\"Architecture\"")
        );
        assert!(!asset_page.body.contains("src=\"/outliner/asset/evil.svg\""));
        assert!(
            !asset_page
                .body
                .contains("src=\"https://example.com/p.png\"")
        );

        // Wave 37: block subtree zoom breadcrumbs and child/sibling block insert.
        let zoom_src = "- Parent\n  - Child\n- Sibling\n";
        let zoom_hex = hex_of(zoom_src);
        fs::write(vault.0.join("pages/zoom_e2e.md"), zoom_src)
            .unwrap_or_else(|e| panic!("write zoom_e2e: {e}"));
        let obs_ins = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/insert",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/zoom_e2e.md&expected_blake3={zoom_hex}&block_idx=0&mode=child&body=Nope",
                percent_encode(&obs_tok)
            ),
        );
        assert_eq!(obs_ins.status, 403);
        let sec_ins = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/insert",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/zoom_e2e.md&expected_blake3={zoom_hex}&block_idx=0&mode=child&body=ghp_123456789012345678901234567890123456",
                percent_encode(&op_tok)
            ),
        );
        assert_eq!(sec_ins.status, 403);
        let ok_ins = call_one_shot(
            &server,
            addr,
            "POST",
            "/outliner/block/insert",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "session_token={}&rel_path=pages/zoom_e2e.md&expected_blake3={zoom_hex}&block_idx=0&mode=child&body=Added%20child",
                percent_encode(&op_tok)
            ),
        );
        assert_strict_zero_js_csp(&ok_ins, "POST /outliner/block/insert operator");
        let after_ins = fs::read_to_string(vault.0.join("pages/zoom_e2e.md"))
            .unwrap_or_else(|e| panic!("read zoom_e2e: {e}"));
        assert!(after_ins.contains("  - Added child\n"));
        let zoomed = call_one_shot(
            &server,
            addr,
            "GET",
            "/journal?path=pages/zoom_e2e.md&zoom=0",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&zoomed, "GET /journal?path=pages/zoom_e2e.md&zoom=0");
        assert!(zoomed.body.contains("<nav class=\"zoom-breadcrumbs\""));
        assert!(zoomed.body.contains("Parent"));
        assert!(zoomed.body.contains("Child"));
        assert!(zoomed.body.contains("Added child"));
        assert!(!zoomed.body.contains("zoom=3"));

        // Wave 38: secret-safe clean Markdown/text export.
        fs::write(
            vault.0.join("pages/export_e2e.md"),
            "title:: Export E2E\n- Parent\n  id:: 11111111-2222-3333-4444-555555555555\n  collapsed:: true\n  :LOGBOOK:\n  CLOCK: [2026-12-30 Wed 10:00:00]--[2026-12-30 Wed 10:15:00] => 00:15:00\n  :END:\n  - Child note\n- Sibling\n",
        )
        .unwrap_or_else(|e| panic!("write export_e2e: {e}"));
        fs::write(
            vault.0.join("pages/export_secret.md"),
            "- token ghp_123456789012345678901234567890123456\n",
        )
        .unwrap_or_else(|e| panic!("write export_secret: {e}"));
        let unauth_exp = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/export?path=pages/export_e2e.md&format=md",
            &[],
            "",
        );
        assert_eq!(unauth_exp.status, 401);
        let ok_exp = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/export?path=pages/export_e2e.md&format=md&zoom=0",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(ok_exp.status, 200);
        let exp_head = ok_exp.head.to_ascii_lowercase();
        assert!(exp_head.contains("content-security-policy: sandbox"));
        assert!(exp_head.contains("content-disposition: attachment; filename=\"export_e2e.md\""));
        assert!(ok_exp.body.contains("- Parent"));
        assert!(ok_exp.body.contains("  - Child note"));
        assert!(!ok_exp.body.contains("id::"));
        assert!(!ok_exp.body.contains("collapsed::"));
        assert!(!ok_exp.body.contains(":LOGBOOK:"));
        assert!(!ok_exp.body.contains("Sibling"));
        let sec_exp = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner/export?path=pages/export_secret.md&format=md",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_eq!(sec_exp.status, 403);

        // Wave 39: secret-safe live block/page transclusion SSR.
        fs::write(
            vault.0.join("pages/trans_target.md"),
            "alias:: tr-alias\n- TranscludedRoot\n  id:: trans-e2e-1\n  - TranscludedChild\n",
        )
        .unwrap_or_else(|e| panic!("write trans_target: {e}"));
        fs::write(
            vault.0.join("pages/trans_secret.md"),
            "- token ghp_999999999999999999999999999999999999\n  id:: trans-e2e-sec\n",
        )
        .unwrap_or_else(|e| panic!("write trans_secret: {e}"));
        fs::write(
            vault.0.join("pages/trans_host.md"),
            "- Ref ((trans-e2e-1))\n- Emb {{embed ((trans-e2e-1))}}\n- Page {{embed [[tr-alias]]}}\n- Sec ((trans-e2e-sec))\n",
        )
        .unwrap_or_else(|e| panic!("write trans_host: {e}"));
        let trans_ssr = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/trans_host",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&trans_ssr, "GET /notes/trans_host");
        assert!(trans_ssr.body.contains("TranscludedRoot"));
        assert!(trans_ssr.body.contains("TranscludedChild"));
        assert!(
            trans_ssr
                .body
                .contains("<blockquote class=\"embed-block\">")
        );
        assert!(trans_ssr.body.contains("<blockquote class=\"embed-page\">"));
        assert!(trans_ssr.body.contains("[Secret content redacted]"));
        assert!(!trans_ssr.body.contains("ghp_999999"));

        // Wave 40: sortable Logseq query table view on /agenda.
        let agenda_unauth = call_one_shot(
            &server,
            addr,
            "GET",
            "/agenda?q=(task%20TODO)&view=table",
            &[],
            "",
        );
        assert_strict_zero_js_csp(&agenda_unauth, "GET /agenda table unauth");
        assert!(agenda_unauth.body.contains("<table class=\"query-table\">"));
        assert!(agenda_unauth.body.contains("No matching tasks."));

        let agenda_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/agenda?q=(task%20TODO)&view=table&sort=page&desc=false",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&agenda_auth, "GET /agenda table auth");
        assert!(agenda_auth.body.contains("<table class=\"query-table\">"));
        assert!(agenda_auth.body.contains("sort=priority"));

        // Wave 41: page alias resolution and unlinked alias discovery on /notes/<alias>.
        fs::write(
            vault.0.join("pages/alias_canon.md"),
            "alias:: wave41-alias\n- CanonicalBody\n",
        )
        .unwrap_or_else(|e| panic!("write alias_canon: {e}"));
        fs::write(
            vault.0.join("pages/alias_mention.md"),
            "- Plain mention of wave41-alias here\n",
        )
        .unwrap_or_else(|e| panic!("write alias_mention: {e}"));
        fs::write(
            vault.0.join("pages/alias_secret.md"),
            "- wave41-alias ghp_555555555555555555555555555555555555\n",
        )
        .unwrap_or_else(|e| panic!("write alias_secret: {e}"));
        let alias_ssr = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/wave41-alias",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&alias_ssr, "GET /notes/wave41-alias");
        assert!(alias_ssr.body.contains("CanonicalBody"));
        assert!(alias_ssr.body.contains("Resolved alias"));
        assert!(alias_ssr.body.contains("Unlinked Alias Mentions"));
        assert!(alias_ssr.body.contains("alias_mention"));
        assert!(!alias_ssr.body.contains("ghp_555555"));

        // Wave 42: namespace breadcrumbs and hierarchy tree on /notes/<ns> (honors pages_dir = "notes").
        let ns_dir = vault.0.join(&persisted.pages_dir);
        fs::create_dir_all(&ns_dir).unwrap_or_else(|e| panic!("mkdir ns_dir: {e}"));
        fs::write(ns_dir.join("arch.md"), "- ArchRoot [[arch/net]]\n")
            .unwrap_or_else(|e| panic!("write arch: {e}"));
        fs::write(ns_dir.join("arch___net.md"), "- ArchNet\n")
            .unwrap_or_else(|e| panic!("write arch___net: {e}"));
        fs::write(ns_dir.join("arch___net___tls.md"), "- ArchTls\n")
            .unwrap_or_else(|e| panic!("write arch___net___tls: {e}"));
        let ns_root = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&ns_root, "GET /notes/arch");
        assert!(ns_root.body.contains("Namespace Hierarchy (2)"));
        assert!(ns_root.body.contains("/notes/arch/net"));
        assert!(ns_root.body.contains("/notes/arch/net/tls"));
        let ns_leaf = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/arch/net/tls",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&ns_leaf, "GET /notes/arch/net/tls");
        assert!(ns_leaf.body.contains("<nav class=\"ns-breadcrumbs\""));
        assert!(ns_leaf.body.contains("href=\"/notes/arch\""));
        assert!(ns_leaf.body.contains("href=\"/notes/arch/net\""));
        assert!(ns_leaf.body.contains("<strong>tls</strong>"));
        assert!(ns_root.body.contains("class=\"logseq-shell\""));
        assert!(ns_root.body.contains("<aside class=\"logseq-sidebar\""));
        let css_resp = call_one_shot(&server, addr, "GET", "/assets/app.css", &[], "");
        assert_eq!(css_resp.status, 200);
        assert!(css_resp.body.contains(".logseq-sidebar"));
        assert!(
            css_resp
                .body
                .contains(".outliner-blocks li[data-depth=\"1\"]")
        );
        assert!(
            ns_root
                .body
                .contains("<div class=\"logseq-sb-sec\"><strong>Favorites</strong>")
        );
        assert!(ns_root.body.contains("★ arch"));
        assert!(ns_root.body.contains("<strong>Pages</strong>"));
        let ns_unauth = call_one_shot(&server, addr, "GET", "/notes/arch", &[], "");
        assert_strict_zero_js_csp(&ns_unauth, "GET /notes/arch unauth sidebar");
        assert!(!ns_unauth.body.contains("logseq-sb-sec"));

        let jdir = vault.0.join(&persisted.journals_dir);
        fs::create_dir_all(&jdir).unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::write(jdir.join("2026_12_30.md"), "- Older stream item\n")
            .unwrap_or_else(|e| panic!("write old journal: {e}"));
        fs::write(jdir.join("2026_12_31.md"), "- Newer stream item\n")
            .unwrap_or_else(|e| panic!("write new journal: {e}"));
        let jstream_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/journals",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&jstream_auth, "GET /journals auth");
        assert!(
            jstream_auth
                .body
                .contains("<article class=\"journal-day\">")
        );
        let p_new = jstream_auth.body.find("2026_12_31").unwrap_or(usize::MAX);
        let p_old = jstream_auth.body.find("2026_12_30").unwrap_or(usize::MAX);
        assert!(p_new < p_old, "expected descending journal stream order");
        assert!(jstream_auth.body.contains("logseq-sb-sec"));
        let jstream_unauth = call_one_shot(&server, addr, "GET", "/journals", &[], "");
        assert_strict_zero_js_csp(&jstream_unauth, "GET /journals unauth");
        assert!(!jstream_unauth.body.contains("journal-day"));
        assert!(!jstream_unauth.body.contains("logseq-sb-sec"));
        assert!(!jstream_unauth.body.contains("arch"));

        let split_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes/arch?ref=arch/net",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&split_auth, "GET /notes/arch?ref=arch/net auth");
        assert!(
            split_auth
                .body
                .contains("class=\"logseq-shell logseq-shell-split\"")
        );
        assert!(
            split_auth
                .body
                .contains("<aside class=\"logseq-right-sidebar\"")
        );
        assert!(split_auth.body.contains("arch/net"));
        assert!(split_auth.body.contains("class=\"ref-pin\""));
        assert!(split_auth.body.contains("title=\"Open in right sidebar\""));
        let split_unauth = call_one_shot(&server, addr, "GET", "/notes/arch?ref=arch/net", &[], "");
        assert_strict_zero_js_csp(&split_unauth, "GET /notes/arch?ref=arch/net unauth");
        assert!(!split_unauth.body.contains("logseq-right-sidebar"));
        assert!(!split_unauth.body.contains("logseq-sb-sec"));
        assert!(!split_unauth.body.contains("class=\"ref-pin\""));

        let jsplit_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/journals?ref=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&jsplit_auth, "GET /journals?ref=arch auth");
        assert!(jsplit_auth.body.contains("logseq-right-sidebar"));
        assert!(jsplit_auth.body.contains("logseq-sb-sec"));
        let jsplit_unauth = call_one_shot(&server, addr, "GET", "/journals?ref=arch", &[], "");
        assert_strict_zero_js_csp(&jsplit_unauth, "GET /journals?ref=arch unauth");
        assert!(!jsplit_unauth.body.contains("logseq-right-sidebar"));
        assert!(!jsplit_unauth.body.contains("logseq-sb-sec"));
        assert!(!jsplit_unauth.body.contains("ref-pin"));
        assert!(!jsplit_unauth.body.contains("arch"));

        let nsplit_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/notes?ref=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&nsplit_auth, "GET /notes?ref=arch auth");
        assert!(nsplit_auth.body.contains("logseq-right-sidebar"));
        assert!(nsplit_auth.body.contains("logseq-sb-sec"));
        assert!(nsplit_auth.body.contains("class=\"ref-pin\""));
        let nsplit_unauth = call_one_shot(&server, addr, "GET", "/notes?ref=arch", &[], "");
        assert_strict_zero_js_csp(&nsplit_unauth, "GET /notes?ref=arch unauth");
        assert!(!nsplit_unauth.body.contains("logseq-right-sidebar"));
        assert!(!nsplit_unauth.body.contains("logseq-sb-sec"));
        assert!(!nsplit_unauth.body.contains("class=\"ref-pin\""));
        assert!(!nsplit_unauth.body.contains("arch"));

        let ag_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/agenda?q=(task%20TODO)&ref=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&ag_auth, "GET /agenda?ref=arch auth");
        assert!(ag_auth.body.contains("logseq-right-sidebar"));
        assert!(ag_auth.body.contains("logseq-sb-sec"));
        let ag_unauth = call_one_shot(
            &server,
            addr,
            "GET",
            "/agenda?q=(task%20TODO)&ref=arch",
            &[],
            "",
        );
        assert_strict_zero_js_csp(&ag_unauth, "GET /agenda?ref=arch unauth");
        assert!(!ag_unauth.body.contains("logseq-right-sidebar"));
        assert!(!ag_unauth.body.contains("logseq-sb-sec"));
        assert!(!ag_unauth.body.contains("ref-pin"));
        assert!(!ag_unauth.body.contains("arch"));

        let gr_auth = call_one_shot(
            &server,
            addr,
            "GET",
            "/graph?ref=arch",
            &[("Authorization", &op_bearer)],
            "",
        );
        assert_strict_zero_js_csp(&gr_auth, "GET /graph?ref=arch auth");
        assert!(gr_auth.body.contains("logseq-right-sidebar"));
        assert!(gr_auth.body.contains("logseq-sb-sec"));
        assert!(gr_auth.body.contains("class=\"ref-pin\""));
        let gr_unauth = call_one_shot(&server, addr, "GET", "/graph?ref=arch", &[], "");
        assert_strict_zero_js_csp(&gr_unauth, "GET /graph?ref=arch unauth");
        assert!(!gr_unauth.body.contains("logseq-right-sidebar"));
        assert!(!gr_unauth.body.contains("logseq-sb-sec"));
        assert!(!gr_unauth.body.contains("class=\"ref-pin\""));
        assert!(!gr_unauth.body.contains("arch"));
    }

    // ---- Wave 9: a save after a refused save must not mix note versions ----
    #[test]
    fn live_web_editor_save_full_replaces_verified_file() {
        if find_bin("srxd").is_none() {
            return;
        }
        let srxd_bin = find_bin("srxd").unwrap_or_else(|| panic!("missing srxd binary"));
        let state = temp_dir("cf-state");
        let vault = temp_dir("cf-vault");
        fs::create_dir_all(vault.0.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        fs::create_dir_all(vault.0.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        fs::create_dir_all(vault.0.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::write(vault.0.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("vault.toml: {e}"));
        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &vault.0.to_string_lossy(),
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");
        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(vault.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();
        let op_page = call_one_shot(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(op_page.status, 200);
        let op_token = extract_form_token(&op_page.body);
        let op_bearer = format!("Bearer {op_token}");
        let getauth = [("Authorization", op_bearer.as_str())];
        let note_path = vault.0.join("pages/t.md");

        let save = |hex: &str, len: &str, md: &str| -> RawResp {
            let body = format!(
                "session_token={}&rel_path={}&expected_blake3={hex}&expected_len={len}&markdown={}",
                percent_encode(&op_token),
                percent_encode("pages/t.md"),
                percent_encode(md),
            );
            call_one_shot(
                &server,
                addr,
                "POST",
                "/outliner/save",
                &[
                    ("Authorization", op_bearer.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                &body,
            )
        };
        let get = || {
            call_one_shot(
                &server,
                addr,
                "GET",
                "/outliner?path=pages/t.md",
                &getauth,
                "",
            )
        };

        // Case A: a conflicting other writer must not merge into the saved note.
        fs::write(&note_path, b"AAAA").unwrap_or_else(|e| panic!("write A: {e}"));
        let p1 = get();
        let h1 = form_value(&p1.body, "expected_blake3");
        let l1 = form_value(&p1.body, "expected_len");
        fs::write(&note_path, b"BBBBBBBBBB").unwrap_or_else(|e| panic!("other writer: {e}"));
        let r1 = save(&h1, &l1, "CC");
        assert_eq!(r1.status, 409, "stale save must conflict: {}", r1.body);
        let h2 = form_value(&r1.body, "expected_blake3");
        let l2 = form_value(&r1.body, "expected_len");
        let r2 = save(&h2, &l2, "CC");
        assert_eq!(r2.status, 200, "re-save: {}", r2.body);
        assert_eq!(
            fs::read(&note_path).unwrap_or_else(|e| panic!("read A: {e}")),
            b"CC",
            "conflict re-save merged versions (was CCBBBBBBBB)"
        );

        // Case B: a secret refusal with a shorter clean text must not keep the old tail.
        fs::write(&note_path, b"0123456789ABCDEFGHIJ").unwrap_or_else(|e| panic!("write B: {e}"));
        let pb = get();
        let rb = save(
            &form_value(&pb.body, "expected_blake3"),
            &form_value(&pb.body, "expected_len"),
            "ghp_SECRET",
        );
        assert_eq!(rb.status, 400, "secret must block: {}", rb.body);
        let rb2 = save(
            &form_value(&rb.body, "expected_blake3"),
            &form_value(&rb.body, "expected_len"),
            "cleaned",
        );
        assert_eq!(rb2.status, 200, "clean re-save: {}", rb2.body);
        assert_eq!(
            fs::read(&note_path).unwrap_or_else(|e| panic!("read B: {e}")),
            b"cleaned",
            "secret refusal kept old tail (was cleanedABCDEFGHIJ)"
        );

        // Case C: a secret refusal with a longer clean text must save, not fail out-of-bounds.
        fs::write(&note_path, b"short").unwrap_or_else(|e| panic!("write C: {e}"));
        let pc = get();
        let rc = save(
            &form_value(&pc.body, "expected_blake3"),
            &form_value(&pc.body, "expected_len"),
            "ghp_LONGSECRETXYZ",
        );
        assert_eq!(rc.status, 400, "secret must block: {}", rc.body);
        let rc2 = save(
            &form_value(&rc.body, "expected_blake3"),
            &form_value(&rc.body, "expected_len"),
            "clean longer replacement text",
        );
        assert_eq!(
            rc2.status, 200,
            "longer clean save must succeed: {}",
            rc2.body
        );
        assert_eq!(
            fs::read(&note_path).unwrap_or_else(|e| panic!("read C: {e}")),
            b"clean longer replacement text"
        );

        // Case D: an ordinary single-writer save still replaces the note.
        fs::write(&note_path, b"hello").unwrap_or_else(|e| panic!("write D: {e}"));
        let pd = get();
        let rd = save(
            &form_value(&pd.body, "expected_blake3"),
            &form_value(&pd.body, "expected_len"),
            "hello world",
        );
        assert_eq!(rd.status, 200, "normal save: {}", rd.body);
        assert_eq!(
            fs::read(&note_path).unwrap_or_else(|e| panic!("read D: {e}")),
            b"hello world"
        );

        drop(vault);
    }

    #[test]
    fn web_safe_read_vault_note_rejects_symlinks_and_oversize() {
        let vault = temp_dir("web-safe-read-vault");
        let outside = temp_dir("web-safe-read-outside");
        seed_vault(&vault.0);

        let missing = srx_web::outliner::safe_read_vault_note(&vault.0, "pages/missing.md")
            .unwrap_or_else(|e| panic!("missing should be Ok(None): {e}"));
        assert!(missing.is_none());

        let regular = srx_web::outliner::safe_read_vault_note(&vault.0, "pages/arch.md")
            .unwrap_or_else(|e| panic!("regular should be Ok(Some): {e}"));
        assert!(regular.is_some_and(|(s, _)| s.contains("Architecture overview")));

        let secret_file = outside.0.join("secret.md");
        fs::write(&secret_file, "- Secret outside vault\n")
            .unwrap_or_else(|e| panic!("write outside: {e}"));
        std::os::unix::fs::symlink(&secret_file, vault.0.join("pages/link.md"))
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(
            matches!(
                srx_web::outliner::safe_read_vault_note(&vault.0, "pages/link.md"),
                Err(srx_web::WebError::Forbidden(_))
            ),
            "symlink note must return Forbidden"
        );

        let huge = vec![b'x'; (600 * 1024) + 1];
        fs::write(vault.0.join("pages/huge.md"), huge)
            .unwrap_or_else(|e| panic!("write huge: {e}"));
        assert!(
            matches!(
                srx_web::outliner::safe_read_vault_note(&vault.0, "pages/huge.md"),
                Err(srx_web::WebError::BadRequest(_))
            ),
            "oversized note must return BadRequest"
        );
    }

    // ---- Wave 9: web editor must keep note bytes (task/fix-web-note-bytes) ----

    fn browser_textarea_submit(inner: &str) -> String {
        let decoded = inner
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        let norm = decoded
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\0', "\u{fffd}");
        let body = norm.strip_prefix('\n').unwrap_or(&norm).to_owned();
        body.replace('\n', "\r\n")
    }

    fn editor_textarea_inner(html: &str) -> &str {
        let open = "cols=\"80\">";
        let s = html
            .find(open)
            .map(|i| i + open.len())
            .unwrap_or_else(|| panic!("editor page missing textarea open tag"));
        let e = html[s..]
            .find("</textarea>")
            .map(|i| s + i)
            .unwrap_or_else(|| panic!("editor page missing textarea close tag"));
        &html[s..e]
    }

    #[test]
    fn web_editor_render_keeps_invisibles_and_locks_nul() {
        let hex = "ab".repeat(32);
        let invis = "a\u{200d}b\u{feff}c\u{200b}d\u{00ad}e\u{200e}f\u{000c}g";
        let page = srx_web::outliner::render_outliner_editor_page(
            "pages/t.md",
            invis,
            &hex,
            Some("tok"),
            None,
            true,
        );
        assert!(page.contains("action=\"/outliner/save\""));
        for ch in [
            '\u{200d}', '\u{feff}', '\u{200b}', '\u{00ad}', '\u{200e}', '\u{000c}',
        ] {
            assert!(page.contains(ch), "render dropped {ch:?}");
        }
        let lead = srx_web::outliner::render_outliner_editor_page(
            "pages/t.md",
            "\nhi",
            &hex,
            Some("tok"),
            None,
            true,
        );
        assert!(
            lead.contains("cols=\"80\">\n\nhi"),
            "missing leading-newline guard"
        );
        let mixed = srx_web::outliner::render_outliner_editor_page(
            "pages/t.md",
            "a\r\nb\nc",
            &hex,
            Some("tok"),
            None,
            true,
        );
        assert!(mixed.contains("mixes line-end styles"));
        let nul = srx_web::outliner::render_outliner_editor_page(
            "pages/t.md",
            "a\u{0}b",
            &hex,
            Some("tok"),
            None,
            true,
        );
        assert!(nul.contains("NUL (U+0000)"));
        assert!(!nul.contains("action=\"/outliner/save\""));
    }

    #[test]
    fn web_block_edit_form_keeps_invisibles() {
        let hex = "ab".repeat(32);
        let page = srx_web::outliner::render_outliner_blocks_html(
            "pages/t.md",
            "- a\u{200d}b\u{200b}c\n",
            &hex,
            Some("tok"),
            true,
        );
        assert!(page.contains("name=\"body\""));
        assert!(page.contains('\u{200d}'), "block edit form dropped ZWJ");
        assert!(page.contains('\u{200b}'), "block edit form dropped ZWSP");
    }

    #[allow(clippy::type_complexity)]
    fn boot_live_editor() -> (
        TempDirGuard,
        TempDirGuard,
        ChildGuard,
        Arc<WebServer>,
        SocketAddr,
        String,
        String,
    ) {
        let srxd_bin = find_bin("srxd").unwrap_or_else(|| panic!("missing srxd binary"));
        let state = temp_dir("eb-state");
        let vault = temp_dir("eb-vault");
        fs::create_dir_all(vault.0.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        fs::create_dir_all(vault.0.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        fs::create_dir_all(vault.0.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::write(vault.0.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("vault.toml: {e}"));
        let srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &vault.0.to_string_lossy(),
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");
        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(vault.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();
        let op_page = call_one_shot(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(op_page.status, 200);
        let op_token = extract_form_token(&op_page.body);
        let op_bearer = format!("Bearer {op_token}");
        (vault, state, srxd, server, addr, op_token, op_bearer)
    }

    #[test]
    fn live_web_editor_save_keeps_note_bytes() {
        if find_bin("srxd").is_none() {
            return;
        }
        let (vault, _state, _srxd, server, addr, op_token, op_bearer) = boot_live_editor();
        let rel = "pages/t.md";
        let note_path = vault.0.join("pages/t.md");
        let auth = [
            ("Authorization", op_bearer.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        let getauth = [("Authorization", op_bearer.as_str())];

        // Save under the 64 KiB request-body cap keeps ASCII almost 1:1.
        let big = format!("{}\n", "x".repeat(50 * 1024));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("lf", b"alpha\nbeta\n".to_vec()),
            ("crlf", b"alpha\r\nbeta\r\n".to_vec()),
            ("mixed", b"alpha\r\nbeta\ngamma\n".to_vec()),
            ("lone_cr", b"alpha\rbeta".to_vec()),
            ("oneline", b"single line no newline".to_vec()),
            ("no_final_nl", b"a\nb\nc".to_vec()),
            ("empty", Vec::new()),
            ("leading_nl", b"\nhello\nworld\n".to_vec()),
            ("bom_crlf", "\u{feff}a\r\nb\r\n".as_bytes().to_vec()),
            (
                "emoji",
                "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}\n"
                    .as_bytes()
                    .to_vec(),
            ),
            (
                "invis",
                "x\u{200b}y\u{00ad}z\u{200e}w\u{000c}v\n"
                    .as_bytes()
                    .to_vec(),
            ),
            ("large", big.into_bytes()),
        ];
        for (name, bytes) in &cases {
            fs::write(&note_path, bytes).unwrap_or_else(|e| panic!("write {name}: {e}"));
            let page = call_one_shot(
                &server,
                addr,
                "GET",
                "/outliner?path=pages/t.md",
                &getauth,
                "",
            );
            assert_eq!(page.status, 200, "GET {name}: {}", page.body);
            let submit = browser_textarea_submit(editor_textarea_inner(&page.body));
            let hex = form_value(&page.body, "expected_blake3");
            let len = form_value(&page.body, "expected_len");
            let body = format!(
                "session_token={}&rel_path={}&expected_blake3={hex}&expected_len={len}&markdown={}",
                percent_encode(&op_token),
                percent_encode(rel),
                percent_encode(&submit),
            );
            let resp = call_one_shot(&server, addr, "POST", "/outliner/save", &auth, &body);
            assert_eq!(resp.status, 200, "save {name}: {}", resp.body);
            let after = fs::read(&note_path).unwrap_or_else(|e| panic!("read {name}: {e}"));
            assert_eq!(&after, bytes, "no-edit save changed bytes for case {name}");
        }

        // Editing a CRLF note keeps CRLF.
        fs::write(&note_path, b"line1\r\nline2\r\n")
            .unwrap_or_else(|e| panic!("write edit-crlf: {e}"));
        let page = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner?path=pages/t.md",
            &getauth,
            "",
        );
        let hex = form_value(&page.body, "expected_blake3");
        let len = form_value(&page.body, "expected_len");
        let body = format!(
            "session_token={}&rel_path={}&expected_blake3={hex}&expected_len={len}&markdown={}",
            percent_encode(&op_token),
            percent_encode(rel),
            percent_encode("line1\r\nline2 EDITED\r\nline3\r\n"),
        );
        let resp = call_one_shot(&server, addr, "POST", "/outliner/save", &auth, &body);
        assert_eq!(resp.status, 200, "edit-crlf save: {}", resp.body);
        let after = fs::read(&note_path).unwrap_or_else(|e| panic!("read edit-crlf: {e}"));
        assert_eq!(
            after, b"line1\r\nline2 EDITED\r\nline3\r\n",
            "edited CRLF note lost CRLF"
        );

        // Editing an LF note keeps LF.
        fs::write(&note_path, b"a\nb\n").unwrap_or_else(|e| panic!("write edit-lf: {e}"));
        let page = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner?path=pages/t.md",
            &getauth,
            "",
        );
        let hex = form_value(&page.body, "expected_blake3");
        let len = form_value(&page.body, "expected_len");
        let body = format!(
            "session_token={}&rel_path={}&expected_blake3={hex}&expected_len={len}&markdown={}",
            percent_encode(&op_token),
            percent_encode(rel),
            percent_encode("a\r\nb\r\nc\r\n"),
        );
        let resp = call_one_shot(&server, addr, "POST", "/outliner/save", &auth, &body);
        assert_eq!(resp.status, 200, "edit-lf save: {}", resp.body);
        let after = fs::read(&note_path).unwrap_or_else(|e| panic!("read edit-lf: {e}"));
        assert_eq!(after, b"a\nb\nc\n", "edited LF note changed to CRLF");

        // A NUL note is read-only, and a crafted save is refused without touching disk.
        let nul_bytes = b"a\x00b\nmore\n".to_vec();
        fs::write(&note_path, &nul_bytes).unwrap_or_else(|e| panic!("write nul: {e}"));
        let page = call_one_shot(
            &server,
            addr,
            "GET",
            "/outliner?path=pages/t.md",
            &getauth,
            "",
        );
        assert!(page.body.contains("NUL (U+0000)"), "NUL note not locked");
        assert!(
            !page.body.contains("action=\"/outliner/save\""),
            "NUL note still has save form"
        );
        let body = format!(
            "session_token={}&rel_path={}&expected_blake3={}&expected_len=2&markdown=zz",
            percent_encode(&op_token),
            percent_encode(rel),
            "00".repeat(32),
        );
        let resp = call_one_shot(&server, addr, "POST", "/outliner/save", &auth, &body);
        assert_eq!(resp.status, 403, "NUL note save not refused: {}", resp.body);
        let after = fs::read(&note_path).unwrap_or_else(|e| panic!("read nul: {e}"));
        assert_eq!(after, nul_bytes, "refused save still changed NUL note");

        drop(vault);
    }
}
