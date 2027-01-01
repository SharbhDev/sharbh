#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live E2E verification for zero-JS `srx-web` Team Spaces supervision and two-step
//! `"Edit Before Approve"` wired through `PendingEditStore` to `srxd` (`ADR-0036`).

#[cfg(unix)]
mod unix_spaces_web_e2e {
    use srx_proto::EgressTier;
    use srx_web::{WebSecurityConfig, WebServer};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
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
        let dir =
            std::env::temp_dir().join(format!("srx-sp-web-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        TempDirGuard(dir)
    }

    fn find_bin(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        for ancestor in exe.ancestors() {
            let cand = ancestor.join(name);
            if cand.is_file() {
                return cand;
            }
        }
        panic!("missing {name} binary (build `srxd` and `srx` first)");
    }

    fn send_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("Connection: close\r\n\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes())
            .unwrap_or_else(|e| panic!("write: {e}"));
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        RawResp {
            status,
            head: head.to_owned(),
            body: resp_body.to_owned(),
        }
    }

    fn call(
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

    fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().find_map(|ln| {
            let (k, v) = ln.split_once(':')?;
            if k.eq_ignore_ascii_case(name) {
                Some(v.trim())
            } else {
                None
            }
        })
    }

    fn extract_form_value(html: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = html
            .find(&marker)
            .map(|i| i + marker.len())
            .unwrap_or_else(|| panic!("missing form value '{name}' in HTML"));
        let end = html[start..].find('"').map(|i| start + i).unwrap_or(start);
        html[start..end].to_owned()
    }

    fn pct_encode(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for b in raw.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    #[test]
    fn live_zero_js_spaces_supervision_and_two_step_edit_approval() {
        let srxd_bin = find_bin("srxd");
        let srx_bin = find_bin("srx");
        let state = temp_dir("st");
        let work = temp_dir("wk");
        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &work.0.to_string_lossy(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        // Provision team-web via real `srx space create` CLI.
        let create_out = Command::new(&srx_bin)
            .args([
                "space",
                "create",
                "--id",
                "team-web",
                "--state-dir",
                &state.0.to_string_lossy(),
                "--json",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run srx space create: {e}"));
        assert!(
            create_out.status.success(),
            "srx space create failed: {}",
            String::from_utf8_lossy(&create_out.stderr)
        );

        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(work.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();

        // 1. GET /spaces lists team-web under strict 0 B JS CSP.
        let get_list = call(&server, addr, "GET", "/spaces", &[], "");
        assert_eq!(get_list.status, 200);
        let csp = header_value(&get_list.head, "content-security-policy").unwrap_or("");
        assert!(csp.contains("script-src 'none'"));
        assert!(csp.contains("form-action 'self'"));
        let lower_list = get_list.body.to_ascii_lowercase();
        assert!(!lower_list.contains("<script"));
        assert!(!lower_list.contains("style="));
        assert!(get_list.body.contains("team-web"));

        // 2. GET /spaces?space=team-web renders DAG sync snapshot (epoch 1).
        let get_sync = call(&server, addr, "GET", "/spaces?space=team-web", &[], "");
        assert_eq!(get_sync.status, 200);
        assert!(get_sync.body.contains("DAG Sync Snapshot"));
        assert!(
            get_sync
                .body
                .contains("<tr><th>current_epoch</th><td>1</td></tr>")
        );

        // 3. Unauthenticated and cross-origin POSTs return 403.
        let unauth = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/preview",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            "space_id=team-web&request_id_hex=11111111111111111111111111111111",
        );
        assert_eq!(unauth.status, 403);

        let op_page = call(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(op_page.status, 200);
        let op_bearer = format!(
            "Bearer {}",
            extract_form_value(&op_page.body, "session_token")
        );
        let form_hdr = [
            ("Authorization", op_bearer.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        let xorigin_hdr = [
            ("Authorization", op_bearer.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Origin", "https://evil.example"),
        ];
        let xorigin = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/preview",
            &xorigin_hdr,
            "space_id=team-web",
        );
        assert_eq!(xorigin.status, 403);

        let req_id_hex = "11".repeat(16);
        let digest_hex = "22".repeat(32);

        // 4. Secret in edited_patch triggers HTTP 422 zero-echo rejection.
        let secret = "sk-1234567890abcdefghijklmnop";
        let secret_body = format!(
            "space_id=team-web&request_id_hex={req_id_hex}&action_digest_hex={digest_hex}&requires_step_up=true&edited_patch={}",
            pct_encode(secret)
        );
        let secret_resp = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/preview",
            &form_hdr,
            &secret_body,
        );
        assert_eq!(secret_resp.status, 422);
        assert_eq!(
            secret_resp.head.lines().next(),
            Some("HTTP/1.1 422 Unprocessable Content")
        );
        assert!(!secret_resp.body.contains(secret));

        // 5. Valid edit preview stages slot and returns expected_digest_hex.
        let preview_body = format!(
            "space_id=team-web&request_id_hex={req_id_hex}&action_digest_hex={digest_hex}&requires_step_up=true&edited_patch={}",
            pct_encode("echo safe patch")
        );
        let preview_resp = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/preview",
            &form_hdr,
            &preview_body,
        );
        assert_eq!(
            preview_resp.status, 200,
            "preview failed: {}",
            preview_resp.body
        );
        let expected_digest = extract_form_value(&preview_resp.body, "expected_digest_hex");
        assert_eq!(expected_digest.len(), 64);

        // 6. Confirm without step-up receipt returns 403 and preserves staged slot.
        let confirm_no_receipt = format!(
            "space_id=team-web&request_id_hex={req_id_hex}&expected_digest_hex={expected_digest}"
        );
        let no_step_up = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/confirm",
            &form_hdr,
            &confirm_no_receipt,
        );
        assert_eq!(no_step_up.status, 403);

        // 7. Confirm with step-up receipt commits via srxd CAS and redirects 303.
        let confirm_with_receipt = format!(
            "space_id=team-web&request_id_hex={req_id_hex}&expected_digest_hex={expected_digest}&step_up_receipt_hex=receipt-ok"
        );
        let confirmed = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/confirm",
            &form_hdr,
            &confirm_with_receipt,
        );
        assert_eq!(confirmed.status, 303, "confirm failed: {}", confirmed.body);
        assert_eq!(
            header_value(&confirmed.head, "location"),
            Some("/spaces?space=team-web&msg=edit_confirmed")
        );

        // 8. Replay of exact same confirm returns 409 Conflict (single-use CAS).
        let replay = call(
            &server,
            addr,
            "POST",
            "/spaces/edit/confirm",
            &form_hdr,
            &confirm_with_receipt,
        );
        assert_eq!(replay.status, 409);
    }
}
