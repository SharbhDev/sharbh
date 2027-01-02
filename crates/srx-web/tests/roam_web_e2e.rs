#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live `srxd` E2E verification for zero-JS `srx-web` Roam SSR and PRG POST routes.

#[cfg(unix)]
mod unix_roam_web_e2e {
    use srx_proto::EgressTier;
    use srx_web::{WebSecurityConfig, WebServer};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::path::PathBuf;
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
        let dir = std::env::temp_dir().join(format!("srx-roam-web-{tag}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        TempDirGuard(dir)
    }

    fn find_srxd() -> PathBuf {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        for ancestor in exe.ancestors() {
            let cand = ancestor.join("srxd");
            if cand.is_file() {
                return cand;
            }
        }
        panic!("missing srxd binary (run `cargo build -p srxd --bin srxd`)");
    }

    fn send_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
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

    fn extract_form_token(html: &str) -> String {
        let marker = "name=\"session_token\" value=\"";
        let start = html
            .find(marker)
            .map(|i| i + marker.len())
            .unwrap_or_else(|| panic!("missing session_token in HTML"));
        let end = html[start..].find('"').map(|i| start + i).unwrap_or(start);
        html[start..end].to_owned()
    }

    fn location_header(head: &str) -> Option<&str> {
        head.lines().find_map(|ln| {
            let (k, v) = ln.split_once(':')?;
            if k.eq_ignore_ascii_case("location") {
                Some(v.trim())
            } else {
                None
            }
        })
    }

    fn extract_first_between<'a>(
        haystack: &'a str,
        start_pat: &str,
        end_pat: &str,
    ) -> Option<&'a str> {
        let start = haystack.find(start_pat)? + start_pat.len();
        let len = haystack[start..].find(end_pat)?;
        Some(&haystack[start..start + len])
    }

    fn assert_zero_js(resp: &RawResp, label: &str) {
        assert_eq!(
            resp.status, 200,
            "{label} status={}: {}",
            resp.status, resp.body
        );
        let lower = resp.body.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "{label} emitted <script");
        assert!(!lower.contains("style="), "{label} emitted inline style=");
    }

    #[test]
    fn live_web_roam_ssr_prg_redirects_guards_and_handoff() {
        let srxd_bin = find_srxd();
        let state = temp_dir("state");
        let work = temp_dir("work");
        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &work.0.to_string_lossy(),
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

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

        // 1. Unauthenticated POST /places/create returns 403.
        let unauth = call(
            &server,
            addr,
            "POST",
            "/places/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            "title=Forbidden",
        );
        assert_eq!(
            unauth.status, 403,
            "unauth POST must be 403: {}",
            unauth.body
        );

        let op_page = call(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(op_page.status, 200);
        let op_bearer = format!("Bearer {}", extract_form_token(&op_page.body));
        let auth_hdr = [("Authorization", op_bearer.as_str())];
        let form_hdr = [
            ("Authorization", op_bearer.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];

        // 2. All Roam GET pages return 200 with zero <script> and zero inline style=.
        for route in [
            "/roam",
            "/places",
            "/invites",
            "/inbox",
            "/canvas",
            "/steps",
            "/session-info",
            "/roam/plugins",
            "/roam/docs",
        ] {
            let r = call(&server, addr, "GET", route, &auth_hdr, "");
            assert_zero_js(&r, route);
        }

        // 3. Place create -> 303 /places, Thing create -> 303 /places?all=1.
        let p_post = call(
            &server,
            addr,
            "POST",
            "/places/create",
            &form_hdr,
            "title=WebPlace",
        );
        assert_eq!(
            p_post.status, 303,
            "places/create: {} {}",
            p_post.head, p_post.body
        );
        assert_eq!(location_header(&p_post.head), Some("/places"));
        let p_page = call(&server, addr, "GET", "/places", &auth_hdr, "");
        assert_zero_js(&p_page, "/places after create");
        assert!(
            p_page.body.contains("WebPlace"),
            "missing WebPlace in /places"
        );
        let new_place_id = extract_first_between(&p_page.body, "/places?place=place-", "&amp;all=")
            .map(|s| format!("place-{s}"))
            .unwrap_or_else(|| panic!("missing created place_id link in /places: {}", p_page.body));

        let t_post = call(
            &server,
            addr,
            "POST",
            "/things/create",
            &form_hdr,
            "title=WebThing&place_id=global&kind=instructions",
        );
        assert_eq!(
            t_post.status, 303,
            "things/create: {} {}",
            t_post.head, t_post.body
        );
        assert_eq!(location_header(&t_post.head), Some("/places?all=1"));
        let t_page = call(&server, addr, "GET", "/places?all=1", &auth_hdr, "");
        assert_zero_js(&t_page, "/places?all=1 after create");
        assert!(
            t_page.body.contains("WebThing"),
            "missing WebThing in /places?all=1"
        );
        let inh_page = call(
            &server,
            addr,
            "GET",
            &format!("/places?place={new_place_id}&all=1"),
            &auth_hdr,
            "",
        );
        assert_zero_js(&inh_page, "/places inherited");
        assert!(
            inh_page.body.contains("[inherited from global]"),
            "missing inherited Thing marker on {new_place_id}: {}",
            inh_page.body
        );
        let dis_post = call(
            &server,
            addr,
            "POST",
            "/things/create",
            &form_hdr,
            &format!(
                "title=WebThing&place_id={new_place_id}&kind=instructions&inherit_mode=disable_here"
            ),
        );
        assert_eq!(dis_post.status, 303);
        let dis_page = call(
            &server,
            addr,
            "GET",
            &format!("/places?place={new_place_id}&all=1"),
            &auth_hdr,
            "",
        );
        assert_zero_js(&dis_page, "/places after disable_here");
        assert!(
            !dis_page.body.contains("WebThing"),
            "disable_here should suppress inherited WebThing: {}",
            dis_page.body
        );
        let doc_sec = call(
            &server,
            addr,
            "GET",
            "/roam/docs?doc=srx.auth&section=Overview",
            &auth_hdr,
            "",
        );
        assert_zero_js(&doc_sec, "/roam/docs section");
        assert!(doc_sec.body.contains("Overview"));

        // 3b. Live presence check-in, declarative web widget creation, and dry-run MovePreview.
        let pr_post = call(
            &server,
            addr,
            "POST",
            "/presence/join",
            &form_hdr,
            "display_name=WebOp&role=participant",
        );
        assert_eq!(
            pr_post.status, 303,
            "presence/join: {} {}",
            pr_post.head, pr_post.body
        );
        assert_eq!(location_header(&pr_post.head), Some("/places"));
        let pr_page = call(&server, addr, "GET", "/places", &auth_hdr, "");
        assert_zero_js(&pr_page, "/places after presence/join");
        assert!(
            pr_page.body.contains("Presence: 1 (WebOp)"),
            "missing WebOp presence in /places: {}",
            pr_page.body
        );
        let pr_leave = call(
            &server,
            addr,
            "POST",
            "/presence/leave",
            &form_hdr,
            "principal_id=web-webop",
        );
        assert_eq!(
            pr_leave.status, 303,
            "presence/leave: {} {}",
            pr_leave.head, pr_leave.body
        );
        assert_eq!(location_header(&pr_leave.head), Some("/places"));
        let pr_after_leave = call(&server, addr, "GET", "/places", &auth_hdr, "");
        assert_zero_js(&pr_after_leave, "/places after presence/leave");
        assert!(
            pr_after_leave.body.contains("Presence: 0") && !pr_after_leave.body.contains("WebOp"),
            "expected WebOp removed after leave: {}",
            pr_after_leave.body
        );
        let rm_post = call(
            &server,
            addr,
            "POST",
            "/read-mark",
            &form_hdr,
            "session_id=global&principal_id=web-operator",
        );
        assert_eq!(
            rm_post.status, 303,
            "read-mark: {} {}",
            rm_post.head, rm_post.body
        );
        assert_eq!(location_header(&rm_post.head), Some("/places"));

        let w_post = call(
            &server,
            addr,
            "POST",
            "/things/create",
            &form_hdr,
            "title=BuildWidget&place_id=global&kind=widget&return_to=/widgets",
        );
        assert_eq!(w_post.status, 303);
        assert_eq!(location_header(&w_post.head), Some("/widgets"));
        let w_page = call(&server, addr, "GET", "/widgets", &auth_hdr, "");
        assert_zero_js(&w_page, "/widgets live");
        assert!(w_page.body.contains("BuildWidget"));

        let mv_prev = call(
            &server,
            addr,
            "POST",
            "/places/move",
            &form_hdr,
            &format!("place_id={new_place_id}&target_parent_id=global&dry_run=1"),
        );
        assert_zero_js(&mv_prev, "/places/move dry_run=1");
        assert!(mv_prev.body.contains("Confirm Move"));

        // 4. Canvas append (tool=box) -> SVG rect visible, undo -> gone.
        let c_add = call(
            &server,
            addr,
            "POST",
            "/canvas/op",
            &form_hdr,
            "action=append&tool=box&text=hello-web",
        );
        assert_eq!(c_add.status, 303);
        assert_eq!(location_header(&c_add.head), Some("/canvas"));
        let c_page = call(&server, addr, "GET", "/canvas", &auth_hdr, "");
        assert_zero_js(&c_page, "/canvas after append");
        assert!(
            c_page.body.contains("hello-web")
                && c_page.body.contains("width=\"176\"")
                && c_page.body.contains("<text "),
            "expected SVG box shape for hello-web: {}",
            c_page.body
        );

        let c_undo = call(
            &server,
            addr,
            "POST",
            "/canvas/op",
            &form_hdr,
            "action=undo",
        );
        assert_eq!(c_undo.status, 303);
        assert_eq!(location_header(&c_undo.head), Some("/canvas"));
        let c_after = call(&server, addr, "GET", "/canvas", &auth_hdr, "");
        assert_zero_js(&c_after, "/canvas after undo");
        assert!(!c_after.body.contains("hello-web"));

        let cs_add = call(
            &server,
            addr,
            "POST",
            "/canvas/op",
            &form_hdr,
            &format!("action=append&tool=box&place_id={new_place_id}&text=scoped-box"),
        );
        assert_eq!(cs_add.status, 303);
        assert_eq!(
            location_header(&cs_add.head),
            Some(format!("/canvas?place={new_place_id}").as_str())
        );
        let cs_page = call(
            &server,
            addr,
            "GET",
            &format!("/canvas?place={new_place_id}"),
            &auth_hdr,
            "",
        );
        assert_zero_js(&cs_page, "/canvas?place=...");
        assert!(cs_page.body.contains("scoped-box"));
        let cs_global = call(&server, addr, "GET", "/canvas", &auth_hdr, "");
        assert_zero_js(&cs_global, "/canvas global isolation");
        assert!(!cs_global.body.contains("scoped-box"));

        // 5. Invite create -> landing 200 -> revoke -> 303 /invites.
        let i_post = call(
            &server,
            addr,
            "POST",
            "/invites/create",
            &form_hdr,
            "scope_place_id=global&role=participant&ttl_secs=3600&max_uses=2",
        );
        assert_eq!(i_post.status, 303);
        assert_eq!(location_header(&i_post.head), Some("/invites"));
        let i_page = call(&server, addr, "GET", "/invites", &auth_hdr, "");
        assert_zero_js(&i_page, "/invites after create");
        let slug = extract_first_between(&i_page.body, "href=\"/r/", "\"")
            .unwrap_or_else(|| panic!("missing invite slug in /invites: {}", i_page.body))
            .to_owned();
        let inv_id = extract_first_between(&i_page.body, "name=\"invite_id\" value=\"", "\"")
            .unwrap_or_else(|| panic!("missing invite_id in /invites: {}", i_page.body))
            .to_owned();

        let landing = call(&server, addr, "GET", &format!("/r/{slug}"), &auth_hdr, "");
        assert_zero_js(&landing, "/r/<slug>");

        let redeem = call(
            &server,
            addr,
            "POST",
            &format!("/r/{slug}/redeem"),
            &form_hdr,
            "principal_id=alice",
        );
        assert_eq!(
            redeem.status, 303,
            "redeem: {} {}",
            redeem.head, redeem.body
        );
        assert_eq!(
            location_header(&redeem.head),
            Some(format!("/r/{slug}").as_str())
        );
        let landing_after = call(&server, addr, "GET", &format!("/r/{slug}"), &auth_hdr, "");
        assert_zero_js(&landing_after, "/r/<slug> after redeem");
        assert!(
            landing_after.body.contains("Uses: 1/2"),
            "expected Uses: 1/2 after redeem: {}",
            landing_after.body
        );

        let rev = call(
            &server,
            addr,
            "POST",
            "/invites/revoke",
            &form_hdr,
            &format!("invite_id={inv_id}"),
        );
        assert_eq!(rev.status, 303);
        assert_eq!(location_header(&rev.head), Some("/invites"));

        let revoked_landing = call(&server, addr, "GET", &format!("/r/{slug}"), &auth_hdr, "");
        assert_eq!(revoked_landing.status, 410);
        assert!(
            revoked_landing.body.contains("Invite Revoked"),
            "expected Invite Revoked body: {}",
            revoked_landing.body
        );
        assert!(
            !revoked_landing.body.contains("/redeem"),
            "revoked invite must not render redeem form: {}",
            revoked_landing.body
        );
        let rev_lower = revoked_landing.body.to_ascii_lowercase();
        assert!(!rev_lower.contains("<script"));
        assert!(!rev_lower.contains("style="));

        // 5b. Inbox create -> pending -> approve (submitted).
        let in_create = call(
            &server,
            addr,
            "POST",
            "/inbox/create",
            &form_hdr,
            "title=Need+Web+Approval&kind=question&place_id=global",
        );
        assert_eq!(
            in_create.status, 303,
            "inbox/create: {} {}",
            in_create.head, in_create.body
        );
        assert_eq!(location_header(&in_create.head), Some("/inbox"));
        let in_page = call(&server, addr, "GET", "/inbox", &auth_hdr, "");
        assert_zero_js(&in_page, "/inbox after create");
        assert!(in_page.body.contains("Need Web Approval"));
        let req_id = extract_first_between(&in_page.body, "name=\"request_id\" value=\"", "\"")
            .unwrap_or_else(|| panic!("missing request_id in /inbox: {}", in_page.body))
            .to_owned();
        let in_ok = call(
            &server,
            addr,
            "POST",
            "/inbox/respond",
            &form_hdr,
            &format!("request_id={req_id}&decision=submitted"),
        );
        assert_eq!(in_ok.status, 303);
        assert_eq!(location_header(&in_ok.head), Some("/inbox"));
        let in_done = call(&server, addr, "GET", "/inbox", &auth_hdr, "");
        assert_zero_js(&in_done, "/inbox after respond");
        assert!(in_done.body.contains("(submitted)"));

        // 6. Onboarding step 0 + step 2 -> [done], reset=1 -> all [todo].
        for body in ["step=0", "step=2"] {
            let r = call(
                &server,
                addr,
                "POST",
                "/roam/onboarding/step",
                &form_hdr,
                body,
            );
            assert_eq!(r.status, 303);
            assert_eq!(location_header(&r.head), Some("/roam"));
        }
        let home_done = call(&server, addr, "GET", "/roam", &auth_hdr, "");
        assert_zero_js(&home_done, "/roam after steps");
        assert!(
            home_done.body.contains("[done] 1."),
            "step 1 should be done"
        );
        assert!(
            home_done.body.contains("[done] 3."),
            "step 3 should be done"
        );

        let rst = call(
            &server,
            addr,
            "POST",
            "/roam/onboarding/step",
            &form_hdr,
            "reset=1",
        );
        assert_eq!(rst.status, 303);
        let home_rst = call(&server, addr, "GET", "/roam", &auth_hdr, "");
        assert_zero_js(&home_rst, "/roam after reset");
        assert!(
            !home_rst.body.contains("[done]"),
            "onboarding reset should clear done flags"
        );

        // 6b. Fail-closed 400 validation on invalid Roam form values.
        for (path, body) in [
            ("/invites/create", "scope_place_id=global&role=admin"),
            ("/roam/onboarding/step", "step=12"),
            ("/things/create", "title=Bad&place_id=global&kind=bogus"),
            ("/canvas/op", "action=bogus&text=hi"),
            ("/roles/set", "place_id=global&principal_id=u1&role=bogus"),
        ] {
            let bad = call(&server, addr, "POST", path, &form_hdr, body);
            assert_eq!(
                bad.status, 400,
                "expected 400 for {path} ({body}): {} {}",
                bad.head, bad.body
            );
        }

        // 7. Required plugin toggle refuses; optional toggle + apply returns 303 /roam/plugins.
        let req_off = call(
            &server,
            addr,
            "POST",
            "/roam/plugins/toggle",
            &form_hdr,
            "name=srx.auth&enabled=false",
        );
        assert!(
            req_off.status >= 400,
            "required plugin off must fail: {}",
            req_off.status
        );

        let opt_off = call(
            &server,
            addr,
            "POST",
            "/roam/plugins/toggle",
            &form_hdr,
            "name=srx.canvas&enabled=false",
        );
        assert_eq!(opt_off.status, 303);
        assert_eq!(location_header(&opt_off.head), Some("/roam/plugins"));
        let apply = call(&server, addr, "POST", "/roam/plugins/apply", &form_hdr, "");
        assert_eq!(apply.status, 303);
        assert_eq!(location_header(&apply.head), Some("/roam/plugins"));
        let plugins_page = call(&server, addr, "GET", "/roam/plugins", &auth_hdr, "");
        assert_zero_js(&plugins_page, "/roam/plugins diagnostics");
        assert!(
            plugins_page.body.contains("/roam/docs?doc="),
            "missing /roam/docs?doc= links in /roam/plugins"
        );
        let guide = call(
            &server,
            addr,
            "GET",
            "/roam/docs?doc=roam.plugins",
            &auth_hdr,
            "",
        );
        assert_zero_js(&guide, "/roam/docs?doc=roam.plugins");
        assert!(guide.body.contains("Sharbh Roam Plugins"));
        let guide_sec = call(
            &server,
            addr,
            "GET",
            "/roam/docs?doc=roam.plugins&section=Discovery%20%26%20Precedence",
            &auth_hdr,
            "",
        );
        assert_zero_js(
            &guide_sec,
            "/roam/docs?doc=roam.plugins&section=Discovery%20%26%20Precedence",
        );
        assert!(guide_sec.body.contains("Discovery &amp; Precedence"));
        let apps_guide = call(
            &server,
            addr,
            "GET",
            "/roam/docs?doc=roam.apps",
            &auth_hdr,
            "",
        );
        assert_zero_js(&apps_guide, "/roam/docs?doc=roam.apps");
        assert!(apps_guide.body.contains("Sharbh Roam Apps"));
        let places_guide = call(
            &server,
            addr,
            "GET",
            "/roam/docs?doc=roam.places",
            &auth_hdr,
            "",
        );
        assert_zero_js(&places_guide, "/roam/docs?doc=roam.places");
        assert!(places_guide.body.contains("Sharbh Roam Places"));
        let docs_index = call(&server, addr, "GET", "/roam/docs", &auth_hdr, "");
        assert_zero_js(&docs_index, "/roam/docs index");
        assert!(docs_index.body.contains("Plugins Guide"));
        assert!(docs_index.body.contains("Apps Guide"));
        assert!(docs_index.body.contains("Places Guide"));
        assert!(docs_index.body.contains("<a href=\"/\">Settings</a>"));
        assert!(!docs_index.body.contains("doc=index&amp;outline=1"));
        let missing_doc = call(
            &server,
            addr,
            "GET",
            "/roam/docs?doc=nonexistent.plugin",
            &auth_hdr,
            "",
        );
        assert_eq!(missing_doc.status, 404);
        assert!(missing_doc.body.contains("was not found"));
        let md_lower = missing_doc.body.to_ascii_lowercase();
        assert!(!md_lower.contains("<script"));
        assert!(!md_lower.contains("style="));
        let steps_blank = call(&server, addr, "GET", "/steps?session=%20", &auth_hdr, "");
        assert_zero_js(&steps_blank, "/steps?session=%20");
        assert!(steps_blank.body.contains("<code>default</code>"));
        let places_arch = call(
            &server,
            addr,
            "GET",
            "/places?all=0&archived=1",
            &auth_hdr,
            "",
        );
        assert_eq!(places_arch.status, 200);
        assert_zero_js(&places_arch, "/places?all=0&archived=1");
        assert!(places_arch.body.contains("Content First"));
        assert!(places_arch.body.contains("Hide archived"));
        assert!(places_arch.body.contains("all=1&amp;archived=1"));

        // 8. Handoff scrubs fake secret and /search finds marker without the secret.
        let ho = call(
            &server,
            addr,
            "POST",
            "/roam/handoff",
            &form_hdr,
            "session_id=s-web&summary=web-marker+ghp_1234567890abcdefghijklmnopqrstuvwx99",
        );
        assert_eq!(ho.status, 303);
        assert_eq!(location_header(&ho.head), Some("/roam"));
        let search = call(&server, addr, "GET", "/search?q=web-marker", &auth_hdr, "");
        assert_zero_js(&search, "/search?q=web-marker");
        assert!(search.body.contains("web-marker"));
        assert!(!search.body.contains("ghp_1234567890"));
        let search_scoped = call(
            &server,
            addr,
            "GET",
            "/search?q=web-marker&place=global",
            &auth_hdr,
            "",
        );
        assert_zero_js(&search_scoped, "/search?q=web-marker&place=global");

        // 9. Elevation inbox enforces approval_receipt_id for Admin and steps/session-info switchers work.
        let el_create = call(
            &server,
            addr,
            "POST",
            "/inbox/create",
            &form_hdr,
            "title=WebAdminReq&kind=elevation&place_id=global",
        );
        assert_eq!(el_create.status, 303);
        let el_page = call(&server, addr, "GET", "/inbox", &auth_hdr, "");
        assert_zero_js(&el_page, "/inbox elevation");
        assert!(el_page.body.contains("name=\"granted_role\""));
        assert!(el_page.body.contains("name=\"approval_receipt_id\""));
        let el_id = extract_first_between(&el_page.body, "name=\"request_id\" value=\"", "\"")
            .unwrap_or_else(|| panic!("missing elevation request_id: {}", el_page.body))
            .to_owned();
        let el_deny = call(
            &server,
            addr,
            "POST",
            "/inbox/respond",
            &form_hdr,
            &format!("request_id={el_id}&decision=submitted&granted_role=admin"),
        );
        assert!(
            el_deny.status >= 400,
            "admin elevation without receipt must fail: {}",
            el_deny.status
        );
        let el_ok = call(
            &server,
            addr,
            "POST",
            "/inbox/respond",
            &form_hdr,
            &format!(
                "request_id={el_id}&decision=submitted&granted_role=admin&approval_receipt_id=rcpt-web-1"
            ),
        );
        assert_eq!(el_ok.status, 303);
        assert_eq!(location_header(&el_ok.head), Some("/inbox"));

        let steps_sw = call(&server, addr, "GET", "/steps?session=s-web", &auth_hdr, "");
        assert_eq!(steps_sw.status, 200);
        assert_zero_js(&steps_sw, "/steps?session=s-web");
        assert!(steps_sw.body.contains("action=\"/steps\""));
        assert!(steps_sw.body.contains("value=\"s-web\""));

        let info_sw = call(
            &server,
            addr,
            "GET",
            "/session-info?session=s-web",
            &auth_hdr,
            "",
        );
        assert_eq!(info_sw.status, 200);
        assert_zero_js(&info_sw, "/session-info?session=s-web");
        assert!(info_sw.body.contains("action=\"/session-info\""));
        assert!(info_sw.body.contains("value=\"s-web\""));

        let bad_toggle = call(
            &server,
            addr,
            "POST",
            "/roam/plugins/toggle",
            &form_hdr,
            "name=srx.canvas&enabled=bogus",
        );
        assert_eq!(bad_toggle.status, 400);

        let bad_archive = call(
            &server,
            addr,
            "POST",
            "/places/archive",
            &form_hdr,
            "place_id=p-web-1&restore=bogus",
        );
        assert_eq!(bad_archive.status, 400);

        let bad_canvas_place = call(
            &server,
            addr,
            "POST",
            "/canvas/op",
            &form_hdr,
            "place_id=../etc&action=append&tool=text&text=hi",
        );
        assert_eq!(bad_canvas_place.status, 400);

        let bad_inherit = call(
            &server,
            addr,
            "POST",
            "/places/create",
            &form_hdr,
            "title=Bad&inherit_things=bogus",
        );
        assert_eq!(bad_inherit.status, 400);

        let bad_dry_run = call(
            &server,
            addr,
            "POST",
            "/places/move",
            &form_hdr,
            "place_id=p-web-1&target_parent_id=global&dry_run=bogus",
        );
        assert_eq!(bad_dry_run.status, 400);

        let bad_granted_role = call(
            &server,
            addr,
            "POST",
            "/inbox/respond",
            &form_hdr,
            "request_id=r-1&decision=submitted&granted_role=superadmin",
        );
        assert_eq!(bad_granted_role.status, 400);

        let bad_max_uses = call(
            &server,
            addr,
            "POST",
            "/invites/create",
            &form_hdr,
            "scope_place_id=global&role=participant&max_uses=-1",
        );
        assert_eq!(bad_max_uses.status, 400);

        let bad_ttl_secs = call(
            &server,
            addr,
            "POST",
            "/invites/create",
            &form_hdr,
            "scope_place_id=global&role=participant&ttl_secs=abc",
        );
        assert_eq!(bad_ttl_secs.status, 400);

        // A browser cannot add an Authorization header to a form. The Workspace nav
        // form sets the session cookie, and each Roam page gives its forms a CSRF token.
        let nav_body = format!("session_token={}", extract_form_token(&op_page.body));
        let nav = call(&server, addr, "POST", "/roam", &[], &nav_body);
        assert_eq!(nav.status, 303, "roam nav: {} {}", nav.head, nav.body);
        assert_eq!(location_header(&nav.head), Some("/roam"));
        let cookie = extract_first_between(&nav.head, "Set-Cookie: ", ";")
            .unwrap_or_else(|| panic!("missing session cookie: {}", nav.head));
        let browser_hdr = [
            ("Cookie", cookie),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        let places = call(&server, addr, "GET", "/places", &browser_hdr, "");
        assert_zero_js(&places, "/places in a browser");
        let csrf_field = "name=\"csrf_token\" value=\"";
        assert_eq!(
            places.body.matches(csrf_field).count(),
            places.body.matches("<form method=\"post\"").count(),
            "each form needs a CSRF token"
        );
        let csrf = extract_first_between(&places.body, csrf_field, "\"")
            .unwrap_or_else(|| panic!("missing csrf_token: {}", places.body));
        let with_csrf = format!("title=BrowserPlace&csrf_token={csrf}");
        for (body, want) in [
            ("title=BrowserPlace", 403),
            (with_csrf.as_str(), 303),
            // The token is single-use.
            (with_csrf.as_str(), 403),
        ] {
            let resp = call(&server, addr, "POST", "/places/create", &browser_hdr, body);
            assert_eq!(resp.status, want, "{body}: {}", resp.body);
        }
        let after = call(&server, addr, "GET", "/places", &browser_hdr, "");
        assert!(after.body.contains("BrowserPlace"), "{}", after.body);
        // A page without the cookie has no token to send.
        let anonymous = call(&server, addr, "GET", "/places", &[], "");
        assert!(!anonymous.body.contains("csrf_token"));

        // 10. Unified Roam workspace: ?view= dispatch, chat-mode switcher, session creation,
        // Place-scoped coding chat (people mode + @srx mention), search, and steps drawer.
        let view_places = call(&server, addr, "GET", "/roam?view=places", &auth_hdr, "");
        assert_eq!(view_places.status, 303);
        assert_eq!(location_header(&view_places.head), Some("/places"));
        let view_bad = call(&server, addr, "GET", "/roam?view=bogus", &auth_hdr, "");
        assert_eq!(view_bad.status, 400);

        let bad_mode = call(
            &server,
            addr,
            "POST",
            "/roam/chat-mode",
            &form_hdr,
            "mode=bogus",
        );
        assert_eq!(bad_mode.status, 400);
        let people_mode = call(
            &server,
            addr,
            "POST",
            "/roam/chat-mode",
            &form_hdr,
            "mode=people&return_to=/roam%3Fapp%3Dcoding",
        );
        assert_eq!(people_mode.status, 303);

        let new_sess = call(
            &server,
            addr,
            "POST",
            "/roam/session/new",
            &form_hdr,
            "title=Wave41+Session&parent_place_id=global",
        );
        assert_eq!(
            new_sess.status, 303,
            "roam/session/new: {} {}",
            new_sess.head, new_sess.body
        );
        let sess_loc = location_header(&new_sess.head)
            .unwrap_or_else(|| panic!("missing Location from /roam/session/new"))
            .to_owned();
        assert!(sess_loc.starts_with("/roam?app=coding&place="));
        let created_sid = sess_loc
            .split("&session=")
            .nth(1)
            .unwrap_or_else(|| panic!("missing session query in {sess_loc}"))
            .to_owned();

        let msg_people = call(
            &server,
            addr,
            "POST",
            "/roam/chat",
            &form_hdr,
            &format!("session_id={created_sid}&place_id={created_sid}&prompt=hello-people-wave41"),
        );
        assert_eq!(
            msg_people.status, 303,
            "roam/chat people: {} {}",
            msg_people.head, msg_people.body
        );
        let coding_people = call(&server, addr, "GET", &sess_loc, &auth_hdr, "");
        assert_zero_js(&coding_people, "coding people view");
        assert!(coding_people.body.contains("hello-people-wave41"));
        assert!(coding_people.body.contains("mention @srx, @agent, or @pi"));
        assert!(coding_people.body.contains("WebThing"));
        assert!(coding_people.body.contains("[inherited from global]"));

        let search_people = call(
            &server,
            addr,
            "GET",
            "/search?q=hello-people-wave41",
            &auth_hdr,
            "",
        );
        assert_zero_js(&search_people, "search hello-people-wave41");
        assert!(search_people.body.contains("hello-people-wave41"));

        let msg_agent = call(
            &server,
            addr,
            "POST",
            "/roam/chat",
            &form_hdr,
            &format!("session_id={created_sid}&place_id={created_sid}&prompt=%40srx+check-wave41"),
        );
        assert_eq!(
            msg_agent.status, 303,
            "roam/chat @srx: {} {}",
            msg_agent.head, msg_agent.body
        );
        let coding_agent = call(&server, addr, "GET", &sess_loc, &auth_hdr, "");
        assert_zero_js(&coding_agent, "coding agent view");
        assert!(coding_agent.body.contains("check-wave41"));
        assert!(coding_agent.body.contains("Turn "));

        let restore_auto = call(
            &server,
            addr,
            "POST",
            "/roam/chat-mode",
            &form_hdr,
            "mode=auto",
        );
        assert_eq!(restore_auto.status, 303);

        for (route, active_href) in [
            ("/roam/plugins", "href=\"/roam/plugins\""),
            ("/roam/docs", "href=\"/roam/docs\""),
            ("/inbox", "href=\"/inbox\""),
            ("/places", "href=\"/places?place="),
            ("/canvas", "href=\"/canvas?place="),
        ] {
            let page = call(&server, addr, "GET", route, &auth_hdr, "");
            assert_zero_js(&page, route);
            assert!(
                page.body.contains("class=\"roam-shell\""),
                "{route} missing .roam-shell"
            );
            assert!(
                page.body.contains("class=\"roam-sidebar\""),
                "{route} missing .roam-sidebar"
            );
            assert!(
                page.body.contains(&format!(
                    "class=\"roam-tree-item roam-tree-active\" {active_href}"
                )),
                "{route} missing active highlight for {active_href}"
            );
        }
    }
}
