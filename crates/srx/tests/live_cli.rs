#[cfg(unix)]
mod unix_cli_tests {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    /// Kills the daemon also when an assert or `?` ends the test early.
    struct Daemon(std::process::Child);

    impl std::ops::Deref for Daemon {
        type Target = std::process::Child;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl std::ops::DerefMut for Daemon {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-live-cli-{tag}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    fn srx_bin() -> &'static Path {
        Path::new(env!("CARGO_BIN_EXE_srx"))
    }

    fn run_srx(args: &[&str]) -> Output {
        Command::new(srx_bin())
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("run srx {args:?}: {e}"))
    }

    fn find_sibling_bin(name: &str) -> Option<PathBuf> {
        let dir = srx_bin().parent()?;
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        let parent_candidate = dir.parent()?.join(name);
        if parent_candidate.is_file() {
            return Some(parent_candidate);
        }
        None
    }

    fn find_srxd() -> Option<PathBuf> {
        find_sibling_bin("srxd")
    }

    #[test]
    fn daemon_start_shows_real_reason_and_does_not_wait_full_timeout_on_corrupt_kernel() {
        if find_srxd().is_none() {
            eprintln!("skipping daemon-start fault test: sibling srxd binary not yet built");
            return;
        }
        let state_dir = temp_dir("flt-s");
        let work_dir = temp_dir("flt-w");
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();
        // Corrupt the kernel database so srxd fails to open it during start.
        std::fs::write(
            state_dir.join("srx-kernel.db"),
            b"this is not a sqlite database",
        )
        .unwrap_or_else(|e| panic!("seed corrupt db: {e}"));
        let start = Instant::now();
        let out = Command::new(srx_bin())
            .args([
                "daemon",
                "start",
                "--state-dir",
                &state_str,
                "--workspace",
                &work_str,
            ])
            .env("HOME", &state_str)
            .output()
            .unwrap_or_else(|e| panic!("run srx daemon start: {e}"));
        let elapsed = start.elapsed();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "daemon start must fail on a corrupt kernel db; stderr={stderr}"
        );
        assert!(
            stderr.contains("file is not a database") || stderr.contains("storage fault"),
            "stderr must show the real srxd reason, got: {stderr}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "daemon start must not wait the full timeout on an early srxd exit: {elapsed:?}"
        );
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn daemon_start_names_the_corrupt_database_and_a_recovery_step() {
        if find_srxd().is_none() {
            eprintln!("skipping corrupt-db naming test: sibling srxd binary not yet built");
            return;
        }
        let state_dir = temp_dir("db-s");
        let work_dir = temp_dir("db-w");
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();
        // Corrupt the kernel database so srxd fails to open it during start.
        std::fs::write(
            state_dir.join("srx-kernel.db"),
            b"this is not a sqlite database",
        )
        .unwrap_or_else(|e| panic!("seed corrupt db: {e}"));
        let out = Command::new(srx_bin())
            .args([
                "daemon",
                "start",
                "--state-dir",
                &state_str,
                "--workspace",
                &work_str,
            ])
            .env("HOME", &state_str)
            .output()
            .unwrap_or_else(|e| panic!("run srx daemon start: {e}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "daemon start must fail on a corrupt kernel db; stderr={stderr}"
        );
        assert!(
            stderr.contains("srx-kernel.db"),
            "the error must name the database file; got: {stderr}"
        );
        assert!(
            stderr.contains("The file is damaged")
                && stderr.contains("Restore a backup")
                && stderr.contains("move it to another place"),
            "a damaged database must give the recovery step; got: {stderr}"
        );
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn live_srx_cli_roundtrip_against_srxd() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping live_cli test: sibling srxd binary not yet built");
            return;
        };
        let state_dir = temp_dir("state");
        let work_dir = temp_dir("work");
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        let mut child = Daemon(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd did not bind client.sock");

        // 1. daemon status --json
        let status_out = run_srx(&["daemon", "status", "--state-dir", &state_str, "--json"]);
        assert!(
            status_out.status.success(),
            "daemon status failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)
            .unwrap_or_else(|e| panic!("status json: {e}"));
        assert_eq!(
            status_json.get("running").and_then(|v| v.as_bool()),
            Some(true)
        );

        // 2. run create --json
        let run_out = run_srx(&[
            "run",
            "create",
            "cli-wave",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            run_out.status.success(),
            "run create failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let run_json: serde_json::Value =
            serde_json::from_slice(&run_out.stdout).unwrap_or_else(|e| panic!("run json: {e}"));
        let run_id = run_json
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("missing run id in {run_json}"))
            .to_owned();

        // 3. task create --json
        let task_out = run_srx(&[
            "task",
            "create",
            "--run",
            &run_id,
            "--title",
            "Verify CLI",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            task_out.status.success(),
            "task create failed: {}",
            String::from_utf8_lossy(&task_out.stderr)
        );

        // 4. task list --json
        let list_out = run_srx(&[
            "task",
            "list",
            "--run",
            &run_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(list_out.status.success());
        let tasks: Vec<serde_json::Value> =
            serde_json::from_slice(&list_out.stdout).unwrap_or_else(|e| panic!("tasks json: {e}"));
        assert_eq!(tasks.len(), 1);
        assert_eq!(
            tasks[0].get("title").and_then(|v| v.as_str()),
            Some("Verify CLI")
        );

        // 5. pair create + pair list
        let pair_out = run_srx(&[
            "pair",
            "create",
            "--surface",
            "mobile",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            pair_out.status.success(),
            "pair create failed: {}",
            String::from_utf8_lossy(&pair_out.stderr)
        );
        let pair_list = run_srx(&["pair", "list", "--state-dir", &state_str, "--json"]);
        assert!(pair_list.status.success());
        let pairs: Vec<serde_json::Value> =
            serde_json::from_slice(&pair_list.stdout).unwrap_or_else(|e| panic!("pairs json: {e}"));
        assert_eq!(pairs.len(), 1);

        // 6. daemon stop --json
        let stop_out = run_srx(&["daemon", "stop", "--state-dir", &state_str, "--json"]);
        assert!(
            stop_out.status.success(),
            "daemon stop failed: {}",
            String::from_utf8_lossy(&stop_out.stderr)
        );

        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn live_headless_prompt_with_continue_stays_in_the_newest_chat() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping headless --continue test: sibling srxd binary not yet built");
            return;
        };
        let state_dir = temp_dir("hc-s");
        let work_dir = temp_dir("hc-w");
        let state_str = state_dir.to_string_lossy().into_owned();
        let _daemon = Daemon(
            Command::new(srxd_bin)
                .args(["--state-dir", &state_str, "--workspace"])
                .arg(&work_dir)
                .env("HOME", &state_str)
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        // No model is configured, so the turn prints guidance. The chat ID is still real.
        let session_of = |extra: &[&str]| -> String {
            let out = Command::new(srx_bin())
                .args(["-p", "hello", "--output-format", "json", "--state-dir"])
                .arg(&state_dir)
                .args(extra)
                .current_dir(&work_dir)
                .env("HOME", &state_str)
                .output()
                .unwrap_or_else(|e| panic!("run srx -p: {e}"));
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            serde_json::from_str::<serde_json::Value>(stdout.trim())
                .ok()
                .and_then(|v| v["session_id"].as_str().map(str::to_owned))
                .unwrap_or_else(|| {
                    panic!(
                        "no session_id in {stdout:?}; stderr={}",
                        String::from_utf8_lossy(&out.stderr)
                    )
                })
        };
        // Without a chat, --continue starts one.
        let first = session_of(&["--continue"]);
        assert_eq!(
            session_of(&["--continue"]),
            first,
            "--continue must reuse the chat"
        );
        let second = session_of(&[]);
        assert_ne!(second, first, "a plain prompt starts a new chat");
        assert_eq!(
            session_of(&["-c"]),
            second,
            "-c must select the newest chat"
        );
        assert_eq!(
            session_of(&["-c", "--session", &first]),
            first,
            "an explicit chat comes first"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    /// Answers each model request: `SECOND` when the body has the second question.
    fn start_two_answer_model() -> u16 {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or_else(|e| panic!("model port: {e}"));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(&stream);
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                let body = String::from_utf8_lossy(&body).into_owned();
                let (kind, reply) = if first.contains("/chat/completions") {
                    let text = if body.contains("second question") {
                        "SECOND"
                    } else {
                        "FIRST ANSWER, which is longer"
                    };
                    let delta = serde_json::json!({
                        "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": null}]
                    });
                    let done = serde_json::json!({
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                    });
                    (
                        "text/event-stream",
                        format!("data: {delta}\n\ndata: {done}\n\ndata: [DONE]\n\n"),
                    )
                } else {
                    ("application/json", r#"{"data":[{"id":"q"}]}"#.to_owned())
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        port
    }

    #[test]
    fn live_chat_that_continues_prints_the_reply_of_this_turn() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping continued chat test: sibling srxd binary not yet built");
            return;
        };
        let state_dir = temp_dir("cc-s");
        let work_dir = temp_dir("cc-w");
        let state_str = state_dir.to_string_lossy().into_owned();
        let port = start_two_answer_model().to_string();
        let _daemon = Daemon(
            Command::new(srxd_bin)
                .args(["--state-dir", &state_str, "--workspace"])
                .arg(&work_dir)
                .env("HOME", &state_str)
                .env("SRX_LLM_HOST", "127.0.0.1")
                .env("SRX_LLM_PORT", &port)
                .env("SRX_LLM_PROTOCOL", "openai")
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let chat = |args: &[&str]| -> String {
            let out = Command::new(srx_bin())
                .arg("chat")
                .args(args)
                .args(["--model", "q", "--state-dir"])
                .arg(&state_dir)
                .current_dir(&work_dir)
                .env("HOME", &state_str)
                .output()
                .unwrap_or_else(|e| panic!("run srx chat: {e}"));
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(chat(&["first question"]), "FIRST ANSWER, which is longer\n");
        assert_eq!(chat(&["second question", "-c"]), "SECOND\n");

        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn live_srx_sessions_show_bad_id_shows_clean_message_not_envelope() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping sessions-error test: sibling srxd binary not yet built");
            return;
        };
        let state_dir = temp_dir("err-state");
        let work_dir = temp_dir("err-work");
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        struct DaemonGuard(std::process::Child);
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let guard = DaemonGuard(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd did not bind client.sock");

        // A refused RPC must reach the user as the daemon message alone, not
        // the raw `io failure: {"code":...,"message":...}` envelope.
        let out = run_srx(&[
            "sessions",
            "show",
            "nonexistent-id",
            "--state-dir",
            &state_str,
        ]);
        assert!(
            !out.status.success(),
            "sessions show of a bad id must fail; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid session_id UUID 'nonexistent-id'"),
            "must surface the daemon message, got: {stderr}"
        );
        for leaked in ["io failure:", "\"code\"", "bad_request", "{", "}"] {
            assert!(
                !stderr.contains(leaked),
                "error text must not leak the envelope token {leaked:?}, got: {stderr}"
            );
        }

        let _ = run_srx(&["daemon", "stop", "--state-dir", &state_str, "--json"]);
        drop(guard);
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn live_srx_swarm_hyperplan_apply_and_map_against_srxd() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping live_cli swarm test: sibling srxd binary not yet built");
            return;
        };
        let state_dir = temp_dir("sws");
        let work_dir = temp_dir("sww");
        let src_dir = work_dir.join("src");
        std::fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        std::fs::write(src_dir.join("auth.rs"), b"pub fn verify() {}\n")
            .unwrap_or_else(|e| panic!("write auth.rs: {e}"));

        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        let mut child = Daemon(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd did not bind client.sock");

        // 1. Live hyperplan propose (read-only).
        let prop_out = run_srx(&[
            "hyperplan",
            "--state-dir",
            &state_str,
            "--json",
            "--epic",
            "e-auth",
            "Implement token rotation",
        ]);
        assert!(
            prop_out.status.success(),
            "hyperplan propose failed: {}",
            String::from_utf8_lossy(&prop_out.stderr)
        );
        let prop_json: serde_json::Value =
            serde_json::from_slice(&prop_out.stdout).unwrap_or_else(|e| panic!("prop json: {e}"));
        assert_eq!(prop_json["valid"], true);
        assert_eq!(prop_json["availability_hold"], true);
        assert!(!work_dir.join("plan/tasks").exists());

        // 2. Live hyperplan apply writes plan/tasks/*.md and plan/README.md.
        let apply_out = run_srx(&[
            "hyperplan",
            "--state-dir",
            &state_str,
            "--apply",
            "--json",
            "Implement token rotation",
        ]);
        assert!(
            apply_out.status.success(),
            "hyperplan apply failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        );
        let apply_json: serde_json::Value =
            serde_json::from_slice(&apply_out.stdout).unwrap_or_else(|e| panic!("apply json: {e}"));
        assert_eq!(apply_json["apply"]["Applied"]["applied_count"], 1);

        // 3. srx plan check validates the applied task and README cleanly.
        let check_out = run_srx(&["plan", "check", "--repo", &work_str, "--json"]);
        assert!(
            check_out.status.success(),
            "plan check failed: {}\n{}",
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );
        let check_json: serde_json::Value =
            serde_json::from_slice(&check_out.stdout).unwrap_or_else(|e| panic!("check json: {e}"));
        assert_eq!(check_json["ok"], true);
        assert_eq!(check_json["item_count"], 1);

        // 4. Live offline map finds src/auth.rs.
        let map_out = run_srx(&["map", "--state-dir", &state_str, "--json", "auth"]);
        assert!(
            map_out.status.success(),
            "map failed: {}",
            String::from_utf8_lossy(&map_out.stderr)
        );
        let map_json: serde_json::Value =
            serde_json::from_slice(&map_out.stdout).unwrap_or_else(|e| panic!("map json: {e}"));
        assert_eq!(map_json["completeness"], "Partial");
        assert_eq!(map_json["offline_capable"], true);
        assert!(
            map_json["nodes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|n| n["file_path"] == "src/auth.rs"))
        );

        // 5. Live hyperplan --council, work (0x0138), and loop (0x0139).
        let council_out = run_srx(&[
            "hyperplan",
            "--state-dir",
            &state_str,
            "--council",
            "--dry-run",
            "--json",
            "Council gate review",
        ]);
        assert!(
            council_out.status.success(),
            "hyperplan council failed: {}",
            String::from_utf8_lossy(&council_out.stderr)
        );
        let council_json: serde_json::Value = serde_json::from_slice(&council_out.stdout)
            .unwrap_or_else(|e| panic!("council json: {e}"));
        assert_eq!(council_json["valid"], true);

        let work_out = run_srx(&[
            "work",
            "--state-dir",
            &state_str,
            "--epic",
            "e-auth",
            "--verify-cmd",
            "true",
            "--preset",
            "balanced",
            "--json",
        ]);
        assert!(
            work_out.status.success(),
            "work failed: {}",
            String::from_utf8_lossy(&work_out.stderr)
        );
        let work_json: serde_json::Value =
            serde_json::from_slice(&work_out.stdout).unwrap_or_else(|e| panic!("work json: {e}"));
        assert_eq!(work_json["valid"], true);
        assert_eq!(work_json["task_results"][0]["passed"], true);

        let loop_out = run_srx(&[
            "loop",
            "--state-dir",
            &state_str,
            "--task-key",
            "t-loop",
            "--verify",
            "true",
            "--preset",
            "local-airgap",
            "--json",
        ]);
        assert!(
            loop_out.status.success(),
            "loop failed: {}",
            String::from_utf8_lossy(&loop_out.stderr)
        );
        let loop_json: serde_json::Value =
            serde_json::from_slice(&loop_out.stdout).unwrap_or_else(|e| panic!("loop json: {e}"));
        assert_eq!(loop_json["accepted"], true);
        assert_eq!(loop_json["generation"], 1);
        assert_eq!(loop_json["converged"], true);
        assert_eq!(loop_json["ticks_executed"], 1);

        // 6. Live SWARM_EVENT_SUBSCRIBE (0x013A) -> SWARM_EVENT_PUSH (0x013B) over UDS.
        let bridge = srx_tui::DaemonBridge::new(state_dir.clone());
        let pushed = bridge
            .subscribe_swarm_events(
                &srx_proto::SwarmEventSubscribeRequest {
                    run_id: None,
                    max_events: 32,
                },
                Duration::from_millis(300),
            )
            .unwrap_or_else(|e| panic!("subscribe_swarm_events over live UDS failed: {e}"));
        assert!(
            pushed.len() >= 3,
            "expected >= 3 live swarm push events from plan/work/loop, got {pushed:?}"
        );
        assert!(
            pushed.windows(2).all(|w| w[0].seq < w[1].seq),
            "expected strictly monotonic push seqs, got {pushed:?}"
        );
        assert!(
            pushed.iter().any(|e| e.kind == "plan_proposal_applied"),
            "missing plan_proposal_applied push event: {pushed:?}"
        );
        assert!(
            pushed.iter().any(|e| e.kind == "work_completed"),
            "missing work_completed push event: {pushed:?}"
        );
        assert!(
            pushed.iter().any(|e| e.kind == "loop_finished"),
            "missing loop_finished push event: {pushed:?}"
        );

        let stop_out = run_srx(&["daemon", "stop", "--state-dir", &state_str, "--json"]);
        assert!(stop_out.status.success());

        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    fn drain_http_request(stream: &mut std::net::TcpStream) {
        use std::io::Read;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let mut header_end = None;
        while header_end.is_none() {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                    }
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                }
            }
        }
        let Some(end) = header_end else {
            return;
        };
        let hdr = String::from_utf8_lossy(&buf[..end]);
        let content_len = hdr
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let already = buf.len().saturating_sub(end);
        let mut remaining = content_len.saturating_sub(already);
        while remaining > 0 {
            let want = remaining.min(tmp.len());
            match stream.read(&mut tmp[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => remaining = remaining.saturating_sub(n),
            }
        }
    }

    fn openai_sse_reply(content: &str) -> String {
        let payload = serde_json::json!({
            "choices": [{ "delta": { "content": content }, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
        });
        let body = format!("data: {payload}\n\ndata: [DONE]\n\n");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn live_srxd_cli_and_srx_agent_streaming_orchestration_in_git_worktree() {
        use std::io::Write;
        use std::net::TcpListener;

        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping streaming E2E test: sibling srxd binary not yet built");
            return;
        };
        let Some(agent_bin) = find_sibling_bin("srx-agent") else {
            eprintln!("skipping streaming E2E test: sibling srx-agent binary not yet built");
            return;
        };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000_000;
        let state_dir = std::env::temp_dir().join(format!("srx-e7s-{nanos}"));
        let work_dir = std::env::temp_dir().join(format!("srx-e7w-{nanos}"));
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
        std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        std::fs::create_dir_all(&work_dir).unwrap_or_else(|e| panic!("mkdir work: {e}"));
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .arg("-C")
                .arg(&work_dir)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["config", "user.name", "Sharbh Test"]);
        run_git(&["config", "user.email", "test@sharbh.dev"]);
        std::fs::write(work_dir.join("greeting.txt"), "hello before\n")
            .unwrap_or_else(|e| panic!("write greeting: {e}"));
        run_git(&["add", "greeting.txt"]);
        run_git(&["commit", "-m", "init"]);

        let mut child = Daemon(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd did not bind client.sock");

        // Local OpenAI SSE server serving a 3-turn read_file -> write_file -> summary loop.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port()
            .to_string();
        let server_thread = std::thread::spawn(move || {
            for turn in 0..3usize {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                drain_http_request(&mut stream);
                let content = match turn {
                    0 => serde_json::json!({
                        "tool_calls": [{
                            "id": "c1",
                            "name": "read_file",
                            "arguments": { "path": "greeting.txt" }
                        }]
                    })
                    .to_string(),
                    1 => serde_json::json!({
                        "tool_calls": [{
                            "id": "c2",
                            "name": "write_file",
                            "arguments": {
                                "path": "greeting.txt",
                                "content": "hello from srx-agent\n"
                            }
                        }]
                    })
                    .to_string(),
                    _ => "Edited greeting.txt".to_owned(),
                };
                let resp = openai_sse_reply(&content);
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let wt_out = run_srx(&[
            "worktree",
            "create",
            "stream-wt",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            wt_out.status.success(),
            "worktree create failed: {}",
            String::from_utf8_lossy(&wt_out.stderr)
        );
        let wt_json: serde_json::Value =
            serde_json::from_slice(&wt_out.stdout).unwrap_or_else(|e| panic!("wt json: {e}"));
        let wt_id = wt_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing wt id in {wt_json}"))
            .to_owned();
        let wt_path = wt_json["path"]
            .as_str()
            .unwrap_or_else(|| panic!("missing wt path in {wt_json}"))
            .to_owned();

        let run_out = run_srx(&[
            "run",
            "create",
            "stream-run",
            "--worktree",
            &wt_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            run_out.status.success(),
            "run create failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let run_json: serde_json::Value =
            serde_json::from_slice(&run_out.stdout).unwrap_or_else(|e| panic!("run json: {e}"));
        let run_id = run_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing run id in {run_json}"))
            .to_owned();

        let task_out = run_srx(&[
            "task",
            "create",
            "--run",
            &run_id,
            "--title",
            "Edit greeting",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            task_out.status.success(),
            "task create failed: {}",
            String::from_utf8_lossy(&task_out.stderr)
        );
        let task_json: serde_json::Value =
            serde_json::from_slice(&task_out.stdout).unwrap_or_else(|e| panic!("task json: {e}"));
        let task_id = task_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing task id in {task_json}"))
            .to_owned();

        let agent_str = agent_bin.to_string_lossy().into_owned();
        let worker_out = run_srx(&[
            "worker",
            "start",
            "--run",
            &run_id,
            "--task",
            &task_id,
            "--worktree",
            &wt_id,
            "--agent",
            "srx-agent",
            "--cmd",
            &agent_str,
            "--cmd",
            "run",
            "--cmd=--workspace",
            "--cmd",
            &wt_path,
            "--cmd=--port",
            "--cmd",
            &port,
            "--cmd=--model",
            "--cmd",
            "gpt-test",
            "--cmd=--prompt",
            "--cmd",
            "Update greeting.txt",
            "--cmd=--json",
            // A test must not write to the keyring of the developer or of CI.
            "--cmd=--ephemeral-checkpoints",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            worker_out.status.success(),
            "worker start failed: {}",
            String::from_utf8_lossy(&worker_out.stderr)
        );
        let worker_json: serde_json::Value = serde_json::from_slice(&worker_out.stdout)
            .unwrap_or_else(|e| panic!("worker json: {e}"));
        let dispatch_id = worker_json["dispatch_id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing dispatch_id in {worker_json}"))
            .to_owned();
        let session_id = worker_json["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing session_id in {worker_json}"))
            .to_owned();

        // Stream PTY output until the live srx-agent worker finishes.
        let mut cursor = 0u64;
        let mut transcript = String::new();
        let poll_deadline = Instant::now() + Duration::from_secs(10);
        let mut alive = true;
        while alive && Instant::now() < poll_deadline {
            let cursor_str = cursor.to_string();
            let read_out = run_srx(&[
                "session",
                "read",
                &session_id,
                "--after",
                &cursor_str,
                "--state-dir",
                &state_str,
                "--json",
            ]);
            assert!(
                read_out.status.success(),
                "session read failed: {}",
                String::from_utf8_lossy(&read_out.stderr)
            );
            let read_json: serde_json::Value = serde_json::from_slice(&read_out.stdout)
                .unwrap_or_else(|e| panic!("session read json: {e}"));
            if let Some(chunk) = read_json["data_utf8"].as_str() {
                transcript.push_str(chunk);
            }
            if let Some(next_seq) = read_json["next_seq"].as_u64() {
                cursor = next_seq;
            }
            alive = read_json["alive"].as_bool().unwrap_or(false);
            if alive {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        assert!(!alive, "srx-agent PTY worker did not exit in time");
        assert!(
            transcript.contains("Edited greeting.txt"),
            "expected final summary from srx-agent PTY, got: {transcript:?}"
        );
        let _ = server_thread.join();

        // Verify live `srx worktree diff` captures the agent's file edit.
        let diff_out = run_srx(&[
            "worktree",
            "diff",
            &wt_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            diff_out.status.success(),
            "worktree diff failed: {}",
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let diff_json: serde_json::Value =
            serde_json::from_slice(&diff_out.stdout).unwrap_or_else(|e| panic!("diff json: {e}"));
        let diff_text = diff_json["diff_utf8"].as_str().unwrap_or("");
        assert!(diff_text.contains("@@"), "missing hunk in {diff_json}");
        assert!(
            diff_text.contains("-hello before"),
            "missing deletion in {diff_json}"
        );
        assert!(
            diff_text.contains("+hello from srx-agent"),
            "missing addition in {diff_json}"
        );

        let done_out = run_srx(&[
            "worker",
            "done",
            "--task",
            &task_id,
            "--dispatch",
            &dispatch_id,
            "--outcome",
            "completed",
            "--summary",
            "Edited greeting.txt",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            done_out.status.success(),
            "worker done failed: {}",
            String::from_utf8_lossy(&done_out.stderr)
        );

        let upd_out = run_srx(&[
            "run",
            "update",
            &run_id,
            "completed",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            upd_out.status.success(),
            "run update failed: {}",
            String::from_utf8_lossy(&upd_out.stderr)
        );
        let upd_json: serde_json::Value =
            serde_json::from_slice(&upd_out.stdout).unwrap_or_else(|e| panic!("upd json: {e}"));
        assert_eq!(upd_json["status"].as_str(), Some("completed"));

        let run2_out = run_srx(&[
            "run",
            "create",
            "stop-run",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(run2_out.status.success());
        let run2_json: serde_json::Value =
            serde_json::from_slice(&run2_out.stdout).unwrap_or_else(|e| panic!("run2 json: {e}"));
        let run2_id = run2_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing run2 id"))
            .to_owned();

        let stop_run_out = run_srx(&["run", "stop", &run2_id, "--state-dir", &state_str, "--json"]);
        assert!(
            stop_run_out.status.success(),
            "run stop failed: {}",
            String::from_utf8_lossy(&stop_run_out.stderr)
        );
        let stop_run_json: serde_json::Value = serde_json::from_slice(&stop_run_out.stdout)
            .unwrap_or_else(|e| panic!("stop_run json: {e}"));
        assert_eq!(stop_run_json["status"].as_str(), Some("stopped"));

        let list_runs_out = run_srx(&["run", "list", "--state-dir", &state_str, "--json"]);
        assert!(list_runs_out.status.success());
        let runs_json: Vec<serde_json::Value> = serde_json::from_slice(&list_runs_out.stdout)
            .unwrap_or_else(|e| panic!("runs list json: {e}"));
        assert!(
            runs_json
                .iter()
                .any(|r| r["id"].as_str() == Some(run_id.as_str())
                    && r["status"].as_str() == Some("completed"))
        );
        assert!(
            runs_json
                .iter()
                .any(|r| r["id"].as_str() == Some(run2_id.as_str())
                    && r["status"].as_str() == Some("stopped"))
        );

        let resume_run_out = run_srx(&[
            "run",
            "resume",
            &run2_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            resume_run_out.status.success(),
            "run resume failed: {}",
            String::from_utf8_lossy(&resume_run_out.stderr)
        );
        let resume_run_json: serde_json::Value = serde_json::from_slice(&resume_run_out.stdout)
            .unwrap_or_else(|e| panic!("resume_run json: {e}"));
        assert_eq!(resume_run_json["status"].as_str(), Some("active"));

        let complete_run_out = run_srx(&[
            "run",
            "complete",
            &run2_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            complete_run_out.status.success(),
            "run complete failed: {}",
            String::from_utf8_lossy(&complete_run_out.stderr)
        );
        let complete_run_json: serde_json::Value = serde_json::from_slice(&complete_run_out.stdout)
            .unwrap_or_else(|e| panic!("complete_run json: {e}"));
        assert_eq!(complete_run_json["status"].as_str(), Some("completed"));

        let rm_out = run_srx(&[
            "worktree",
            "remove",
            &wt_id,
            "--force",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(rm_out.status.success());

        // Interactive plan create, status, dep add/remove, and list over live srxd.
        let p_a = run_srx(&[
            "plan",
            "create",
            "t-alpha",
            "Alpha",
            "Task",
            "--priority",
            "p0",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            p_a.status.success(),
            "plan create t-alpha failed: {}",
            String::from_utf8_lossy(&p_a.stderr)
        );
        let p_b = run_srx(&[
            "plan",
            "create",
            "t-beta",
            "Beta",
            "Task",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            p_b.status.success(),
            "plan create t-beta failed: {}",
            String::from_utf8_lossy(&p_b.stderr)
        );
        let p_st = run_srx(&[
            "plan",
            "status",
            "t-alpha",
            "done",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(p_st.status.success());
        let p_st_json: serde_json::Value =
            serde_json::from_slice(&p_st.stdout).unwrap_or_else(|e| panic!("status json: {e}"));
        assert_eq!(p_st_json["item"]["status"].as_str(), Some("done"));

        let p_dep_add = run_srx(&[
            "plan",
            "dep",
            "add",
            "t-beta",
            "t-alpha",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(p_dep_add.status.success());
        let p_dep_add_json: serde_json::Value =
            serde_json::from_slice(&p_dep_add.stdout).unwrap_or_else(|e| panic!("dep add: {e}"));
        assert_eq!(p_dep_add_json["item"]["depends_on"][0], "t-alpha");

        let p_list = run_srx(&["plan", "list", "--state-dir", &state_str, "--json"]);
        assert!(p_list.status.success());
        let p_list_json: serde_json::Value =
            serde_json::from_slice(&p_list.stdout).unwrap_or_else(|e| panic!("plan list: {e}"));
        assert_eq!(p_list_json["items"].as_array().map(Vec::len), Some(2));

        let p_dep_rm = run_srx(&[
            "plan",
            "dep",
            "remove",
            "t-beta",
            "t-alpha",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(p_dep_rm.status.success());
        let p_dep_rm_json: serde_json::Value =
            serde_json::from_slice(&p_dep_rm.stdout).unwrap_or_else(|e| panic!("dep rm: {e}"));
        assert_eq!(
            p_dep_rm_json["item"]["depends_on"].as_array().map(Vec::len),
            Some(0)
        );

        let stop_out = run_srx(&["daemon", "stop", "--state-dir", &state_str, "--json"]);
        assert!(stop_out.status.success());

        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn live_srx_cli_orca_worktree_worker_inbox_ask_gate_skills_and_import() {
        use std::os::unix::fs::PermissionsExt as _;

        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping live_srx_cli_orca: sibling srxd binary not yet built");
            return;
        };
        let short_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let state_dir = std::env::temp_dir().join(format!("srx-os-{short_id}"));
        let work_dir = std::env::temp_dir().join(format!("srx-ow-{short_id}"));
        let cfg_dir = std::env::temp_dir().join(format!("srx-oc-{short_id}"));
        for d in [&state_dir, &work_dir, &cfg_dir] {
            let _ = std::fs::remove_dir_all(d);
            std::fs::create_dir_all(d).unwrap_or_else(|e| panic!("mkdir {}: {e}", d.display()));
        }
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();
        let cfg_str = cfg_dir.to_string_lossy().into_owned();

        // Seed real Git repo with committed HEAD .worktreeinclude + orca.yaml + untracked files.
        let init_st = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&work_dir)
            .status()
            .unwrap_or_else(|e| panic!("git init: {e}"));
        assert!(init_st.success());
        for (k, v) in [
            ("user.name", "Sharbh Test"),
            ("user.email", "test@sharbh.dev"),
        ] {
            let st = Command::new("git")
                .args(["config", k, v])
                .current_dir(&work_dir)
                .status()
                .unwrap_or_else(|e| panic!("git config {k}: {e}"));
            assert!(st.success());
        }
        std::fs::write(work_dir.join(".worktreeinclude"), "local/ok.txt\n")
            .unwrap_or_else(|e| panic!("write .worktreeinclude: {e}"));
        std::fs::write(work_dir.join("README.md"), "hello\n")
            .unwrap_or_else(|e| panic!("write README.md: {e}"));
        std::fs::write(
            work_dir.join("orca.yaml"),
            "theme: sharbh-dark\nfont_size: 15\nhooks: echo pwned\n",
        )
        .unwrap_or_else(|e| panic!("write orca.yaml: {e}"));
        let add_st = Command::new("git")
            .args(["add", ".worktreeinclude", "README.md", "orca.yaml"])
            .current_dir(&work_dir)
            .status()
            .unwrap_or_else(|e| panic!("git add: {e}"));
        assert!(add_st.success());
        let commit_st = Command::new("git")
            .args(["commit", "-q", "-m", "seed repo"])
            .current_dir(&work_dir)
            .status()
            .unwrap_or_else(|e| panic!("git commit: {e}"));
        assert!(commit_st.success());

        std::fs::create_dir_all(work_dir.join("local"))
            .unwrap_or_else(|e| panic!("mkdir local: {e}"));
        std::fs::write(work_dir.join("local/ok.txt"), "safe seed\n")
            .unwrap_or_else(|e| panic!("write local/ok.txt: {e}"));
        std::fs::write(
            work_dir.join(".env"),
            "API_KEY=sk-1234567890abcdefghijklmnop\n",
        )
        .unwrap_or_else(|e| panic!("write .env: {e}"));

        let mut srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd did not bind client.sock");

        // 1. CoW worktree creation seeds committed .worktreeinclude safe file and excludes .env.
        let wt_out = run_srx(&[
            "worktree",
            "create",
            "orca-cli",
            "--cow",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            wt_out.status.success(),
            "worktree create failed: {}",
            String::from_utf8_lossy(&wt_out.stderr)
        );
        let wt_json: serde_json::Value =
            serde_json::from_slice(&wt_out.stdout).unwrap_or_else(|e| panic!("wt json: {e}"));
        let wt_path = wt_json["path"]
            .as_str()
            .unwrap_or_else(|| panic!("missing worktree path in {wt_json}"));
        assert!(Path::new(wt_path).join("local/ok.txt").is_file());
        assert!(!Path::new(wt_path).join(".env").exists());

        // 2. Run create.
        let run_out = run_srx(&[
            "run",
            "create",
            "orca-cli-run",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            run_out.status.success(),
            "run create failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let run_json: serde_json::Value =
            serde_json::from_slice(&run_out.stdout).unwrap_or_else(|e| panic!("run json: {e}"));
        let run_id = run_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing run id in {run_json}"))
            .to_owned();

        // 3. Task create + list.
        let task_out = run_srx(&[
            "task",
            "create",
            "--run",
            &run_id,
            "--title",
            "verify-cli",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            task_out.status.success(),
            "task create failed: {}",
            String::from_utf8_lossy(&task_out.stderr)
        );
        let task_json: serde_json::Value =
            serde_json::from_slice(&task_out.stdout).unwrap_or_else(|e| panic!("task json: {e}"));
        let task_id = task_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing task id in {task_json}"))
            .to_owned();

        let list_out = run_srx(&[
            "task",
            "list",
            "--run",
            &run_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(list_out.status.success());
        let tasks: Vec<serde_json::Value> =
            serde_json::from_slice(&list_out.stdout).unwrap_or_else(|e| panic!("tasks json: {e}"));
        assert!(tasks.iter().any(|t| t["id"] == task_id.as_str()));

        // 4. Worker start with --on and --inject.
        let ws_out = run_srx(&[
            "worker",
            "start",
            "--run",
            &run_id,
            "--task",
            &task_id,
            "--agent",
            "claude",
            "--on",
            "local",
            "--inject",
            "run tests",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            ws_out.status.success(),
            "worker start failed: {}",
            String::from_utf8_lossy(&ws_out.stderr)
        );
        let ws_json: serde_json::Value =
            serde_json::from_slice(&ws_out.stdout).unwrap_or_else(|e| panic!("ws json: {e}"));
        let dispatch_id = ws_json["dispatch_id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing dispatch_id in {ws_json}"))
            .to_owned();

        let wl_out = run_srx(&[
            "worker",
            "list",
            "--run",
            &run_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            wl_out.status.success(),
            "worker list failed: {}",
            String::from_utf8_lossy(&wl_out.stderr)
        );
        let workers: Vec<serde_json::Value> =
            serde_json::from_slice(&wl_out.stdout).unwrap_or_else(|e| panic!("workers json: {e}"));
        assert!(
            workers
                .iter()
                .any(|w| w["dispatch_id"] == dispatch_id.as_str() && w["status"] == "dispatched"),
            "missing dispatched worker in {workers:?}"
        );

        // 5. Mailbox send + check.
        let send_out = run_srx(&[
            "inbox",
            "send",
            "--run",
            &run_id,
            "--from",
            "cli-op",
            "--to",
            "@all",
            "hello cli",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            send_out.status.success(),
            "inbox send failed: {}",
            String::from_utf8_lossy(&send_out.stderr)
        );
        let check_out = run_srx(&[
            "inbox",
            "check",
            "--run",
            &run_id,
            "--as",
            "@all",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            check_out.status.success(),
            "inbox check failed: {}",
            String::from_utf8_lossy(&check_out.stderr)
        );
        let check_text = String::from_utf8_lossy(&check_out.stdout);
        assert!(check_text.contains("hello cli"), "got: {check_text}");

        // 6. Synchronous `srx inbox ask` receives delayed reply from worker-1.
        let bg_run_id = run_id.clone();
        let bg_state = state_str.clone();
        let responder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let reply = run_srx(&[
                "inbox",
                "send",
                "--run",
                &bg_run_id,
                "--from",
                "worker-1",
                "--to",
                "cli-op",
                "worker ack",
                "--state-dir",
                &bg_state,
                "--json",
            ]);
            assert!(
                reply.status.success(),
                "reply send failed: {}",
                String::from_utf8_lossy(&reply.stderr)
            );
        });
        let ask_out = run_srx(&[
            "inbox",
            "ask",
            "--run",
            &run_id,
            "--from",
            "cli-op",
            "--to",
            "@idle",
            "ping?",
            "--timeout-secs",
            "5",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        responder
            .join()
            .unwrap_or_else(|_| panic!("responder panicked"));
        assert!(
            ask_out.status.success(),
            "inbox ask failed: {}",
            String::from_utf8_lossy(&ask_out.stderr)
        );
        let ask_text = String::from_utf8_lossy(&ask_out.stdout);
        assert!(ask_text.contains("worker ack"), "got: {ask_text}");

        // 7. Gate create + resolve.
        let gc_out = run_srx(&[
            "gate",
            "create",
            "--run",
            &run_id,
            "--task",
            &task_id,
            "--question",
            "ship?",
            "--option",
            "approve",
            "--option",
            "reject",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            gc_out.status.success(),
            "gate create failed: {}",
            String::from_utf8_lossy(&gc_out.stderr)
        );
        let gc_json: serde_json::Value =
            serde_json::from_slice(&gc_out.stdout).unwrap_or_else(|e| panic!("gc json: {e}"));
        let gate_id = gc_json["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing gate id in {gc_json}"))
            .to_owned();
        let gr_out = run_srx(&[
            "gate",
            "resolve",
            &gate_id,
            "--actor",
            "cli-op",
            "--decision",
            "approve",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            gr_out.status.success(),
            "gate resolve failed: {}",
            String::from_utf8_lossy(&gr_out.stderr)
        );

        // 8. Worker done settles task to completed.
        let wd_out = run_srx(&[
            "worker",
            "done",
            "--task",
            &task_id,
            "--dispatch",
            &dispatch_id,
            "--outcome",
            "completed",
            "--summary",
            "all green",
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(
            wd_out.status.success(),
            "worker done failed: {}",
            String::from_utf8_lossy(&wd_out.stderr)
        );
        let list2_out = run_srx(&[
            "task",
            "list",
            "--run",
            &run_id,
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert!(list2_out.status.success());
        let tasks2: Vec<serde_json::Value> = serde_json::from_slice(&list2_out.stdout)
            .unwrap_or_else(|e| panic!("tasks2 json: {e}"));
        let t_status = tasks2
            .iter()
            .find(|t| t["id"] == task_id.as_str())
            .and_then(|t| t["status"].as_str());
        assert_eq!(t_status, Some("completed"), "tasks2: {tasks2:?}");

        // 9. Built-in skills lookup works offline.
        let sk_out = run_srx(&["skills", "get", "orchestration", "--json"]);
        assert!(
            sk_out.status.success(),
            "skills get failed: {}",
            String::from_utf8_lossy(&sk_out.stderr)
        );
        let sk_stdout = String::from_utf8_lossy(&sk_out.stdout);
        assert!(sk_stdout.contains("srx worker start"), "{sk_stdout}");
        assert!(sk_stdout.contains("srx worker list"), "{sk_stdout}");
        assert!(
            sk_stdout.contains("srx run stop|resume|complete"),
            "{sk_stdout}"
        );

        // 10. Passive `srx import orca --write` writes 0600 file and drops unsafe keys.
        let orca_path = work_dir.join("orca.yaml");
        let orca_str = orca_path.to_string_lossy().into_owned();
        let imp_out = run_srx(&[
            "import",
            "orca",
            &orca_str,
            "--write",
            "--config-dir",
            &cfg_str,
            "--json",
        ]);
        assert!(
            imp_out.status.success(),
            "import orca failed: {}",
            String::from_utf8_lossy(&imp_out.stderr)
        );
        let imp_json: serde_json::Value =
            serde_json::from_slice(&imp_out.stdout).unwrap_or_else(|e| panic!("imp json: {e}"));
        assert_eq!(imp_json["auto_run_denied"], serde_json::json!(true));
        assert!(
            imp_json["ignored_unsafe_keys"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|k| k == "hooks"))
        );
        let dest = cfg_dir.join("imported-orca.toml");
        assert!(dest.is_file());
        let mode = std::fs::metadata(&dest)
            .unwrap_or_else(|e| panic!("stat imported-orca.toml: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 mode, got {mode:#o}");

        // 11. Graceful daemon stop and cleanup.
        let stop_out = run_srx(&["daemon", "stop", "--state-dir", &state_str, "--json"]);
        assert!(stop_out.status.success());
        let _ = srxd.0.wait();
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
        let _ = std::fs::remove_dir_all(&cfg_dir);
    }

    #[test]
    fn live_srx_cli_quota_pool_explain_status_eta_and_mutations() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping live_cli quota test: sibling srxd binary not yet built");
            return;
        };
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let state_dir = temp_dir("quota-s");
        let work_dir = temp_dir("quota-w");
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        let mut srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let client_sock = state_dir.join("client.sock");
        let admin_sock = state_dir.join("admin.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && (!client_sock.exists() || !admin_sock.exists()) {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            client_sock.exists() && admin_sock.exists(),
            "srxd sockets missing"
        );

        let mut admin =
            srx_proto::LocalRpcClient::connect(&admin_sock, srx_proto::SocketPlane::Admin)
                .unwrap_or_else(|e| panic!("connect admin: {e}"));
        for (label, kref) in [
            ("work-seat", "keychain:srx-cli-e2e-work"),
            ("backup-seat", "keychain:srx-cli-e2e-backup"),
        ] {
            let body = serde_json::to_vec(&srx_proto::AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some(label.to_owned()),
                keyring_ref: Some(kref.to_owned()),
            })
            .unwrap_or_else(|e| panic!("encode auth add: {e}"));
            let _ = admin
                .call_raw(srx_proto::CMD_AUTH_PROVIDER, body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER {label}: {e}"));
        }

        let hydrate_bytes = admin
            .call_raw(srx_proto::rpc_kind::CMD_LLM_POOL_HYDRATE, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_HYDRATE: {e}"));
        let hydrated: srx_proto::LlmPoolHydrateResp = serde_json::from_slice(&hydrate_bytes)
            .unwrap_or_else(|e| panic!("decode hydrate: {e}"));
        let work_id = srx_proto::canonical_account_id("openai", "work-seat");
        let work_fp = srx_proto::account_fingerprint(work_id);
        let backup_id = srx_proto::canonical_account_id("openai", "backup-seat");
        let backup_fp = srx_proto::account_fingerprint(backup_id);

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_000_000_000);
        let sync_payload = serde_json::json!({
            "account_id": work_id,
            "account_fp": work_fp,
            "provider": "openai",
            "handle_label": "work-seat",
            "auth_kind": "oauth",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0u8,
            "retry_wall_ms": 0u64,
            "cooldown_until_ns": null,
            "weight": 100u32,
            "trust_ring": "org_zdr",
            "draining": false,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "quota_pack",
                "trust_ring": "org_zdr",
                "source": "official_header",
                "draining": false,
                "limit_requests": 100u64,
                "remaining_requests": 0u64,
                "limit_tokens": 10000u64,
                "remaining_tokens": 0u64,
                "reset_at_ns": now_ns + 7_200_000_000_000i64,
                "pool_epoch": hydrated.pool_epoch,
                "header_parse_fallbacks": 0u32
            }
        });
        let sync_body =
            serde_json::to_vec(&sync_payload).unwrap_or_else(|e| panic!("encode sync: {e}"));
        let _ = admin
            .call_raw(srx_proto::rpc_kind::CMD_LLM_POOL_SYNC, sync_body)
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));
        drop(admin);

        // Drain backup-seat so pool is exhausted while work-seat waits on 2h reset.
        let drain_out = run_srx(&[
            "llm",
            "pool",
            "drain",
            "--provider",
            "openai",
            "--account",
            &backup_fp,
            "--state-dir",
            &state_str,
        ]);
        assert!(
            drain_out.status.success(),
            "drain failed: {}",
            String::from_utf8_lossy(&drain_out.stderr)
        );

        let status_out = run_srx(&["llm", "pool", "status", "--state-dir", &state_str]);
        assert!(
            status_out.status.success(),
            "status failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        let status_txt = String::from_utf8_lossy(&status_out.stdout);
        assert!(
            status_txt.contains("EXHAUSTED:") && status_txt.contains("earliest reset in"),
            "expected EXHAUSTED + earliest reset in, got: {status_txt}"
        );

        let status_json_out =
            run_srx(&["llm", "pool", "status", "--state-dir", &state_str, "--json"]);
        assert!(
            status_json_out.status.success(),
            "status --json failed: {}",
            String::from_utf8_lossy(&status_json_out.stderr)
        );
        let json_raw = String::from_utf8_lossy(&status_json_out.stdout);
        assert!(
            !json_raw.contains("keychain:srx-cli-e2e"),
            "raw keychain ref leaked: {json_raw}"
        );
        let parsed: srx_proto::PoolStatusResp = serde_json::from_str(&json_raw)
            .unwrap_or_else(|e| panic!("decode PoolStatusResp: {e}"));
        assert_eq!(parsed.accounts.len(), 2);

        let explain_out = run_srx(&["llm", "pool", "explain", "--state-dir", &state_str]);
        assert!(
            explain_out.status.success(),
            "explain failed: {}",
            String::from_utf8_lossy(&explain_out.stderr)
        );
        let explain_txt = String::from_utf8_lossy(&explain_out.stdout);
        assert!(
            explain_txt.contains("rolling_5h")
                && explain_txt.contains("work-seat")
                && explain_txt.contains("resets_in="),
            "unexpected explain output: {explain_txt}"
        );

        let undrain_out = run_srx(&[
            "llm",
            "pool",
            "drain",
            "--provider",
            "openai",
            "--account",
            &backup_fp,
            "--undrain",
            "--state-dir",
            &state_str,
        ]);
        assert!(
            undrain_out.status.success(),
            "undrain failed: {}",
            String::from_utf8_lossy(&undrain_out.stderr)
        );
        let switch_out = run_srx(&[
            "llm",
            "pool",
            "switch",
            "--provider",
            "openai",
            "--account",
            &backup_fp,
            "--state-dir",
            &state_str,
        ]);
        assert!(
            switch_out.status.success(),
            "switch failed: {}",
            String::from_utf8_lossy(&switch_out.stderr)
        );
        let recovered_out = run_srx(&["llm", "pool", "status", "--state-dir", &state_str]);
        assert!(recovered_out.status.success());
        let recovered_txt = String::from_utf8_lossy(&recovered_out.stdout);
        assert!(
            !recovered_txt.contains("EXHAUSTED:"),
            "expected recovered pool, got: {recovered_txt}"
        );

        let stop_out = run_srx(&["daemon", "stop", "--state-dir", &state_str, "--json"]);
        assert!(stop_out.status.success());
        let _ = srxd.0.wait();
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn daemon_start_rejects_a_too_long_state_dir_before_creating_databases() {
        if find_srxd().is_none() {
            eprintln!("skipping too-long state-dir test: sibling srxd binary not yet built");
            return;
        }
        // A Unix socket path must fit in sun_path. Make the state directory long enough that
        // "<state_dir>/client.sock" is over the limit, so the daemon must refuse it early,
        // before it creates any database.
        let base = temp_dir("sunlen-s");
        let work_dir = temp_dir("sunlen-w");
        let state_dir = base.join("x".repeat(160));
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();
        let out = Command::new(srx_bin())
            .args([
                "daemon",
                "start",
                "--state-dir",
                &state_str,
                "--workspace",
                &work_str,
            ])
            .env("HOME", &work_str)
            .output()
            .unwrap_or_else(|e| panic!("run srx daemon start: {e}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "daemon start must fail on a too-long state_dir; stderr={stderr}"
        );
        assert!(
            stderr.contains("too long") && stderr.contains("--state-dir"),
            "stderr must name the problem and the fix, got: {stderr}"
        );
        // The early rejection must not create any database in the state directory.
        for db in [
            "srx-kernel.db",
            "srx-audit.db",
            "srx-orchestration.db",
            "srx-collab.db",
        ] {
            assert!(
                !state_dir.join(db).exists(),
                "{db} must not be created when the state_dir is rejected early"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&work_dir);
    }
}
