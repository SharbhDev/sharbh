#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live cross-binary end-to-end tests for Poracode parity CLI entry points.
//!
//! Each test invokes the real `srx` binary, which delegates out-of-process to
//! sibling helper binaries (`srxd`, `srx-mcp`, `srx-oracle`, `srx-relay`,
//! `srx-remote`, `srx-computer`). Tests skip gracefully only when a sibling
//! binary has not yet been built in the same target directory.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn srx_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_srx"))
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

fn run_srx(args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(srx_bin()).args(args).output()
}

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("sx-pc-{tag}-{}-{n}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn srx_computer_self_test_and_overlay_demo_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    if find_sibling_bin("srx-computer").is_none() {
        eprintln!("skipping srx_computer test: sibling srx-computer binary not yet built");
        return Ok(());
    }

    let st = run_srx(&["computer", "self-test"])?;
    assert!(
        st.status.success(),
        "srx computer self-test failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(
        st_out.contains("overlay=pass"),
        "expected overlay=pass in self-test output, got: {st_out}"
    );

    let demo = run_srx(&["computer", "overlay-demo", "--json"])?;
    assert!(
        demo.status.success(),
        "srx computer overlay-demo --json failed: {}",
        String::from_utf8_lossy(&demo.stderr)
    );
    let parsed: Value = serde_json::from_slice(&demo.stdout)?;
    let anns = parsed["annotations"]
        .as_array()
        .ok_or("overlay-demo JSON missing annotations array")?;
    assert!(!anns.is_empty(), "expected non-empty overlay annotations");
    assert!(
        anns.iter()
            .any(|a| a["kind"].as_str() == Some("RedactedRegion")),
        "expected INV-GUI-10 RedactedRegion mask in overlay-demo output: {parsed}"
    );
    Ok(())
}

#[test]
fn srx_relay_preview_check_enforces_ff003_rules() -> Result<(), Box<dyn std::error::Error>> {
    if find_sibling_bin("srx-relay").is_none() {
        eprintln!("skipping srx_relay preview-check test: sibling srx-relay binary not yet built");
        return Ok(());
    }

    let ok = run_srx(&[
        "relay",
        "preview-check",
        "--zone",
        "preview.example.com",
        "--route",
        "f-0123456789abcdef01234567.preview.example.com=127.0.0.1:8080",
    ])?;
    assert!(
        ok.status.success(),
        "expected valid FF-003 loopback route to pass: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let forbidden_ip = run_srx(&[
        "relay",
        "preview-check",
        "--zone",
        "preview.example.com",
        "--route",
        "f-0123456789abcdef01234567.preview.example.com=169.254.169.254:8080",
    ])?;
    assert!(
        !forbidden_ip.status.success(),
        "expected link-local metadata FF-003 route to fail closed"
    );

    let bad_label = run_srx(&[
        "relay",
        "preview-check",
        "--zone",
        "preview.example.com",
        "--route",
        "bad-label.preview.example.com=127.0.0.1:8080",
    ])?;
    assert!(
        !bad_label.status.success(),
        "expected non-opaque FF-003 label to fail closed"
    );
    Ok(())
}

#[test]
fn srx_machine_forward_check_and_env_sync_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    if find_sibling_bin("srx-remote").is_none() {
        eprintln!("skipping srx_machine test: sibling srx-remote binary not yet built");
        return Ok(());
    }

    let future_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos()
        .saturating_add(86_400_000_000_000);
    let cert_not_after = i64::try_from(future_ns).unwrap_or(i64::MAX).to_string();
    let sha_hex = "a".repeat(64);

    let airgap_deny = run_srx(&[
        "machine",
        "forward-check",
        "--host-id",
        "devbox-1",
        "--zone",
        "preview.example.com",
        "--cert-san",
        "*.preview.example.com",
        "--cert-sha256",
        &sha_hex,
        "--cert-not-after-ns",
        &cert_not_after,
        "--port",
        "8080",
        "--json",
    ])?;
    assert!(
        !airgap_deny.status.success(),
        "expected default airgap forward-check to fail closed"
    );

    let lan_ok = run_srx(&[
        "machine",
        "forward-check",
        "--host-id",
        "devbox-1",
        "--zone",
        "preview.example.com",
        "--cert-san",
        "*.preview.example.com",
        "--cert-sha256",
        &sha_hex,
        "--cert-not-after-ns",
        &cert_not_after,
        "--port",
        "8080",
        "--egress",
        "lan",
        "--json",
    ])?;
    assert!(
        lan_ok.status.success(),
        "expected lan forward-check to succeed: {}",
        String::from_utf8_lossy(&lan_ok.stderr)
    );
    let lan_stdout = String::from_utf8_lossy(&lan_ok.stdout);
    assert!(
        !lan_stdout.contains("cookie_token_hex"),
        "forward-check stdout leaked cookie_token_hex: {lan_stdout}"
    );
    let fwd_json: Value = serde_json::from_slice(&lan_ok.stdout)?;
    assert!(
        fwd_json["opaque_label"]
            .as_str()
            .unwrap_or("")
            .starts_with("f-"),
        "expected f- opaque_label prefix, got: {fwd_json}"
    );
    assert!(
        fwd_json["https_origin"]
            .as_str()
            .unwrap_or("")
            .starts_with("https://f-"),
        "expected https://f- origin prefix, got: {fwd_json}"
    );

    // Live cross-binary FF-003 lease lifecycle:
    // forward-check --state-dir -> relay preview-check -> forward-list -> forward-revoke -> forward-list
    let fwd_state = temp_dir("fwd-state")?;
    let fwd_state_str = fwd_state.to_string_lossy().into_owned();
    let issued = run_srx(&[
        "machine",
        "forward-check",
        "--host-id",
        "devbox-1",
        "--zone",
        "preview.example.com",
        "--cert-san",
        "*.preview.example.com",
        "--cert-sha256",
        &sha_hex,
        "--cert-not-after-ns",
        &cert_not_after,
        "--port",
        "8080",
        "--egress",
        "lan",
        "--state-dir",
        &fwd_state_str,
        "--json",
    ])?;
    assert!(
        issued.status.success(),
        "forward-check --state-dir failed: {}",
        String::from_utf8_lossy(&issued.stderr)
    );
    let ij: Value = serde_json::from_slice(&issued.stdout)?;
    assert_eq!(ij["persisted"].as_bool(), Some(true));
    assert_eq!(ij["active_count"].as_u64(), Some(1));
    let uuid_hex = ij["forward_uuid_hex"]
        .as_str()
        .ok_or("missing forward_uuid_hex")?;
    let fqdn = ij["fqdn"].as_str().ok_or("missing fqdn")?;
    let disk_state = std::fs::read_to_string(fwd_state.join("ff003-forwards.json"))?;
    assert!(
        !disk_state.contains("cookie_token_hex"),
        "persisted ff003-forwards.json leaked raw cookie_token_hex!"
    );

    if find_sibling_bin("srx-relay").is_some() {
        let route_arg = format!("{fqdn}=127.0.0.1:8080");
        let relay_ok = run_srx(&[
            "relay",
            "preview-check",
            "--zone",
            "preview.example.com",
            "--route",
            &route_arg,
        ])?;
        assert!(
            relay_ok.status.success(),
            "srx relay preview-check rejected FQDN issued by srx-remote: {}",
            String::from_utf8_lossy(&relay_ok.stderr)
        );
        let relay_state_ok = run_srx(&[
            "relay",
            "preview-check",
            "--zone",
            "preview.example.com",
            "--state-dir",
            &fwd_state_str,
        ])?;
        assert!(
            relay_state_ok.status.success(),
            "srx relay preview-check --state-dir failed: {}",
            String::from_utf8_lossy(&relay_state_ok.stderr)
        );
        let relay_state_out = String::from_utf8_lossy(&relay_state_ok.stdout);
        assert!(
            relay_state_out.contains("preview_routes=1"),
            "expected preview_routes=1 from --state-dir, got: {relay_state_out}"
        );
    }

    let list1 = run_srx(&[
        "machine",
        "forward-list",
        "--state-dir",
        &fwd_state_str,
        "--json",
    ])?;
    assert!(
        list1.status.success(),
        "forward-list 1 failed: {}",
        String::from_utf8_lossy(&list1.stderr)
    );
    let lj1: Value = serde_json::from_slice(&list1.stdout)?;
    assert_eq!(lj1["active_count"].as_u64(), Some(1));

    let rev = run_srx(&[
        "machine",
        "forward-revoke",
        "--state-dir",
        &fwd_state_str,
        "--id",
        uuid_hex,
        "--json",
    ])?;
    assert!(
        rev.status.success(),
        "forward-revoke failed: {}",
        String::from_utf8_lossy(&rev.stderr)
    );
    let rj: Value = serde_json::from_slice(&rev.stdout)?;
    assert_eq!(rj["revoked"].as_bool(), Some(true));
    assert_eq!(rj["remaining_count"].as_u64(), Some(0));

    let list2 = run_srx(&[
        "machine",
        "forward-list",
        "--state-dir",
        &fwd_state_str,
        "--json",
    ])?;
    assert!(
        list2.status.success(),
        "forward-list 2 failed: {}",
        String::from_utf8_lossy(&list2.stderr)
    );
    let lj2: Value = serde_json::from_slice(&list2.stdout)?;
    assert_eq!(lj2["active_count"].as_u64(), Some(0));

    if find_sibling_bin("srx-relay").is_some() {
        let relay_empty = run_srx(&[
            "relay",
            "preview-check",
            "--zone",
            "preview.example.com",
            "--state-dir",
            &fwd_state_str,
        ])?;
        assert!(
            relay_empty.status.success(),
            "srx relay preview-check after revoke failed: {}",
            String::from_utf8_lossy(&relay_empty.stderr)
        );
        let relay_empty_out = String::from_utf8_lossy(&relay_empty.stdout);
        assert!(
            relay_empty_out.contains("preview_routes=0"),
            "expected preview_routes=0 after revoke, got: {relay_empty_out}"
        );
    }
    let _ = std::fs::remove_dir_all(&fwd_state);

    let env_ok = run_srx(&[
        "machine",
        "env-sync",
        "user@example.test",
        "--allow",
        "APP_ENV",
        "--set",
        "APP_ENV=staging",
        "--json",
    ])?;
    assert!(
        env_ok.status.success(),
        "expected safe env-sync dry-run to succeed: {}",
        String::from_utf8_lossy(&env_ok.stderr)
    );
    let _env_json: Value = serde_json::from_slice(&env_ok.stdout)?;

    // Multi-run persistent --state-dir cycle: apply add -> dry-run update -> apply --allow-remove unset.
    let env_state = temp_dir("env-state")?;
    let env_state_str = env_state.to_string_lossy().into_owned();
    let e1 = run_srx(&[
        "machine",
        "env-sync",
        "user@example.test",
        "--state-dir",
        &env_state_str,
        "--allow",
        "APP_ENV",
        "--set",
        "APP_ENV=staging",
        "--apply",
        "--json",
    ])?;
    assert!(
        e1.status.success(),
        "env-sync apply 1 failed: {}",
        String::from_utf8_lossy(&e1.stderr)
    );
    let j1: Value = serde_json::from_slice(&e1.stdout)?;
    assert_eq!(j1["added"].as_u64(), Some(1));
    assert_eq!(j1["persisted"].as_bool(), Some(true));

    let el1 = run_srx(&[
        "machine",
        "env-list",
        "--state-dir",
        &env_state_str,
        "--json",
    ])?;
    assert!(
        el1.status.success(),
        "env-list 1 failed: {}",
        String::from_utf8_lossy(&el1.stderr)
    );
    let elj1: Value = serde_json::from_slice(&el1.stdout)?;
    assert_eq!(elj1["target_count"].as_u64(), Some(1));
    assert_eq!(elj1["targets"][0]["keys"], serde_json::json!(["APP_ENV"]));
    assert!(
        !String::from_utf8_lossy(&el1.stdout).contains("staging"),
        "env-list leaked raw env value"
    );

    let e2 = run_srx(&[
        "machine",
        "env-sync",
        "user@example.test",
        "--state-dir",
        &env_state_str,
        "--allow",
        "APP_ENV",
        "--set",
        "APP_ENV=prod",
        "--json",
    ])?;
    assert!(
        e2.status.success(),
        "env-sync dry-run 2 failed: {}",
        String::from_utf8_lossy(&e2.stderr)
    );
    let j2: Value = serde_json::from_slice(&e2.stdout)?;
    assert_eq!(j2["updated"].as_u64(), Some(1));
    assert_eq!(j2["persisted"].as_bool(), Some(false));
    assert_eq!(j2["base_digest_hex"], j1["target_digest_hex"]);

    let e3 = run_srx(&[
        "machine",
        "env-sync",
        "user@example.test",
        "--state-dir",
        &env_state_str,
        "--allow",
        "APP_ENV",
        "--allow-remove",
        "--apply",
        "--json",
    ])?;
    assert!(
        e3.status.success(),
        "env-sync apply --allow-remove 3 failed: {}",
        String::from_utf8_lossy(&e3.stderr)
    );
    let j3: Value = serde_json::from_slice(&e3.stdout)?;
    assert_eq!(j3["removed"].as_u64(), Some(1));
    assert_eq!(j3["persisted"].as_bool(), Some(true));
    assert!(
        j3["posix_exports"]
            .as_str()
            .unwrap_or("")
            .contains("unset APP_ENV")
    );

    let ec = run_srx(&[
        "machine",
        "env-clear",
        "user@example.test",
        "--state-dir",
        &env_state_str,
        "--json",
    ])?;
    assert!(
        ec.status.success(),
        "env-clear failed: {}",
        String::from_utf8_lossy(&ec.stderr)
    );
    let ecj: Value = serde_json::from_slice(&ec.stdout)?;
    assert_eq!(ecj["cleared"].as_bool(), Some(true));
    assert_eq!(ecj["remaining_targets"].as_u64(), Some(0));

    let el2 = run_srx(&[
        "machine",
        "env-list",
        "--state-dir",
        &env_state_str,
        "--json",
    ])?;
    let _ = std::fs::remove_dir_all(&env_state);
    assert!(
        el2.status.success(),
        "env-list 2 failed: {}",
        String::from_utf8_lossy(&el2.stderr)
    );
    let elj2: Value = serde_json::from_slice(&el2.stdout)?;
    assert_eq!(elj2["target_count"].as_u64(), Some(0));

    let env_deny = run_srx(&[
        "machine",
        "env-sync",
        "user@example.test",
        "--allow",
        "AWS_SECRET_ACCESS_KEY",
        "--set",
        "AWS_SECRET_ACCESS_KEY=secret",
        "--json",
    ])?;
    assert!(
        !env_deny.status.success(),
        "expected secret env key in env-sync to fail closed"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn srx_verify_experiment_runs_parallel_blind_oracle_arms() -> Result<(), Box<dyn std::error::Error>>
{
    let Some(oracle_bin) = find_sibling_bin("srx-oracle") else {
        eprintln!("skipping srx_verify_experiment test: sibling srx-oracle binary not yet built");
        return Ok(());
    };

    let exp_dir = temp_dir("exp")?;
    let arm_a = exp_dir.join("arm-pass");
    let arm_b = exp_dir.join("arm-fail");
    std::fs::create_dir_all(&arm_a)?;
    std::fs::create_dir_all(&arm_b)?;
    std::fs::write(arm_a.join("pass.flag"), b"ok\n")?;
    let db_path = exp_dir.join("oracle.sqlite");
    let db_str = db_path.to_string_lossy().into_owned();
    let arm_a_arg = format!("arm-pass={}", arm_a.display());
    let arm_b_arg = format!("arm-fail={}", arm_b.display());

    let init = Command::new(&oracle_bin)
        .args([
            "init-budget",
            "--db",
            &db_str,
            "--suite",
            "exp-parity",
            "--max-probes",
            "8",
        ])
        .output()?;
    assert!(
        init.status.success(),
        "srx-oracle init-budget failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let out = run_srx(&[
        "verify",
        "experiment",
        "--db",
        &db_str,
        "--suite",
        "exp-parity",
        "--arm",
        &arm_a_arg,
        "--arm",
        &arm_b_arg,
        "--cmd",
        "/bin/sh",
        "--arg",
        "-c",
        "--arg",
        "test -f pass.flag",
        "--json",
    ])?;
    let _ = std::fs::remove_dir_all(&exp_dir);
    assert!(
        out.status.success(),
        "srx verify experiment failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["winner_arm_id"].as_str(), Some("arm-pass"));
    let evals = parsed["evaluations"]
        .as_array()
        .ok_or("experiment JSON missing evaluations array")?;
    assert_eq!(evals.len(), 2, "expected 2 arm evaluations: {parsed}");
    let pass_eval = evals
        .iter()
        .find(|e| e["arm_id"].as_str() == Some("arm-pass"))
        .ok_or("missing arm-pass evaluation")?;
    let fail_eval = evals
        .iter()
        .find(|e| e["arm_id"].as_str() == Some("arm-fail"))
        .ok_or("missing arm-fail evaluation")?;
    assert_eq!(pass_eval["verdict"].as_str(), Some("Pass"));
    assert_ne!(fail_eval["verdict"].as_str(), Some("Pass"));
    Ok(())
}

#[cfg(unix)]
mod unix_mcp_live_tests {
    use super::{find_sibling_bin, run_srx, srx_bin, temp_dir};
    use serde_json::Value;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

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

    fn run_app_control_ndjson(
        args: &[&str],
        requests: &[&str],
    ) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        let mut child = Command::new(srx_bin())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or("failed to open child stdin pipe")?;
            for line in requests {
                stdin.write_all(line.as_bytes())?;
                stdin.write_all(b"\n")?;
            }
            stdin.flush()?;
        }
        let out = child.wait_with_output()?;
        assert!(
            out.status.success(),
            "srx {:?} exited with {}: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        let mut responses = Vec::new();
        for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
            responses.push(serde_json::from_str::<Value>(line)?);
        }
        Ok(responses)
    }

    fn is_denied_response(resp: &Value) -> bool {
        resp.get("error").is_some()
            || resp
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool)
                == Some(true)
    }

    #[test]
    fn srx_mcp_app_control_live_srxd_and_fail_closed_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping srx_mcp_app_control test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping srx_mcp_app_control test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("ms")?;
        let work_dir = temp_dir("mw")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        let mut srxd = Daemon(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .spawn()?,
        );

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            let _ = srxd.kill();
            let _ = srxd.wait();
            let _ = std::fs::remove_dir_all(&state_dir);
            let _ = std::fs::remove_dir_all(&work_dir);
            return Err("srxd did not bind client.sock within 5s".into());
        }

        // 1. Default airgap mode must fail closed on tools/call via Cedar inv-5a.
        let airgap_resps = run_app_control_ndjson(
            &["mcp", "app-control", "--state-dir", &state_str],
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.session.list","arguments":{}}}"#,
            ],
        )?;
        let airgap_call = airgap_resps
            .iter()
            .find(|r| r["id"].as_u64() == Some(2))
            .ok_or("missing airgap tools/call response")?;
        assert!(
            is_denied_response(airgap_call),
            "expected airgap default to deny tools/call, got: {airgap_call}"
        );
        let airgap_text = airgap_call.to_string().to_ascii_lowercase();
        assert!(
            airgap_text.contains("inv-5a") || airgap_text.contains("denied"),
            "expected Cedar inv-5a or denied message in airgap response, got: {airgap_call}"
        );

        // 2. Plan mode with explicit --egress lan hits live srxd RPC for read-only calls
        //    and denies mutating srx.session.create without approval.
        let lan_resps = run_app_control_ndjson(
            &[
                "mcp",
                "app-control",
                "--mode",
                "plan",
                "--egress",
                "lan",
                "--state-dir",
                &state_str,
            ],
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.session.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.worktree.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"srx.session.create","arguments":{"name":"blocked-in-plan"}}}"#,
            ],
        )?;
        assert_eq!(
            lan_resps.len(),
            5,
            "expected 5 NDJSON responses: {lan_resps:?}"
        );

        let init = &lan_resps[0];
        assert!(init.get("error").is_none(), "initialize failed: {init}");
        assert!(
            init["result"]["serverInfo"].is_object(),
            "expected serverInfo in initialize result: {init}"
        );

        let list = &lan_resps[1];
        let tools = list["result"]["tools"]
            .as_array()
            .ok_or("tools/list missing tools array")?;
        assert!(
            tools
                .iter()
                .any(|t| t["name"].as_str() == Some("srx.session.list")),
            "tools/list missing srx.session.list"
        );
        assert!(
            tools
                .iter()
                .any(|t| t["name"].as_str() == Some("srx.worktree.list")),
            "tools/list missing srx.worktree.list"
        );

        let sess_list = &lan_resps[2];
        assert!(
            !is_denied_response(sess_list),
            "expected live srx.session.list to succeed in plan+lan: {sess_list}"
        );
        let wt_list = &lan_resps[3];
        assert!(
            !is_denied_response(wt_list),
            "expected live srx.worktree.list to succeed in plan+lan: {wt_list}"
        );
        let sess_create = &lan_resps[4];
        assert!(
            is_denied_response(sess_create),
            "expected mutating srx.session.create to be denied in plan mode: {sess_create}"
        );

        // 3. Build mode with --egress lan and --human-approved exercises live settings
        //    persistence, SafetyCapsuleLock denial, digest-pinned skill install, and
        //    live srxd schedule creation RPC.
        let build_resps = run_app_control_ndjson(
            &[
                "mcp",
                "app-control",
                "--mode",
                "build",
                "--egress",
                "lan",
                "--human-approved",
                "--state-dir",
                &state_str,
                "--repo-root",
                &work_str,
            ],
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.settings.set","arguments":{"key":"ui.density","value":"compact"}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.settings.get","arguments":{"key":"ui.density"}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.settings.set","arguments":{"key":"safety.fail_closed","value":"false"}}}"#,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"srx.skill.install","arguments":{{"skill_id":"parity-check","source_digest_hex":"{}"}}}}}}"#,
                    "a".repeat(64)
                ),
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"srx.schedule.create","arguments":{"name":"nightly-check","cron_expr":"0 3 * * *","prompt":"run checks"}}}"#,
            ],
        )?;
        assert_eq!(
            build_resps.len(),
            6,
            "expected 6 NDJSON responses in build mode: {build_resps:?}"
        );
        assert!(
            build_resps[0].get("error").is_none(),
            "build-mode initialize failed: {}",
            build_resps[0]
        );
        assert!(
            !is_denied_response(&build_resps[1]),
            "expected srx.settings.set ui.density to succeed: {}",
            build_resps[1]
        );
        assert!(
            !is_denied_response(&build_resps[2]),
            "expected srx.settings.get ui.density to succeed: {}",
            build_resps[2]
        );
        assert!(
            build_resps[2].to_string().contains("compact"),
            "expected srx.settings.get ui.density to return compact: {}",
            build_resps[2]
        );
        assert!(
            is_denied_response(&build_resps[3]),
            "expected SafetyCapsuleLock to deny safety.fail_closed: {}",
            build_resps[3]
        );
        assert!(
            !is_denied_response(&build_resps[4]),
            "expected srx.skill.install to succeed in approved build mode: {}",
            build_resps[4]
        );
        assert!(
            !is_denied_response(&build_resps[5]),
            "expected live srx.schedule.create RPC to succeed in approved build mode: {}",
            build_resps[5]
        );

        let _ = run_srx(&["daemon", "stop", "--state-dir", &state_str]);
        let _ = srxd.wait();
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
        Ok(())
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut ext = Vec::with_capacity(9 + sni_bytes.len());
        ext.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name extension
        let ext_len = (5 + sni_bytes.len()) as u16;
        ext.extend_from_slice(&ext_len.to_be_bytes());
        let list_len = (3 + sni_bytes.len()) as u16;
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00); // host_name name_type
        ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_bytes);

        let mut body = Vec::with_capacity(64 + ext.len());
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0x00); // session_id length
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression len
        body.push(0x00); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.push(0x16); // TLS handshake record
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn send_tls_probe(
        relay_addr: std::net::SocketAddr,
        payload: &[u8],
    ) -> std::io::Result<Vec<u8>> {
        use std::io::Read;
        use std::net::{Shutdown, TcpStream};
        let mut stream = TcpStream::connect_timeout(&relay_addr, Duration::from_secs(1))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(payload)?;
        stream.flush()?;
        let _ = stream.shutdown(Shutdown::Write);
        let mut echoed = Vec::new();
        let _ = stream.read_to_end(&mut echoed);
        Ok(echoed)
    }

    #[test]
    fn srx_relay_serve_live_process_hot_reloads_srx_machine_leases()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Read;
        use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        let Some(relay_bin) = find_sibling_bin("srx-relay") else {
            eprintln!(
                "skipping live relay hot-reload test: sibling srx-relay binary not yet built"
            );
            return Ok(());
        };
        if find_sibling_bin("srx-remote").is_none() {
            eprintln!(
                "skipping live relay hot-reload test: sibling srx-remote binary not yet built"
            );
            return Ok(());
        }

        let work_dir = temp_dir("relay-live")?;
        let state_dir = work_dir.join("state");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
        let state_str = state_dir.to_string_lossy().into_owned();

        // Reserve a free loopback port for srx-relay, then drop the probe listener.
        let relay_port = {
            let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            probe.local_addr()?.port()
        };
        let relay_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

        // Bind a live loopback echo backend representing the forwarded devbox port.
        let backend_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        backend_listener.set_nonblocking(true)?;
        let backend_port = backend_listener.local_addr()?.port();
        let stop_backend = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop_backend);
        let echo_handle = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match backend_listener.accept() {
                    Ok((mut conn, _)) => {
                        let _ = conn.set_nonblocking(false);
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
                        let _ = conn.set_write_timeout(Some(Duration::from_secs(1)));
                        let mut buf = Vec::new();
                        if conn.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                            let _ = conn.write_all(&buf);
                            let _ = conn.flush();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let cfg_path = work_dir.join("srx-relay.toml");
        let cfg_toml = format!(
            "config_version = 1\nlisten_addr = \"127.0.0.1:{relay_port}\"\nmax_client_hello_bytes = 4096\nhandshake_timeout_ms = 2000\nmax_streams_per_tenant = 32\nmax_bandwidth_mbps = 50\nmailbox_ttl_days = 14\n"
        );
        std::fs::write(&cfg_path, cfg_toml)?;

        let relay_child = Command::new(&relay_bin)
            .args([
                "serve",
                "--config",
                &cfg_path.to_string_lossy(),
                "--preview-zone",
                "preview.example.com",
                "--preview-state-dir",
                &state_str,
                "--preview-reload-ms",
                "100",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        struct Cleanup {
            relay: Option<std::process::Child>,
            stop_backend: Arc<AtomicBool>,
            echo_handle: Option<std::thread::JoinHandle<()>>,
            work_dir: std::path::PathBuf,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Some(mut child) = self.relay.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                self.stop_backend.store(true, Ordering::Relaxed);
                if let Some(handle) = self.echo_handle.take() {
                    let _ = handle.join();
                }
                let _ = std::fs::remove_dir_all(&self.work_dir);
            }
        }
        let _cleanup = Cleanup {
            relay: Some(relay_child),
            stop_backend,
            echo_handle: Some(echo_handle),
            work_dir,
        };

        // Wait up to 3s for srx-relay serve to accept loopback TCP connections.
        let bind_deadline = Instant::now() + Duration::from_secs(3);
        let mut ready = false;
        while Instant::now() < bind_deadline {
            if TcpStream::connect_timeout(&relay_addr, Duration::from_millis(100)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(ready, "srx-relay serve did not bind {relay_addr} within 3s");

        let future_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
            .saturating_add(86_400_000_000_000);
        let cert_not_after = i64::try_from(future_ns).unwrap_or(i64::MAX).to_string();
        let sha_hex = "a".repeat(64);
        let port_str = backend_port.to_string();

        let issued = run_srx(&[
            "machine",
            "forward-check",
            "--host-id",
            "live-box",
            "--zone",
            "preview.example.com",
            "--cert-san",
            "*.preview.example.com",
            "--cert-sha256",
            &sha_hex,
            "--cert-not-after-ns",
            &cert_not_after,
            "--port",
            &port_str,
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--json",
        ])?;
        assert!(
            issued.status.success(),
            "srx machine forward-check failed: {}",
            String::from_utf8_lossy(&issued.stderr)
        );
        let ij: Value = serde_json::from_slice(&issued.stdout)?;
        let fqdn = ij["fqdn"].as_str().ok_or("missing fqdn")?;
        let uuid_hex = ij["forward_uuid_hex"]
            .as_str()
            .ok_or("missing forward_uuid_hex")?;

        let mut payload = build_tls_client_hello(fqdn);
        payload.extend_from_slice(b"live-hot-reload-e2e");

        let add_deadline = Instant::now() + Duration::from_secs(3);
        let mut forwarded = false;
        while Instant::now() < add_deadline {
            if let Ok(echoed) = send_tls_probe(relay_addr, &payload)
                && echoed == payload
            {
                forwarded = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            forwarded,
            "srx-relay serve did not hot-reload and forward FF-003 lease {fqdn} within 3s"
        );

        let rev = run_srx(&[
            "machine",
            "forward-revoke",
            "--state-dir",
            &state_str,
            "--id",
            uuid_hex,
            "--json",
        ])?;
        assert!(
            rev.status.success(),
            "srx machine forward-revoke failed: {}",
            String::from_utf8_lossy(&rev.stderr)
        );

        let revoke_deadline = Instant::now() + Duration::from_secs(3);
        let mut evicted = false;
        while Instant::now() < revoke_deadline {
            if let Ok(echoed) = send_tls_probe(relay_addr, &payload)
                && echoed.is_empty()
            {
                evicted = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            evicted,
            "srx-relay serve did not evict revoked FF-003 lease {fqdn} within 3s"
        );

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_thread_handoff_and_checkpoint_guard()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live thread/checkpoint test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live thread/checkpoint test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("tc-s")?;
        let repo_dir = temp_dir("tc-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();

        // Initialize a real Git repo for live checkpoint capture and file revert.
        for args in [
            vec!["init"],
            vec!["config", "user.name", "test"],
            vec!["config", "user.email", "test@example.com"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::fs::write(repo_dir.join("hello.txt"), "v1-initial\n")?;
        for args in [
            vec!["add", "hello.txt"],
            vec!["commit", "--no-gpg-sign", "-m", "init"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let approved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--human-approved",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let unapproved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1-2. Create and list thread.
        let r1 = run_app_control_ndjson(
            &approved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.thread.create","arguments":{"title":"parity-main","provider":"claude","model":"sonnet-4"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.thread.list","arguments":{}}}"#,
            ],
        )?;
        assert_eq!(r1.len(), 2);
        assert!(
            !is_denied_response(&r1[0]),
            "thread.create failed: {}",
            r1[0]
        );
        let thread_id = r1[0]["result"]["structuredContent"]["thread_id"]
            .as_str()
            .ok_or("missing thread_id")?
            .to_owned();
        assert!(
            r1[1].to_string().contains(&thread_id),
            "thread.list missing {thread_id}: {}",
            r1[1]
        );

        // 3-4. Write v2, create checkpoint, and list checkpoints.
        std::fs::write(repo_dir.join("hello.txt"), "v2-checkpoint\n")?;
        let cp_create_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.checkpoint.create","arguments":{{"thread_id":"{thread_id}","turn_index":1,"label":"v2"}}}}}}"#
        );
        let cp_list_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.checkpoint.list","arguments":{{"thread_id":"{thread_id}"}}}}}}"#
        );
        let r2 = run_app_control_ndjson(&approved_args, &[&cp_create_req, &cp_list_req])?;
        assert_eq!(r2.len(), 2);
        assert!(
            !is_denied_response(&r2[0]),
            "checkpoint.create failed: {}",
            r2[0]
        );
        let cp_id = r2[0]["result"]["structuredContent"]["checkpoint_id"]
            .as_str()
            .ok_or("missing checkpoint_id")?
            .to_owned();
        let tree_oid = r2[0]["result"]["structuredContent"]["tree_oid"]
            .as_str()
            .ok_or("missing tree_oid")?
            .to_owned();
        assert!(!tree_oid.is_empty());
        assert!(
            r2[1].to_string().contains(&cp_id),
            "checkpoint.list missing {cp_id}: {}",
            r2[1]
        );

        // 5-6. Dirty file; unapproved build mode must deny checkpoint.revert.
        std::fs::write(repo_dir.join("hello.txt"), "v3-dirty\n")?;
        let rev_files_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.checkpoint.revert","arguments":{{"thread_id":"{thread_id}","checkpoint_id":"{cp_id}","revert_files":true}}}}}}"#
        );
        let r_deny = run_app_control_ndjson(&unapproved_args, &[&rev_files_req])?;
        assert_eq!(r_deny.len(), 1);
        assert!(
            is_denied_response(&r_deny[0]),
            "expected unapproved checkpoint.revert to fail closed: {}",
            r_deny[0]
        );

        // 7. Approved revert restores hello.txt to v2-checkpoint.
        let r_rev = run_app_control_ndjson(&approved_args, &[&rev_files_req])?;
        assert_eq!(r_rev.len(), 1);
        assert!(
            !is_denied_response(&r_rev[0]),
            "expected approved checkpoint.revert to succeed: {}",
            r_rev[0]
        );
        assert_eq!(
            std::fs::read_to_string(repo_dir.join("hello.txt"))?,
            "v2-checkpoint\n"
        );

        // 8. Shared-checkout handoff scrubs secrets.
        let handoff_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.thread.handoff","arguments":{{"source_thread_id":"{thread_id}","target_provider":"codex","target_model":"gpt-5","summary":"handoff token=sk-proj-1234567890abcdefghijklmnop","create_worktree":false}}}}}}"#
        );
        let r_ho = run_app_control_ndjson(&approved_args, &[&handoff_req])?;
        assert_eq!(r_ho.len(), 1);
        assert!(
            !is_denied_response(&r_ho[0]),
            "thread.handoff failed: {}",
            r_ho[0]
        );
        let scrubbed_summary = r_ho[0]["result"]["structuredContent"]["scrubbed_summary"]
            .as_str()
            .unwrap_or_default();
        assert!(
            !scrubbed_summary.contains("sk-proj-"),
            "handoff leaked secret in scrubbed_summary: {scrubbed_summary}"
        );

        // 9-10. Shared checkout blocks revert_files=true, allows revert_files=false.
        let rev_meta_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.checkpoint.revert","arguments":{{"thread_id":"{thread_id}","checkpoint_id":"{cp_id}","revert_files":false}}}}}}"#
        );
        let r_guard = run_app_control_ndjson(&approved_args, &[&rev_files_req, &rev_meta_req])?;
        assert_eq!(r_guard.len(), 2);
        assert!(
            is_denied_response(&r_guard[0]),
            "expected shared-checkout revert_files=true to be denied: {}",
            r_guard[0]
        );
        assert!(
            r_guard[0].to_string().contains("shares checkout"),
            "expected shares checkout reason, got: {}",
            r_guard[0]
        );
        assert!(
            !is_denied_response(&r_guard[1]),
            "expected metadata-only revert_files=false to succeed: {}",
            r_guard[1]
        );

        // 11. Live usage summary, model switch, secret-scrubbed steer queue, and queue list.
        let switch_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.thread.switch_model","arguments":{{"thread_id":"{thread_id}","provider":"codex","model":"gpt-5","reason":"parity"}}}}}}"#
        );
        let queue_push_req = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"srx.thread.queue_push","arguments":{{"thread_id":"{thread_id}","mode":"steer","prompt":"check token=sk-proj-1234567890abcdefghijklmnop"}}}}}}"#
        );
        let queue_list_req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"srx.thread.queue_list","arguments":{{"thread_id":"{thread_id}"}}}}}}"#
        );
        let r_steer = run_app_control_ndjson(
            &approved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.usage.summary","arguments":{}}}"#,
                &switch_req,
                &queue_push_req,
                &queue_list_req,
            ],
        )?;
        assert_eq!(r_steer.len(), 4);
        assert!(
            !is_denied_response(&r_steer[0]),
            "usage.summary failed: {}",
            r_steer[0]
        );
        assert!(
            r_steer[0]["result"]["structuredContent"]["active_model"].is_string()
                && r_steer[0]["result"]["structuredContent"]["circuit_breaker_state"].is_string(),
            "usage.summary missing expected fields: {}",
            r_steer[0]
        );
        assert!(
            !is_denied_response(&r_steer[1]),
            "thread.switch_model failed: {}",
            r_steer[1]
        );
        assert_eq!(
            r_steer[1]["result"]["structuredContent"]["provider"].as_str(),
            Some("codex")
        );
        assert_eq!(
            r_steer[1]["result"]["structuredContent"]["model"].as_str(),
            Some("gpt-5")
        );
        assert!(
            !is_denied_response(&r_steer[2]),
            "thread.queue_push failed: {}",
            r_steer[2]
        );
        assert!(
            !r_steer[2].to_string().contains("sk-proj-"),
            "queue_push leaked secret: {}",
            r_steer[2]
        );
        assert!(
            !is_denied_response(&r_steer[3]),
            "thread.queue_list failed: {}",
            r_steer[3]
        );
        let q_items = r_steer[3]["result"]["structuredContent"]["items"]
            .as_array()
            .ok_or("queue_list missing array")?;
        assert_eq!(q_items.len(), 1);
        assert_eq!(q_items[0]["mode"].as_str(), Some("steer"));

        // 12. CLI `srx thread revert --revert-files` must also fail closed on shared checkout.
        let peer_thread_id = r_ho[0]["result"]["structuredContent"]["target_thread"]["thread_id"]
            .as_str()
            .ok_or("missing handoff target thread_id")?
            .to_owned();
        let cli_deny = run_srx(&[
            "thread",
            "revert",
            &thread_id,
            &cp_id,
            "--revert-files",
            "--state-dir",
            &state_str,
        ])?;
        assert!(
            !cli_deny.status.success(),
            "expected srx thread revert --revert-files to fail closed on shared checkout"
        );
        let cli_stderr = String::from_utf8_lossy(&cli_deny.stderr);
        assert!(
            cli_stderr.contains("shares checkout"),
            "expected shares checkout error from CLI, got: {cli_stderr}"
        );

        // 13. Dirty repo, archive peer thread, then verify revert_files=true restores v2-checkpoint.
        std::fs::write(repo_dir.join("hello.txt"), "v4-after-handoff\n")?;
        let archive_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.thread.archive","arguments":{{"thread_id":"{peer_thread_id}"}}}}}}"#
        );
        let r_unblock = run_app_control_ndjson(&approved_args, &[&archive_req, &rev_files_req])?;
        assert_eq!(r_unblock.len(), 2);
        assert!(
            !is_denied_response(&r_unblock[0]),
            "thread.archive failed: {}",
            r_unblock[0]
        );
        assert_eq!(
            r_unblock[0]["result"]["structuredContent"]["status"].as_str(),
            Some("archived")
        );
        assert!(
            !is_denied_response(&r_unblock[1]),
            "expected revert_files=true to succeed after peer archive: {}",
            r_unblock[1]
        );
        assert_eq!(
            std::fs::read_to_string(repo_dir.join("hello.txt"))?,
            "v2-checkpoint\n"
        );

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_schedules_and_subagents() -> Result<(), Box<dyn std::error::Error>>
    {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live schedule/subagent test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live schedule/subagent test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("sc-s")?;
        let repo_dir = temp_dir("sc-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let unapproved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let approved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--human-approved",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Plan mode allows read-only list tools, denies spawn/toggle.
        let r_plan = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.schedule.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.subagent.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.subagent.spawn","arguments":{"type_name":"research","role":"scout","prompt":"check"}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.schedule.toggle","arguments":{"automation_id":"00000000-0000-0000-0000-000000000001","enabled":false}}}"#,
            ],
        )?;
        assert_eq!(r_plan.len(), 4);
        assert!(!is_denied_response(&r_plan[0]));
        assert!(!is_denied_response(&r_plan[1]));
        assert!(is_denied_response(&r_plan[2]));
        assert!(is_denied_response(&r_plan[3]));

        // 2. Live schedule lifecycle: create -> list -> toggle -> run_now -> deny delete -> delete -> list empty.
        let r_create = run_app_control_ndjson(
            &approved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.schedule.create","arguments":{"name":"parity-cron","cron_expr":"0 4 * * *","prompt":"daily audit"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.schedule.list","arguments":{}}}"#,
            ],
        )?;
        assert_eq!(r_create.len(), 2);
        assert!(
            !is_denied_response(&r_create[0]),
            "schedule.create failed: {}",
            r_create[0]
        );
        let sched_id = r_create[0]["result"]["structuredContent"]["schedule_id"]
            .as_str()
            .ok_or("missing schedule_id")?
            .to_owned();
        assert!(r_create[1].to_string().contains(&sched_id));

        let toggle_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.schedule.toggle","arguments":{{"automation_id":"{sched_id}","enabled":false}}}}}}"#
        );
        let run_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.schedule.run_now","arguments":{{"automation_id":"{sched_id}"}}}}}}"#
        );
        let r_ops = run_app_control_ndjson(&approved_args, &[&toggle_req, &run_req])?;
        assert_eq!(r_ops.len(), 2);
        assert!(
            !is_denied_response(&r_ops[0]),
            "toggle failed: {}",
            r_ops[0]
        );
        assert_eq!(
            r_ops[0]["result"]["structuredContent"]["enabled"].as_bool(),
            Some(false)
        );
        assert!(
            !is_denied_response(&r_ops[1]),
            "run_now failed: {}",
            r_ops[1]
        );
        assert!(r_ops[1]["result"]["structuredContent"]["last_run_ns"].is_i64());

        let del_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.schedule.delete","arguments":{{"automation_id":"{sched_id}"}}}}}}"#
        );
        let r_del_deny = run_app_control_ndjson(&unapproved_args, &[&del_req])?;
        assert!(is_denied_response(&r_del_deny[0]));

        let r_del = run_app_control_ndjson(
            &approved_args,
            &[
                &del_req,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.schedule.list","arguments":{}}}"#,
            ],
        )?;
        assert_eq!(
            r_del[0]["result"]["structuredContent"]["deleted"].as_bool(),
            Some(true)
        );
        assert_eq!(
            r_del[1]["result"]["structuredContent"]["items"]
                .as_array()
                .map(Vec::len),
            Some(0)
        );

        // 3. Live subagent lifecycle: spawn (branch, secret scrubbed) -> list -> message -> deny kill -> kill -> list empty.
        let r_sa = run_app_control_ndjson(
            &approved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.subagent.spawn","arguments":{"type_name":"research","role":"scout","prompt":"token=sk-proj-1234567890abcdefghijklmnop","workspace_mode":"branch"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.subagent.list","arguments":{}}}"#,
            ],
        )?;
        assert_eq!(r_sa.len(), 2);
        assert!(!is_denied_response(&r_sa[0]), "spawn failed: {}", r_sa[0]);
        assert!(!r_sa[0].to_string().contains("sk-proj-"));
        let cid = r_sa[0]["result"]["structuredContent"]["conversation_id"]
            .as_str()
            .ok_or("missing conversation_id")?
            .to_owned();
        assert_eq!(
            r_sa[0]["result"]["structuredContent"]["workspace_mode"].as_str(),
            Some("branch")
        );
        assert!(r_sa[1].to_string().contains(&cid));

        let msg_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.subagent.message","arguments":{{"conversation_id":"{cid}","message":"follow up token=sk-proj-1234567890abcdefghijklmnop"}}}}}}"#
        );
        let r_msg = run_app_control_ndjson(&approved_args, &[&msg_req])?;
        assert!(
            !is_denied_response(&r_msg[0]),
            "message failed: {}",
            r_msg[0]
        );
        assert_eq!(
            r_msg[0]["result"]["structuredContent"]["inbox_len"].as_u64(),
            Some(2)
        );

        let kill_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.subagent.kill","arguments":{{"conversation_id":"{cid}"}}}}}}"#
        );
        let r_kill_deny = run_app_control_ndjson(&unapproved_args, &[&kill_req])?;
        assert!(is_denied_response(&r_kill_deny[0]));

        let r_kill = run_app_control_ndjson(
            &approved_args,
            &[
                &kill_req,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.subagent.list","arguments":{}}}"#,
            ],
        )?;
        assert_eq!(
            r_kill[0]["result"]["structuredContent"]["killed_count"].as_u64(),
            Some(1)
        );
        assert_eq!(
            r_kill[1]["result"]["structuredContent"]["items"]
                .as_array()
                .map(Vec::len),
            Some(0)
        );

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_review_ship_and_pairing() -> Result<(), Box<dyn std::error::Error>>
    {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live review/pair test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live review/pair test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("rp-s")?;
        let repo_dir = temp_dir("rp-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();

        // Real Git repo with an initial commit so worktree/diff/PR draft RPCs run live.
        for args in [
            vec!["init"],
            vec!["config", "user.name", "test"],
            vec!["config", "user.email", "test@example.com"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(out.status.success(), "git {args:?} failed");
        }
        std::fs::write(repo_dir.join("README.md"), "# parity\n")?;
        for args in [
            vec!["add", "README.md"],
            vec!["commit", "--no-gpg-sign", "-m", "init"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(out.status.success(), "git {args:?} failed");
        }

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let unapproved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let approved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--human-approved",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Plan mode allows approval.list & pair.list, denies pair.create/worktree.remove/session.kill.
        let r_plan = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.approval.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.pair.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.pair.create","arguments":{"surface":"mobile"}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.worktree.remove","arguments":{"worktree_id":"wt-x"}}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"srx.session.kill","arguments":{"session_id":"sess-x"}}}"#,
            ],
        )?;
        assert_eq!(r_plan.len(), 5);
        assert!(
            !is_denied_response(&r_plan[0]),
            "approval.list failed: {}",
            r_plan[0]
        );
        assert!(
            !is_denied_response(&r_plan[1]),
            "pair.list failed: {}",
            r_plan[1]
        );
        assert!(is_denied_response(&r_plan[2]));
        assert!(is_denied_response(&r_plan[3]));
        assert!(is_denied_response(&r_plan[4]));

        // 2. Worktree create -> diff_summary -> pr_draft -> deny remove -> approved remove.
        let r_wt = run_app_control_ndjson(
            &approved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.worktree.create","arguments":{"slug":"rp-live","base_ref":"HEAD"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_wt[0]),
            "worktree.create failed: {}",
            r_wt[0]
        );
        let wt_id = r_wt[0]["result"]["structuredContent"]["worktree_id"]
            .as_str()
            .ok_or("missing worktree_id")?
            .to_owned();

        let diff_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.worktree.diff_summary","arguments":{{"worktree_id":"{wt_id}"}}}}}}"#
        );
        let pr_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.worktree.pr_draft","arguments":{{"worktree_id":"{wt_id}","title":"Live PR Draft"}}}}}}"#
        );
        let r_rev = run_app_control_ndjson(&plan_args, &[&diff_req, &pr_req])?;
        assert!(
            !is_denied_response(&r_rev[0]),
            "diff_summary failed: {}",
            r_rev[0]
        );
        assert!(
            !is_denied_response(&r_rev[1]),
            "pr_draft failed: {}",
            r_rev[1]
        );
        assert_eq!(
            r_rev[1]["result"]["structuredContent"]["title"].as_str(),
            Some("Live PR Draft")
        );

        let rm_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.worktree.remove","arguments":{{"worktree_id":"{wt_id}","force":true}}}}}}"#
        );
        assert!(is_denied_response(
            &run_app_control_ndjson(&unapproved_args, &[&rm_req])?[0]
        ));
        let r_rm = run_app_control_ndjson(&approved_args, &[&rm_req])?;
        assert_eq!(
            r_rm[0]["result"]["structuredContent"]["removed"].as_bool(),
            Some(true)
        );

        // 3. Redacted pairing create -> list (no ticket_code!) -> deny revoke -> revoke -> list revoked=true.
        let pair_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.pair.create","arguments":{"surface":"mobile","ttl_secs":60}}}"#;
        assert!(is_denied_response(
            &run_app_control_ndjson(&unapproved_args, &[pair_req])?[0]
        ));
        let r_pair = run_app_control_ndjson(
            &approved_args,
            &[
                pair_req,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.pair.list","arguments":{}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_pair[0]),
            "pair.create failed: {}",
            r_pair[0]
        );
        assert!(!r_pair[0].to_string().contains("ticket_code"));
        assert!(!r_pair[1].to_string().contains("ticket_code"));
        assert_eq!(
            r_pair[0]["result"]["structuredContent"]["ticket_issued"].as_bool(),
            Some(true)
        );
        let dev_id = r_pair[0]["result"]["structuredContent"]["id"]
            .as_str()
            .ok_or("missing pair id")?
            .to_owned();
        assert!(r_pair[1].to_string().contains(&dev_id));

        let rev_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.pair.revoke","arguments":{{"device_id":"{dev_id}"}}}}}}"#
        );
        assert!(is_denied_response(
            &run_app_control_ndjson(&unapproved_args, &[&rev_req])?[0]
        ));
        let r_rev_pair = run_app_control_ndjson(
            &approved_args,
            &[
                &rev_req,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.pair.list","arguments":{}}}"#,
            ],
        )?;
        assert_eq!(
            r_rev_pair[0]["result"]["structuredContent"]["revoked"].as_bool(),
            Some(true)
        );
        let devs = r_rev_pair[1]["result"]["structuredContent"]["items"]
            .as_array()
            .ok_or("pair.list missing array")?;
        assert!(
            devs.iter()
                .any(|d| d["id"].as_str() == Some(dev_id.as_str())
                    && d["revoked"].as_bool() == Some(true))
        );

        // 4. Session kill denial on unapproved build mode.
        let r_kill_deny = run_app_control_ndjson(
            &unapproved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.session.kill","arguments":{"session_id":"sess-nonexistent"}}}"#,
            ],
        )?;
        assert!(is_denied_response(&r_kill_deny[0]));

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_diff_comments_customizations_and_diag()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live diff/cust/diag test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live diff/cust/diag test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("dc-s")?;
        let repo_dir = temp_dir("dc-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();

        // Real Git repo with an initial commit and sample customization rule.
        for args in [
            vec!["init"],
            vec!["config", "user.name", "test"],
            vec!["config", "user.email", "test@example.com"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(out.status.success(), "git {args:?} failed");
        }
        std::fs::write(repo_dir.join("README.md"), "# parity\n")?;
        std::fs::create_dir_all(repo_dir.join(".agents/rules"))?;
        std::fs::write(repo_dir.join(".agents/rules/sample.md"), "# rule\n")?;
        for args in [
            vec!["add", "."],
            vec!["commit", "--no-gpg-sign", "-m", "init"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(out.status.success(), "git {args:?} failed");
        }

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let build_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Plan mode allows customization.list, diag.bundle, and diff_comment.list; denies add.
        let r_plan = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.customization.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.diag.bundle","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.diff_comment.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.diff_comment.add","arguments":{"file_path":"README.md","content_hash":"abc123","line_start":1,"line_end":1,"author":"reviewer","body":"denied"}}}"#,
            ],
        )?;
        assert_eq!(r_plan.len(), 4);
        assert!(
            !is_denied_response(&r_plan[0]),
            "customization.list failed: {}",
            r_plan[0]
        );
        assert!(
            !is_denied_response(&r_plan[1]),
            "diag.bundle failed: {}",
            r_plan[1]
        );
        assert_eq!(
            r_plan[1]["result"]["structuredContent"]["cedar_schema_valid"].as_bool(),
            Some(true)
        );
        assert!(
            r_plan[1]["result"]["structuredContent"]
                .get("audit_head_hashes")
                .is_none()
        );
        assert!(
            !is_denied_response(&r_plan[2]),
            "diff_comment.list failed: {}",
            r_plan[2]
        );
        assert!(is_denied_response(&r_plan[3]));

        // 2. Build mode creates a worktree, queries diff_file, and round-trips a scrubbed comment.
        let r_wt = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.worktree.create","arguments":{"slug":"dc-wt","base_ref":"HEAD"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_wt[0]),
            "worktree.create failed: {}",
            r_wt[0]
        );
        let wt_id = r_wt[0]["result"]["structuredContent"]["worktree_id"]
            .as_str()
            .ok_or("missing worktree_id")?
            .to_owned();

        let diff_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.worktree.diff_file","arguments":{{"worktree_id":"{wt_id}","rel_path":"README.md"}}}}}}"#
        );
        let r_diff = run_app_control_ndjson(&plan_args, &[&diff_req])?;
        assert!(
            !is_denied_response(&r_diff[0]),
            "diff_file failed: {}",
            r_diff[0]
        );
        assert_eq!(
            r_diff[0]["result"]["structuredContent"]["rel_path"].as_str(),
            Some("README.md")
        );

        let add_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.diff_comment.add","arguments":{{"worktree_id":"{wt_id}","file_path":"README.md","content_hash":"deadbeef","line_start":1,"line_end":1,"author":"reviewer","body":"check token=sk-proj-1234567890abcdefghijklmnop"}}}}}}"#
        );
        let list_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.diff_comment.list","arguments":{{"worktree_id":"{wt_id}"}}}}}}"#
        );
        let r_add = run_app_control_ndjson(&build_args, &[&add_req, &list_req])?;
        assert!(
            !is_denied_response(&r_add[0]),
            "diff_comment.add failed: {}",
            r_add[0]
        );
        assert!(!r_add[0].to_string().contains("sk-proj-"));
        assert!(!r_add[1].to_string().contains("sk-proj-"));
        let ann_id = r_add[0]["result"]["structuredContent"]["annotation_id"]
            .as_str()
            .ok_or("missing annotation_id")?
            .to_owned();
        let comments = r_add[1]["result"]["structuredContent"]["items"]
            .as_array()
            .ok_or("diff_comment.list missing array")?;
        assert!(
            comments
                .iter()
                .any(|c| c["annotation_id"].as_str() == Some(ann_id.as_str()))
        );

        let res_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.diff_comment.resolve","arguments":{{"annotation_id":"{ann_id}","resolved":true}}}}}}"#
        );
        assert!(is_denied_response(
            &run_app_control_ndjson(&plan_args, &[&res_req])?[0]
        ));
        let r_res = run_app_control_ndjson(&build_args, &[&res_req])?;
        assert_eq!(
            r_res[0]["result"]["structuredContent"]["updated"].as_bool(),
            Some(true)
        );
        assert_eq!(
            r_res[0]["result"]["structuredContent"]["resolved"].as_bool(),
            Some(true)
        );

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_workspace_fork_bg_tasks_and_machines()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live workspace/fork test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live workspace/fork test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("wf-s")?;
        let repo_dir = temp_dir("wf-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();

        // Real Git repo with a secret line in README.md to verify scrubbed file_read.
        for args in [
            vec!["init"],
            vec!["config", "user.name", "test"],
            vec!["config", "user.email", "test@example.com"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(out.status.success(), "git {args:?} failed");
        }
        std::fs::write(
            repo_dir.join("README.md"),
            "# parity\nsecret token=sk-proj-1234567890abcdefghijklmnop\n",
        )?;
        for args in [
            vec!["add", "README.md"],
            vec!["commit", "--no-gpg-sign", "-m", "init"],
        ] {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(&args)
                .output()?;
            assert!(out.status.success(), "git {args:?} failed");
        }

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let build_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Plan mode allows bg_tasks.summary & machine.list; denies session.fork.
        let r_plan = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.bg_tasks.summary","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.machine.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.session.fork","arguments":{"session_id":"parent-e2e"}}}"#,
            ],
        )?;
        assert_eq!(r_plan.len(), 3);
        assert!(
            !is_denied_response(&r_plan[0]),
            "bg_tasks.summary failed: {}",
            r_plan[0]
        );
        assert!(
            !is_denied_response(&r_plan[1]),
            "machine.list failed: {}",
            r_plan[1]
        );
        assert!(is_denied_response(&r_plan[2]));

        // 2. Build mode creates a worktree; Plan mode reads status, file_list, and scrubbed file_read.
        let r_wt = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.worktree.create","arguments":{"slug":"wf-wt","base_ref":"HEAD"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_wt[0]),
            "worktree.create failed: {}",
            r_wt[0]
        );
        let wt_id = r_wt[0]["result"]["structuredContent"]["worktree_id"]
            .as_str()
            .ok_or("missing worktree_id")?
            .to_owned();

        let status_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.worktree.status","arguments":{{"worktree_id":"{wt_id}"}}}}}}"#
        );
        let list_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.workspace.file_list","arguments":{{"worktree_id":"{wt_id}"}}}}}}"#
        );
        let read_req = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"srx.workspace.file_read","arguments":{{"worktree_id":"{wt_id}","rel_path":"README.md"}}}}}}"#
        );
        let r_ws = run_app_control_ndjson(&plan_args, &[&status_req, &list_req, &read_req])?;
        assert_eq!(r_ws.len(), 3);
        assert_eq!(
            r_ws[0]["result"]["structuredContent"]["exists"].as_bool(),
            Some(true),
            "worktree.status failed: {}",
            r_ws[0]
        );
        assert!(
            r_ws[1]["result"]["structuredContent"]["entries"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|e| e["rel_path"] == "README.md")),
            "workspace.file_list missing README.md: {}",
            r_ws[1]
        );
        let content = r_ws[2]["result"]["structuredContent"]["content_utf8"]
            .as_str()
            .ok_or("workspace.file_read missing content_utf8")?;
        assert!(
            content.contains("# parity"),
            "unexpected content: {content}"
        );
        assert!(
            !content.contains("sk-proj-"),
            "secret leaked in file_read: {content}"
        );

        // 3. Build mode forks a session into an isolated worktree.
        let r_fork = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.session.fork","arguments":{"session_id":"parent-e2e","isolated_worktree":true,"worktree_slug":"fork-e2e"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_fork[0]),
            "session.fork failed: {}",
            r_fork[0]
        );
        let fork_sc = &r_fork[0]["result"]["structuredContent"];
        assert!(
            fork_sc["new_session_id"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "missing new_session_id: {}",
            r_fork[0]
        );
        assert_eq!(fork_sc["worktree_slug"].as_str(), Some("fork-e2e"));

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_chat_sessions_and_backends()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live chat/backends test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live chat/backends test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("cb-s")?;
        let repo_dir = temp_dir("cb-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();
        std::fs::write(repo_dir.join("README.md"), "# chat parity\n")?;

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let build_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let approved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--human-approved",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Plan mode allows chat.list & chat.backends (redacting keyring_ref); denies create/delete.
        let r_plan = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.chat.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.chat.backends","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.chat.create","arguments":{"title":"blocked"}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.chat.delete","arguments":{"session_id":"chat-none"}}}"#,
            ],
        )?;
        assert_eq!(r_plan.len(), 4);
        assert!(
            !is_denied_response(&r_plan[0]),
            "chat.list failed: {}",
            r_plan[0]
        );
        assert!(
            r_plan[0]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some(),
            "chat.list missing items array: {}",
            r_plan[0]
        );
        assert!(
            !is_denied_response(&r_plan[1]),
            "chat.backends failed: {}",
            r_plan[1]
        );
        assert!(!r_plan[1].to_string().contains("\"keyring_ref\""));
        assert!(is_denied_response(&r_plan[2]));
        assert!(is_denied_response(&r_plan[3]));

        // 2. Build mode creates (scrubbing secret), gets, updates/archives, and filters list.
        let r_create = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.chat.create","arguments":{"title":"audit token=sk-proj-1234567890abcdefghijklmnop","agent_mode":"plan"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_create[0]),
            "chat.create failed: {}",
            r_create[0]
        );
        assert!(!r_create[0].to_string().contains("sk-proj-"));
        let sid = r_create[0]["result"]["structuredContent"]["session_id"]
            .as_str()
            .ok_or("missing chat session_id")?
            .to_owned();

        let get_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.chat.get","arguments":{{"session_id":"{sid}"}}}}}}"#
        );
        let r_get = run_app_control_ndjson(&plan_args, &[&get_req])?;
        assert!(
            !is_denied_response(&r_get[0]),
            "chat.get failed: {}",
            r_get[0]
        );
        assert_eq!(
            r_get[0]["result"]["structuredContent"]["session"]["session_id"].as_str(),
            Some(sid.as_str())
        );

        let upd_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.chat.update","arguments":{{"session_id":"{sid}","title":"renamed","archived":true}}}}}}"#
        );
        let r_upd = run_app_control_ndjson(&build_args, &[&upd_req])?;
        assert!(
            !is_denied_response(&r_upd[0]),
            "chat.update failed: {}",
            r_upd[0]
        );
        assert_eq!(
            r_upd[0]["result"]["structuredContent"]["title"].as_str(),
            Some("renamed")
        );
        assert_eq!(
            r_upd[0]["result"]["structuredContent"]["archived"].as_bool(),
            Some(true)
        );

        let r_list = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.chat.list","arguments":{"include_archived":false}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.chat.list","arguments":{"include_archived":true}}}"#,
            ],
        )?;
        let active_items = r_list[0]["result"]["structuredContent"]["items"]
            .as_array()
            .ok_or("active chat.list missing items")?;
        assert!(
            !active_items
                .iter()
                .any(|c| c["session_id"].as_str() == Some(sid.as_str()))
        );
        let all_items = r_list[1]["result"]["structuredContent"]["items"]
            .as_array()
            .ok_or("all chat.list missing items")?;
        assert!(
            all_items
                .iter()
                .any(|c| c["session_id"].as_str() == Some(sid.as_str()))
        );

        // 3. Delete requires --human-approved.
        let del_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.chat.delete","arguments":{{"session_id":"{sid}"}}}}}}"#
        );
        assert!(is_denied_response(
            &run_app_control_ndjson(&build_args, &[&del_req])?[0]
        ));
        let r_del = run_app_control_ndjson(&approved_args, &[&del_req])?;
        assert!(
            !is_denied_response(&r_del[0]),
            "chat.delete failed: {}",
            r_del[0]
        );
        assert_eq!(
            r_del[0]["result"]["structuredContent"]["deleted"].as_bool(),
            Some(true)
        );

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_orchestration_runs_tasks_and_gates()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live orch test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live orch test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("or-s")?;
        let repo_dir = temp_dir("or-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();
        std::fs::write(repo_dir.join("README.md"), "# orch parity\n")?;

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let build_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Plan mode allows run.list and denies run.create.
        let r_plan = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.run.list","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.run.create","arguments":{"name":"blocked"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_plan[0]),
            "run.list failed: {}",
            r_plan[0]
        );
        assert!(
            r_plan[0]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some(),
            "run.list missing items: {}",
            r_plan[0]
        );
        assert!(is_denied_response(&r_plan[1]));

        // 2. Build mode creates a run, task, and human gate (scrubbing secrets).
        let r_run = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.run.create","arguments":{"name":"wave token=sk-proj-1234567890abcdefghijklmnop","max_depth":2}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_run[0]),
            "run.create failed: {}",
            r_run[0]
        );
        assert!(!r_run[0].to_string().contains("sk-proj-"));
        let run_id = r_run[0]["result"]["structuredContent"]["id"]
            .as_str()
            .ok_or("missing run id")?
            .to_owned();

        let task_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.task.create","arguments":{{"run_id":"{run_id}","title":"t1","spec":"implement"}}}}}}"#
        );
        let r_task = run_app_control_ndjson(&build_args, &[&task_req])?;
        assert!(
            !is_denied_response(&r_task[0]),
            "task.create failed: {}",
            r_task[0]
        );
        let task_id = r_task[0]["result"]["structuredContent"]["id"]
            .as_str()
            .ok_or("missing task id")?
            .to_owned();

        let gate_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.gate.create","arguments":{{"run_id":"{run_id}","task_id":"{task_id}","question":"approve token=sk-proj-1234567890abcdefghijklmnop?","options":["approve","reject"]}}}}}}"#
        );
        let r_gate = run_app_control_ndjson(&build_args, &[&gate_req])?;
        assert!(
            !is_denied_response(&r_gate[0]),
            "gate.create failed: {}",
            r_gate[0]
        );
        assert!(!r_gate[0].to_string().contains("sk-proj-"));
        assert_eq!(
            r_gate[0]["result"]["structuredContent"]["status"].as_str(),
            Some("open")
        );

        // 3. Plan mode lists tasks, workers, and gates.
        let tlist_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.task.list","arguments":{{"run_id":"{run_id}"}}}}}}"#
        );
        let wlist_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"srx.worker.list","arguments":{{"run_id":"{run_id}"}}}}}}"#
        );
        let glist_req = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"srx.gate.list","arguments":{{"run_id":"{run_id}"}}}}}}"#
        );
        let r_lists = run_app_control_ndjson(&plan_args, &[&tlist_req, &wlist_req, &glist_req])?;
        assert!(
            r_lists[0]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some_and(|a| a.iter().any(|t| t["id"].as_str() == Some(task_id.as_str()))),
            "task.list missing task: {}",
            r_lists[0]
        );
        assert!(
            r_lists[1]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some(),
            "worker.list missing items: {}",
            r_lists[1]
        );
        assert!(
            r_lists[2]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some_and(|a| a.iter().any(|g| g["status"].as_str() == Some("open"))),
            "gate.list missing open gate: {}",
            r_lists[2]
        );

        // 4. Build mode marks the run completed.
        let upd_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.run.update","arguments":{{"run_id":"{run_id}","status":"completed"}}}}}}"#
        );
        let r_upd = run_app_control_ndjson(&build_args, &[&upd_req])?;
        assert!(
            !is_denied_response(&r_upd[0]),
            "run.update failed: {}",
            r_upd[0]
        );
        assert_eq!(
            r_upd[0]["result"]["structuredContent"]["status"].as_str(),
            Some("completed")
        );

        Ok(())
    }

    #[test]
    fn srx_mcp_app_control_live_mailbox_card_wakeup_and_autopilot()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_sibling_bin("srxd") else {
            eprintln!("skipping live mailbox/card test: sibling srxd binary not yet built");
            return Ok(());
        };
        if find_sibling_bin("srx-mcp").is_none() {
            eprintln!("skipping live mailbox/card test: sibling srx-mcp binary not yet built");
            return Ok(());
        }

        let state_dir = temp_dir("mb-s")?;
        let repo_dir = temp_dir("mb-r")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();
        std::fs::write(repo_dir.join("README.md"), "# mailbox parity\n")?;
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Sharbh Test"],
            vec!["config", "user.email", "test@example.invalid"],
            vec!["config", "commit.gpgsign", "false"],
            vec!["add", "README.md"],
            vec!["commit", "-m", "init"],
        ] {
            let status = Command::new("git")
                .args(&args)
                .current_dir(&repo_dir)
                .status()?;
            assert!(status.success(), "git {:?} failed", args);
        }

        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &repo_str])
            .spawn()?;

        struct DaemonGuard {
            child: Option<std::process::Child>,
            state_dir: std::path::PathBuf,
            repo_dir: std::path::PathBuf,
            state_str: String,
        }
        impl Drop for DaemonGuard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.repo_dir);
            }
        }
        let _guard = DaemonGuard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            repo_dir: repo_dir.clone(),
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let plan_args = [
            "mcp",
            "app-control",
            "--mode",
            "plan",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let build_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];
        let approved_args = [
            "mcp",
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--human-approved",
            "--state-dir",
            &state_str,
            "--repo-root",
            &repo_str,
        ];

        // 1. Create a run, send scrubbed mailbox message, and check read-only (read == false).
        let r_run = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.run.create","arguments":{"name":"mb-wave","max_depth":2}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_run[0]),
            "run.create failed: {}",
            r_run[0]
        );
        let run_id = r_run[0]["result"]["structuredContent"]["id"]
            .as_str()
            .ok_or("missing run id")?
            .to_owned();

        let send_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.mailbox.send","arguments":{{"run_id":"{run_id}","sender":"coord","recipient":"worker-1","body":"ping token=sk-proj-1234567890abcdefghijklmnop"}}}}}}"#
        );
        let r_send = run_app_control_ndjson(&build_args, &[&send_req])?;
        assert!(
            !is_denied_response(&r_send[0]),
            "mailbox.send failed: {}",
            r_send[0]
        );
        assert!(!r_send[0].to_string().contains("sk-proj-"));
        assert_eq!(
            r_send[0]["result"]["structuredContent"]["read"].as_bool(),
            Some(false)
        );

        let check_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.mailbox.check","arguments":{{"run_id":"{run_id}","recipient":"worker-1"}}}}}}"#
        );
        let r_check = run_app_control_ndjson(&plan_args, &[&check_req])?;
        assert!(
            r_check[0]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0]["read"].as_bool() == Some(false)),
            "mailbox.check unexpected: {}",
            r_check[0]
        );

        // 2. Create a worktree and transition its board card state to in-review.
        let r_wt = run_app_control_ndjson(
            &build_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.worktree.create","arguments":{"slug":"card-wt","base_ref":"main"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_wt[0]),
            "worktree.create failed: {}",
            r_wt[0]
        );
        let wt_id = r_wt[0]["result"]["structuredContent"]["worktree_id"]
            .as_str()
            .ok_or("missing worktree_id")?
            .to_owned();

        let card_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.worktree.update_card","arguments":{{"worktree_id":"{wt_id}","card_state":"in-review"}}}}}}"#
        );
        let r_card = run_app_control_ndjson(&build_args, &[&card_req])?;
        assert!(
            !is_denied_response(&r_card[0]),
            "worktree.update_card failed: {}",
            r_card[0]
        );
        assert_eq!(
            r_card[0]["result"]["structuredContent"]["card_state"].as_str(),
            Some("in-review")
        );

        // 3. List wakeups for a valid workspace UUID and explain a created schedule.
        let r_wake = run_app_control_ndjson(
            &plan_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.wakeup.list","arguments":{"workspace_id":"11111111-1111-1111-1111-111111111111"}}}"#,
            ],
        )?;
        assert!(
            r_wake[0]["result"]["structuredContent"]["items"]
                .as_array()
                .is_some_and(Vec::is_empty),
            "wakeup.list unexpected: {}",
            r_wake[0]
        );

        let r_sched = run_app_control_ndjson(
            &approved_args,
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.schedule.create","arguments":{"name":"ap-live","cron_expr":"0 4 * * *","prompt":"daily audit"}}}"#,
            ],
        )?;
        assert!(
            !is_denied_response(&r_sched[0]),
            "schedule.create failed: {}",
            r_sched[0]
        );
        let sched_id = r_sched[0]["result"]["structuredContent"]["schedule_id"]
            .as_str()
            .ok_or("missing schedule_id")?
            .to_owned();

        let explain_req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"srx.autopilot.explain","arguments":{{"automation_id":"{sched_id}"}}}}}}"#
        );
        let r_exp = run_app_control_ndjson(&plan_args, &[&explain_req])?;
        assert!(
            !is_denied_response(&r_exp[0]),
            "autopilot.explain failed: {}",
            r_exp[0]
        );
        assert_eq!(
            r_exp[0]["result"]["structuredContent"]["draft_only"].as_bool(),
            Some(true)
        );
        assert_eq!(
            r_exp[0]["result"]["structuredContent"]["automation_id"].as_str(),
            Some(sched_id.as_str())
        );

        Ok(())
    }
}

#[test]
fn srx_machine_wsl_check_and_layout_check_enforce_ff110_ff113_rules()
-> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};

    if find_sibling_bin("srx-remote").is_none() {
        eprintln!("skipping wsl-check/layout-check test: sibling srx-remote binary not yet built");
        return Ok(());
    }

    let raw_dir = temp_dir("wsl-lay")?;
    let dir = std::fs::canonicalize(&raw_dir)?;
    let relay_path = dir.join("srx-wsl-relay");
    let payload = b"srx-wsl-relay-e2e-payload";
    std::fs::write(&relay_path, payload)?;
    let sha_hex = format!("{:x}", Sha256::digest(payload));
    let wrong_sha = "c".repeat(64);
    let relay_str = relay_path.to_string_lossy().into_owned();

    let ok_wsl = run_srx(&[
        "machine",
        "wsl-check",
        "--distro",
        "ubuntu",
        "--binary",
        &relay_str,
        "--sha256",
        &sha_hex,
        "--cid",
        "2",
        "--port",
        "7842",
        "--json",
    ])?;
    assert!(
        ok_wsl.status.success(),
        "srx machine wsl-check failed: {}",
        String::from_utf8_lossy(&ok_wsl.stderr)
    );
    let wj: Value = serde_json::from_slice(&ok_wsl.stdout)?;
    assert_eq!(wj["verified"].as_bool(), Some(true));
    assert_eq!(wj["vsock_handshake"].as_str(), Some("verified"));

    for bad_args in [
        vec![
            "machine",
            "wsl-check",
            "--distro",
            "ubuntu",
            "--binary",
            &relay_str,
            "--sha256",
            &sha_hex,
            "--tcp-loopback",
            "7842",
        ],
        vec![
            "machine",
            "wsl-check",
            "--distro",
            "ubuntu",
            "--binary",
            &relay_str,
            "--sha256",
            &sha_hex,
            "--cid",
            "2",
            "--port",
            "7842",
            "--login-shell",
        ],
        vec![
            "machine",
            "wsl-check",
            "--distro",
            "ubuntu",
            "--binary",
            &relay_str,
            "--sha256",
            &wrong_sha,
            "--cid",
            "2",
            "--port",
            "7842",
        ],
    ] {
        let out = run_srx(&bad_args)?;
        assert!(
            !out.status.success(),
            "expected wsl-check failure for {bad_args:?}"
        );
    }

    let ok_layout = dir.join("layout.json");
    std::fs::write(
        &ok_layout,
        r#"{
            "schema_version": 1,
            "host_id": "dev-1",
            "workspace_name": "sharbh",
            "active_pane_id": "p1",
            "captured_ns": 100,
            "panes": [{
                "pane_id": "p1",
                "title": "Editor",
                "weight_pct": 50,
                "split": "horizontal",
                "children": [{"pane_id": "p2", "title": "Terminal", "weight_pct": 50}]
            }]
        }"#,
    )?;
    let ok_lay = run_srx(&[
        "machine",
        "layout-check",
        "--file",
        &ok_layout.to_string_lossy(),
        "--json",
    ])?;
    assert!(
        ok_lay.status.success(),
        "srx machine layout-check failed: {}",
        String::from_utf8_lossy(&ok_lay.stderr)
    );
    let lj: Value = serde_json::from_slice(&ok_lay.stdout)?;
    assert_eq!(lj["valid"].as_bool(), Some(true));
    assert_eq!(lj["pane_count"].as_u64(), Some(2));

    let evil_layout = dir.join("evil-layout.json");
    std::fs::write(
        &evil_layout,
        r#"{"schema_version":1,"host_id":"dev-1","workspace_name":"sharbh","captured_ns":100,"panes":[{"pane_id":"p1","title":"Term","weight_pct":100,"command":"rm -rf /"}]}"#,
    )?;
    assert!(
        !run_srx(&[
            "machine",
            "layout-check",
            "--file",
            &evil_layout.to_string_lossy()
        ])?
        .status
        .success()
    );

    let secret_layout = dir.join("secret-layout.json");
    std::fs::write(
        &secret_layout,
        r#"{"schema_version":1,"host_id":"dev-1","workspace_name":"sk-proj-1234567890abcdefghijklmnop","captured_ns":100,"panes":[]}"#,
    )?;
    assert!(
        !run_srx(&[
            "machine",
            "layout-check",
            "--file",
            &secret_layout.to_string_lossy()
        ])?
        .status
        .success()
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_voice_self_test_dictate_phonemize_and_live_srxd_check_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    if find_sibling_bin("srx-voice").is_none() {
        eprintln!("skipping srx_voice test: sibling srx-voice binary not yet built");
        return Ok(());
    }

    let st = run_srx(&["voice", "self-test"])?;
    assert!(
        st.status.success(),
        "srx voice self-test failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(
        st_out.contains("license=pass airgap=pass vad=pass g2p=pass lease=pass safety=pass"),
        "unexpected srx voice self-test output: {st_out}"
    );

    let dic = run_srx(&[
        "voice",
        "dictate",
        "--text",
        "check sharp build",
        "--term",
        "Sharbh",
        "--alias",
        "sharp=Sharbh",
        "--risk",
        "read-only",
        "--json",
    ])?;
    assert!(
        dic.status.success(),
        "srx voice dictate failed: {}",
        String::from_utf8_lossy(&dic.stderr)
    );
    let dj: Value = serde_json::from_slice(&dic.stdout)?;
    assert_eq!(dj["transcript"].as_str(), Some("check Sharbh build"));
    assert_eq!(dj["human_approved"].as_bool(), Some(false));
    assert_eq!(dj["verdict"].as_str(), Some("stage_draft_only"));
    assert_eq!(dj["vad_state"].as_str(), Some("mic"));

    for bad_args in [
        vec![
            "voice",
            "dictate",
            "--text",
            "deploy prod",
            "--risk",
            "external-mutation",
        ],
        vec![
            "voice",
            "dictate",
            "--text",
            "hello",
            "--egress",
            "airgap",
            "--upload-url",
            "https://cloud.example/mic",
        ],
        vec!["voice", "dictate", "--text", "hello", "--speaker-id"],
    ] {
        let out = run_srx(&bad_args)?;
        assert!(
            !out.status.success(),
            "expected srx voice failure for {bad_args:?}"
        );
    }

    let ph_live = run_srx(&[
        "voice",
        "phonemize",
        "--text",
        "sharbh build passed",
        "--json",
    ])?;
    assert!(
        ph_live.status.success(),
        "srx voice phonemize failed: {}",
        String::from_utf8_lossy(&ph_live.stderr)
    );
    let plj: Value = serde_json::from_slice(&ph_live.stdout)?;
    assert!(plj["phoneme_count"].as_u64().unwrap_or(0) > 0);
    assert!(plj["sample_count"].as_u64().unwrap_or(0) > 0);
    assert_eq!(plj["barge_in"].as_bool(), Some(false));

    let ph_barge = run_srx(&[
        "voice",
        "phonemize",
        "--text",
        "sharbh build passed",
        "--barge-in",
        "--json",
    ])?;
    assert!(
        ph_barge.status.success(),
        "srx voice phonemize --barge-in failed: {}",
        String::from_utf8_lossy(&ph_barge.stderr)
    );
    let pbj: Value = serde_json::from_slice(&ph_barge.stdout)?;
    assert!(pbj["phoneme_count"].as_u64().unwrap_or(0) > 0);
    assert_eq!(pbj["barge_in"].as_bool(), Some(true));
    assert_eq!(pbj["barge_in_zeroed"].as_bool(), Some(true));

    #[cfg(unix)]
    if let Some(srxd_bin) = find_sibling_bin("srxd") {
        use std::process::Command;
        use std::time::{Duration, Instant};

        let state_dir = temp_dir("vc-s")?;
        let work_dir = temp_dir("vc-w")?;
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();
        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &work_str])
            .spawn()?;

        struct Guard {
            child: Option<std::process::Child>,
            state_dir: PathBuf,
            work_dir: PathBuf,
            state_str: String,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = run_srx(&["daemon", "stop", "--state-dir", &self.state_str]);
                if let Some(mut c) = self.child.take() {
                    let _ = c.wait();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
                let _ = std::fs::remove_dir_all(&self.work_dir);
            }
        }
        let _guard = Guard {
            child: Some(srxd),
            state_dir: state_dir.clone(),
            work_dir,
            state_str: state_str.clone(),
        };

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !sock.exists() {
            return Err("srxd did not bind client.sock within 5s".into());
        }

        let chk = run_srx(&[
            "voice",
            "check",
            "status",
            "check",
            "--state-dir",
            &state_str,
            "--json",
        ])?;
        assert!(
            chk.status.success(),
            "srx voice check failed: {}",
            String::from_utf8_lossy(&chk.stderr)
        );
        let cj: Value = serde_json::from_slice(&chk.stdout)?;
        assert!(
            cj["sanitized_transcript"].is_string(),
            "voice check JSON missing sanitized_transcript: {cj}"
        );
    }

    Ok(())
}

#[test]
fn srx_machine_ssh_check_and_oauth_check_enforce_ff111_ff118_rules()
-> Result<(), Box<dyn std::error::Error>> {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    if find_sibling_bin("srx-remote").is_none() {
        eprintln!("skipping ssh-check/oauth-check test: sibling srx-remote binary not yet built");
        return Ok(());
    }

    let raw_dir = temp_dir("ssh-oauth")?;
    let dir = std::fs::canonicalize(&raw_dir)?;

    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let vk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let bin_path = dir.join("srxd-v2");
    let bin_bytes = b"srxd-v2-e2e-binary";
    std::fs::write(&bin_path, bin_bytes)?;
    let bin_sha: [u8; 32] = Sha256::digest(bin_bytes).into();

    let target_id = "prod-e2e";
    let major: u16 = 1;
    let minor: u16 = 0;
    let release_epoch_ns: i64 = 2_000;
    let health_timeout_ms: u64 = 5_000;

    let mut msg = Vec::with_capacity(96 + target_id.len());
    msg.extend_from_slice(b"SRX-REMOTE-SRXD-V1\0");
    msg.extend_from_slice(&(target_id.len() as u64).to_le_bytes());
    msg.extend_from_slice(target_id.as_bytes());
    msg.extend_from_slice(&bin_sha);
    msg.extend_from_slice(&major.to_le_bytes());
    msg.extend_from_slice(&minor.to_le_bytes());
    msg.extend_from_slice(&release_epoch_ns.to_le_bytes());
    msg.extend_from_slice(&health_timeout_ms.to_le_bytes());
    let sig_hex: String = sk
        .sign(&msg)
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let plan_path = dir.join("plan.json");
    let plan_json = serde_json::json!({
        "target_id": target_id,
        "binary_sha256": bin_sha.to_vec(),
        "ed25519_sig": sig_hex,
        "min_protocol_ver": { "major": major, "minor": minor },
        "release_epoch_ns": release_epoch_ns,
        "health_timeout_ms": health_timeout_ms,
    });
    std::fs::write(&plan_path, serde_json::to_vec(&plan_json)?)?;
    let bin_str = bin_path.to_string_lossy().into_owned();
    let plan_str = plan_path.to_string_lossy().into_owned();

    let ok_ssh = run_srx(&[
        "machine",
        "ssh-check",
        "--binary",
        &bin_str,
        "--plan",
        &plan_str,
        "--verifying-key",
        &vk_hex,
        "--host-proto",
        "1.2",
        "--active-epoch-ns",
        "1000",
        "--json",
    ])?;
    assert!(
        ok_ssh.status.success(),
        "srx machine ssh-check failed: {}",
        String::from_utf8_lossy(&ok_ssh.stderr)
    );
    let sj: Value = serde_json::from_slice(&ok_ssh.stdout)?;
    assert_eq!(sj["activated"].as_bool(), Some(true));

    // Epoch downgrade and simulated health-probe rollback must fail closed.
    assert!(
        !run_srx(&[
            "machine",
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "2000",
        ])?
        .status
        .success()
    );
    assert!(
        !run_srx(&[
            "machine",
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "1000",
            "--simulate-probe-fail",
        ])?
        .status
        .success()
    );

    let ok_oauth = run_srx(&[
        "machine",
        "oauth-check",
        "--bind",
        "127.0.0.1:48080",
        "--provider-host",
        "github.com",
        "--json",
    ])?;
    assert!(
        ok_oauth.status.success(),
        "srx machine oauth-check failed: {}",
        String::from_utf8_lossy(&ok_oauth.stderr)
    );
    let oj: Value = serde_json::from_slice(&ok_oauth.stdout)?;
    assert_eq!(oj["verified"].as_bool(), Some(true));
    assert_eq!(oj["replay_blocked"].as_bool(), Some(true));

    assert!(
        !run_srx(&[
            "machine",
            "oauth-check",
            "--bind",
            "0.0.0.0:48080",
            "--provider-host",
            "github.com",
        ])?
        .status
        .success()
    );
    assert!(
        !run_srx(&[
            "machine",
            "oauth-check",
            "--bind",
            "127.0.0.1:48080",
            "--provider-host",
            "github.com",
            "--ttl-secs",
            "901",
        ])?
        .status
        .success()
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_machine_devcontainer_and_cloud_leases_enforce_ff162_ff112_rules()
-> Result<(), Box<dyn std::error::Error>> {
    if find_sibling_bin("srx-remote").is_none() {
        eprintln!("skipping devcontainer/cloud E2E test: sibling srx-remote binary not yet built");
        return Ok(());
    }

    let raw_dir = temp_dir("devc-cloud")?;
    let dir = std::fs::canonicalize(&raw_dir)?;

    // FF-162 / FF-164: devcontainer-check through live `srx` -> `srx-remote`.
    let plain_dc = dir.join("devcontainer-plain.jsonc");
    std::fs::write(
        &plain_dc,
        r#"{
            // comment allowed
            "name": "e2e-dev",
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "forwardPorts": [4000]
        }"#,
    )?;
    let ok_plain = run_srx(&[
        "machine",
        "devcontainer-check",
        "--file",
        plain_dc.to_string_lossy().as_ref(),
        "--json",
    ])?;
    assert!(
        ok_plain.status.success(),
        "srx machine devcontainer-check failed: {}",
        String::from_utf8_lossy(&ok_plain.stderr)
    );
    let pj: Value = serde_json::from_slice(&ok_plain.stdout)?;
    assert_eq!(pj["valid"].as_bool(), Some(true));
    assert_eq!(pj["hooks_allowed"].as_bool(), Some(false));

    let hook_dc = dir.join("devcontainer-hook.jsonc");
    std::fs::write(
        &hook_dc,
        r#"{
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "postCreateCommand": ["cargo", "--version"]
        }"#,
    )?;
    let hook_str = hook_dc.to_string_lossy().into_owned();
    assert!(
        !run_srx(&["machine", "devcontainer-check", "--file", &hook_str])?
            .status
            .success()
    );
    let ok_hook = run_srx(&[
        "machine",
        "devcontainer-check",
        "--file",
        &hook_str,
        "--trust-grant",
        "--approved-by",
        "sarvex",
        "--workspace-digest",
        "sha256:beef",
        "--json",
    ])?;
    assert!(
        ok_hook.status.success(),
        "trusted srx machine devcontainer-check failed: {}",
        String::from_utf8_lossy(&ok_hook.stderr)
    );
    let hj: Value = serde_json::from_slice(&ok_hook.stdout)?;
    assert_eq!(hj["approved_hook_count"].as_u64(), Some(1));
    assert_eq!(hj["hooks_allowed"].as_bool(), Some(true));

    let bad_dc = dir.join("devcontainer-mount.json");
    std::fs::write(
        &bad_dc,
        r#"{
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "mounts": ["/var/run/docker.sock:/var/run/docker.sock"]
        }"#,
    )?;
    assert!(
        !run_srx(&[
            "machine",
            "devcontainer-check",
            "--file",
            bad_dc.to_string_lossy().as_ref(),
        ])?
        .status
        .success()
    );

    // FF-112: persistent cloud lease provision -> list -> reap -> list via `srx machine`.
    let recipes = dir.join("recipes.toml");
    std::fs::write(
        &recipes,
        r#"[environment_recipes.ci]
provider = "hetzner"
region = "eu-central"
image = "ubuntu-24.04"
cpu_cores = 2
memory_mib = 4096
default_ttl_secs = 60
max_spend_micro_usd = 250000
"#,
    )?;
    let recipes_str = recipes.to_string_lossy().into_owned();
    let state_dir = dir.join("cloud-state");
    let state_str = state_dir.to_string_lossy().into_owned();

    // Reject untrusted layer, missing opt-in, and under-funded cost cap.
    for bad in [
        vec![
            "machine",
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "ci",
            "--layer",
            "user-global",
            "--user-global-opt-in",
            "--approved-cost-micro-usd",
            "250000",
            "--approved-ttl-secs",
            "60",
        ],
        vec![
            "machine",
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "ci",
            "--approved-cost-micro-usd",
            "250000",
            "--approved-ttl-secs",
            "60",
        ],
        vec![
            "machine",
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "ci",
            "--user-global-opt-in",
            "--approved-cost-micro-usd",
            "100000",
            "--approved-ttl-secs",
            "60",
        ],
    ] {
        assert!(
            !run_srx(&bad)?.status.success(),
            "expected failure for {bad:?}"
        );
    }

    let start_ns: i64 = 2_000_000_000_000;
    let expiry_ns: i64 = start_ns + 60 * 1_000_000_000;
    let prov = run_srx(&[
        "machine",
        "cloud-provision",
        "--recipes",
        &recipes_str,
        "--recipe",
        "ci",
        "--user-global-opt-in",
        "--approved-cost-micro-usd",
        "250000",
        "--approved-ttl-secs",
        "120",
        "--client-token",
        "e2e-secret-token",
        "--activate-instance",
        "vm-e2e-1",
        "--state-dir",
        &state_str,
        "--now-ns",
        &start_ns.to_string(),
        "--json",
    ])?;
    assert!(
        prov.status.success(),
        "srx machine cloud-provision failed: {}",
        String::from_utf8_lossy(&prov.stderr)
    );
    let prov_text = String::from_utf8_lossy(&prov.stdout);
    assert!(
        !prov_text.contains("e2e-secret-token"),
        "srx machine cloud-provision leaked client_token: {prov_text}"
    );
    let pv: Value = serde_json::from_str(&prov_text)?;
    let lease_id = pv["lease_id"]
        .as_str()
        .ok_or("missing lease_id")?
        .to_owned();
    assert_eq!(pv["state"].as_str(), Some("active"));
    assert_eq!(pv["persisted"].as_bool(), Some(true));

    let list1 = run_srx(&["machine", "cloud-list", "--state-dir", &state_str, "--json"])?;
    assert!(
        list1.status.success(),
        "srx machine cloud-list failed: {}",
        String::from_utf8_lossy(&list1.stderr)
    );
    let list1_text = String::from_utf8_lossy(&list1.stdout);
    assert!(
        !list1_text.contains("e2e-secret-token"),
        "srx machine cloud-list leaked client_token: {list1_text}"
    );
    let lv1: Value = serde_json::from_str(&list1_text)?;
    assert_eq!(lv1["count"].as_u64(), Some(1));
    assert_eq!(
        lv1["leases"][0]["lease_id"].as_str(),
        Some(lease_id.as_str())
    );

    let reap_due = run_srx(&[
        "machine",
        "cloud-reap",
        "--state-dir",
        &state_str,
        "--now-ns",
        &expiry_ns.to_string(),
        "--json",
    ])?;
    assert!(reap_due.status.success());
    let rv: Value = serde_json::from_slice(&reap_due.stdout)?;
    assert_eq!(rv["count"].as_u64(), Some(1));
    assert_eq!(rv["reaped"][0].as_str(), Some(lease_id.as_str()));

    let list2 = run_srx(&["machine", "cloud-list", "--state-dir", &state_str, "--json"])?;
    assert!(list2.status.success());
    let lv2: Value = serde_json::from_slice(&list2.stdout)?;
    assert_eq!(lv2["count"].as_u64(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_machine_dispatch_check_and_archive_enforce_ff122_mesh_rules()
-> Result<(), Box<dyn std::error::Error>> {
    if find_sibling_bin("srx-remote").is_none() {
        eprintln!("skipping dispatch/archive E2E test: sibling srx-remote binary not yet built");
        return Ok(());
    }

    let raw_dir = temp_dir("disp-arch")?;
    let dir = std::fs::canonicalize(&raw_dir)?;

    // FF-122: live `srx machine dispatch-check` -> `srx-remote`.
    let ok_disp = run_srx(&[
        "machine",
        "dispatch-check",
        "--host-id",
        "build-eu",
        "--transport",
        "iroh",
        "--host-egress",
        "lan",
        "--required-egress",
        "lan",
        "--cargo-arg",
        "test",
        "--cargo-arg",
        "--release",
        "--isolated-target-dir",
        "/var/cache/srx/target",
        "--json",
    ])?;
    assert!(
        ok_disp.status.success(),
        "srx machine dispatch-check failed: {}",
        String::from_utf8_lossy(&ok_disp.stderr)
    );
    let dj: Value = serde_json::from_slice(&ok_disp.stdout)?;
    assert_eq!(dj["verified"].as_bool(), Some(true));
    assert_eq!(dj["cargo_offload_validated"].as_bool(), Some(true));

    for bad in [
        vec![
            "machine",
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
        ],
        vec![
            "machine",
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--unhealthy",
        ],
        vec![
            "machine",
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--cargo-arg=-Z",
            "--isolated-target-dir",
            "/var/cache/srx/target",
        ],
    ] {
        assert!(
            !run_srx(&bad)?.status.success(),
            "expected failure for {bad:?}"
        );
    }

    // Deterministic archive pack/verify through live `srx` -> `srx-remote`.
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("nested"))?;
    std::fs::write(src.join("one.txt"), "one\n")?;
    std::fs::write(src.join("nested/two.txt"), "two\n")?;
    let tar1 = dir.join("a.tar");
    let tar2 = dir.join("b.tar");

    let p1 = run_srx(&[
        "machine",
        "archive-pack",
        "--dir",
        src.to_string_lossy().as_ref(),
        "--out",
        tar1.to_string_lossy().as_ref(),
        "--json",
    ])?;
    assert!(
        p1.status.success(),
        "srx machine archive-pack 1 failed: {}",
        String::from_utf8_lossy(&p1.stderr)
    );
    let p2 = run_srx(&[
        "machine",
        "archive-pack",
        "--dir",
        src.to_string_lossy().as_ref(),
        "--out",
        tar2.to_string_lossy().as_ref(),
        "--json",
    ])?;
    assert!(p2.status.success());
    let pj1: Value = serde_json::from_slice(&p1.stdout)?;
    let pj2: Value = serde_json::from_slice(&p2.stdout)?;
    let sha = pj1["sha256"].as_str().ok_or("missing sha256")?.to_owned();
    assert_eq!(Some(sha.as_str()), pj2["sha256"].as_str());

    let ok_ver = run_srx(&[
        "machine",
        "archive-verify",
        "--file",
        tar1.to_string_lossy().as_ref(),
        "--expected-sha256",
        &sha,
        "--json",
    ])?;
    assert!(
        ok_ver.status.success(),
        "srx machine archive-verify failed: {}",
        String::from_utf8_lossy(&ok_ver.stderr)
    );
    let vj: Value = serde_json::from_slice(&ok_ver.stdout)?;
    assert_eq!(vj["valid"].as_bool(), Some(true));
    assert_eq!(vj["digest_verified"].as_bool(), Some(true));
    assert_eq!(vj["file_count"].as_u64(), Some(2));

    let wrong_sha = "e".repeat(64);
    assert!(
        !run_srx(&[
            "machine",
            "archive-verify",
            "--file",
            tar1.to_string_lossy().as_ref(),
            "--expected-sha256",
            &wrong_sha,
        ])?
        .status
        .success()
    );
    assert!(
        !run_srx(&[
            "machine",
            "archive-verify",
            "--file",
            tar1.to_string_lossy().as_ref(),
            "--max-file-count",
            "1",
        ])?
        .status
        .success()
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
