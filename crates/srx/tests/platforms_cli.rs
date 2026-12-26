#![forbid(unsafe_code)]

//! Cross-repo CLI integration tests verifying `srx hub` and `srx gateway` against
//! deterministic wire artifacts emitted by `SharbhDev/hub` and `SharbhDev/gateway`.

use serde_json::Value;
use std::process::Command;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Exact `root.json` emitted by `srx-hub demo-publish` (`SharbhDev/hub`).
const HUB_DEMO_ROOT_JSON: &str = r#"{
  "schema_version": 1,
  "version": 1,
  "expires_utc_secs": 2000000000,
  "keys": {
    "demo-1": "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"
  },
  "root": { "threshold": 1, "key_ids": ["demo-1"] },
  "timestamp": { "threshold": 1, "key_ids": ["demo-1"] },
  "snapshot": { "threshold": 1, "key_ids": ["demo-1"] },
  "revocation": { "threshold": 1, "key_ids": ["demo-1"] },
  "targets": {
    "wasi_plugin": { "threshold": 1, "key_ids": ["demo-1"] }
  }
}"#;

/// Exact `snapshot.json` (`4,004 B`) emitted by `srx-hub demo-publish` (`SharbhDev/hub`).
const HUB_DEMO_SNAPSHOT_JSON: &str = r#"{"schema_version":1,"generated_utc_secs":1800000000,"root_envelope":{"payloadType":"application/vnd.sharbh.hub.tuf.root.v1+json","payload":"eyJzY2hlbWFfdmVyc2lvbiI6MSwidmVyc2lvbiI6MSwiZXhwaXJlc191dGNfc2VjcyI6MjAwMDAwMDAwMCwia2V5cyI6eyJkZW1vLTEiOiJjNjgyMjYzN2M3ZDMxMGVjNTc2MjdiZTAwYmEyNTlkMjUzNzQ5ZjRhYWY2NDQ0NzBjZmZiZTUzYTM1ZjczMjQyIn0sInJvb3QiOnsidGhyZXNob2xkIjoxLCJrZXlfaWRzIjpbImRlbW8tMSJdfSwidGltZXN0YW1wIjp7InRocmVzaG9sZCI6MSwia2V5X2lkcyI6WyJkZW1vLTEiXX0sInNuYXBzaG90Ijp7InRocmVzaG9sZCI6MSwia2V5X2lkcyI6WyJkZW1vLTEiXX0sInJldm9jYXRpb24iOnsidGhyZXNob2xkIjoxLCJrZXlfaWRzIjpbImRlbW8tMSJdfSwidGFyZ2V0cyI6eyJ3YXNpX3BsdWdpbiI6eyJ0aHJlc2hvbGQiOjEsImtleV9pZHMiOlsiZGVtby0xIl19fX0=","signatures":[{"keyid":"demo-1","sig":"n1Zfjg+D6mfmXWVYdHvAMre/mF9+ZvR+UtHsmQ+UqvNT5Lys4/jzNC99++kKlXdCyGD6z0X5bZ0bArnpzUsnAQ=="}]},"timestamp_envelope":{"payloadType":"application/vnd.sharbh.hub.tuf.timestamp.v1+json","payload":"eyJ2ZXJzaW9uIjoxLCJleHBpcmVzX3V0Y19zZWNzIjoyMDAwMDAwMDAwLCJzbmFwc2hvdF92ZXJzaW9uIjoxLCJzbmFwc2hvdF9zaGEyNTYiOiJjMWY5YjllYTU4MDE1MzY0NjEwNmM0YTUyNTc2NmU4MTAzZmQ5MjI4MDhmMjliYWY4MmMzMmFmYmZhOGM1MWYxIiwicmV2b2NhdGlvbl9lcG9jaCI6MX0=","signatures":[{"keyid":"demo-1","sig":"arCsjZl0tS2Wj7toUXcGiRWOkFwianLHEHIFhRyXkI+YF+sA9PlfdBvWV4boR3hdAj6c8iAUFCyTQ/iSDfPPCA=="}]},"snapshot_envelope":{"payloadType":"application/vnd.sharbh.hub.tuf.snapshot.v1+json","payload":"eyJ2ZXJzaW9uIjoxLCJleHBpcmVzX3V0Y19zZWNzIjoyMDAwMDAwMDAwLCJ0YXJnZXRzX3ZlcnNpb25zIjp7Indhc2lfcGx1Z2luIjp7InZlcnNpb24iOjEsInNoYTI1NiI6IjQ3OWM0YzJhYmNkMDA0OTI0ODFkYTNhNWVkY2IyZGRlM2YxMDVkN2ZlZmFkMDZlNDJkZDBhNDFmMDMxNmJiNWUiLCJieXRlcyI6MjIyfX0sInJldm9jYXRpb25fZXBvY2giOjEsInJldm9jYXRpb25fc2hhMjU2IjoiZmEyNmZjYmQxZTVlNjRjYmFmMGI1ZmJkYTllZTEwMjc0MDQ3YzQ5OTRlMTA4YTIxY2Y3ZWNkNjk3ZjViZTJiNiJ9","signatures":[{"keyid":"demo-1","sig":"6JnIFuGE9tPVOeQd9y+h8meqUjNBJs5RKgSUvlmNmQBs1mxU7vyvftRAlIz2C95LTErvnCTlhvbcfZ+ZpznNCQ=="}]},"revocation_envelope":{"payloadType":"application/vnd.sharbh.hub.tuf.revocation.v1+json","payload":"eyJlcG9jaCI6MSwiZXhwaXJlc191dGNfc2VjcyI6MjAwMDAwMDAwMCwicmV2b2tlZF9rZXlfaWRzIjpbXSwicmV2b2tlZF9tYW5pZmVzdF9zaGEyNTZzIjpbXX0=","signatures":[{"keyid":"demo-1","sig":"/NdmKqMVtNQ74xo/uuwGI/RVnHGDyggg4i8ZBZ62tqSjOoDVBJhv/5ssRYdo7HrkVaIv+Ma9I9YFbEe6KEKBAg=="}]},"targets_envelopes":{"wasi_plugin":{"payloadType":"application/vnd.sharbh.hub.tuf.targets.v1+json","payload":"eyJjbGFzcyI6Indhc2lfcGx1Z2luIiwidmVyc2lvbiI6MSwiZXhwaXJlc191dGNfc2VjcyI6MjAwMDAwMDAwMCwibWFuaWZlc3RzIjp7InBsdWdpbnMtd2FzaS9lY2hvIjp7InNoYTI1NiI6IjI2M2RkYzM5MzNlZGVjYzM0MzljNTJlODBiZmE0OTQzYWI5ODY1OWZjNzllMGUxMTg3OWUxZTJiN2M4NGU1ODUiLCJieXRlX3NpemUiOjQwOTYsImxpY2Vuc2Vfc3BkeCI6IkFwYWNoZS0yLjAifX19","signatures":[{"keyid":"demo-1","sig":"OaL+8BPx5AqScGufeGqYUXVcTFWf7VIAKfutPINrTs73+JPiGTZWWroAtc1gUrcew7QI9wEd+xb8xWpxyPVSBw=="}]}},"manifest_envelopes":{"plugins-wasi/echo":{"payloadType":"application/vnd.sharbh.hub.manifest.v1+json","payload":"eyJzY2hlbWFfdmVyc2lvbiI6MSwiaWQiOiJwbHVnaW5zLXdhc2kvZWNobyIsImNsYXNzIjoid2FzaV9wbHVnaW4iLCJ2ZXJzaW9uIjoiMC4xLjAiLCJsaWNlbnNlX3NwZHgiOiJBcGFjaGUtMi4wIiwic2hhMjU2IjoiMTExOTZhMWFhYWExNGZlYzhlZDg1NTFkNjk4MjMzNTZmYjQ2OTBmM2M4ZmRhYTBhYTI3NDE1MjgzYjUxODNmOSIsImJ5dGVfc2l6ZSI6NDA5NiwiY2h1bmtfc2l6ZSI6MCwiY2h1bmtfc2hhMjU2cyI6W10sIm1pcnJvcnMiOlt7InVybCI6Imh0dHBzOi8vaHViLnNoYXJiaC5kZXYvb2JqZWN0cy9wbHVnaW5zLXdhc2kvZWNoby53YXNtIiwiY29tbWl0X29pZCI6bnVsbCwicHJvdmlkZXIiOiJyMiJ9XSwiY2Fub25pY2FsX2NoYXRfdGVtcGxhdGUiOm51bGwsImlzX2JsaW5kX2hvbGRvdXQiOmZhbHNlLCJ3YXNpX2NhcGFiaWxpdHlfcHJvb2YiOnsid2l0X3dvcmxkIjoic2hhcmJoOmNvcmUvdG9vbC1ob3N0QDEuMC4wIiwiZGVjbGFyZWRfY2FwYWJpbGl0aWVzIjpbImJsb2JfcmVhZCIsImNsb2NrX3JlYWQiXSwiY2VkYXJfcG9saWN5X3NoYTI1NiI6ImJhY2ZhM2ZhYjhiMzRhODdmYmU2OGQyYjk0OWI4ZmI2MmJjMDkzOTQyYTg0ZmQ5YTA4NTQzZjE1YTBiNjNlZTIiLCJtYXhfZnVlbF9idWRnZXQiOjEwMDAwMCwibWF4X2xpbmVhcl9tZW1vcnlfYnl0ZXMiOjE2Nzc3MjE2LCJtYXhfd2FsbF90aW1lb3V0X21zIjo1MDAwLCJtYXhfdGFibGVfZWxlbWVudHMiOjEwMjR9fQ==","signatures":[{"keyid":"demo-1","sig":"ST2PlKgT0FARqWcRZZIRHM6grixZ3g7HdMx5ZpyQMUifg0UjvLo9iYwZkV0tzpZnDdbcJ28GI6Fqvbi8+xOZBQ=="}]}}}"#;

/// Deterministic Ed25519 + RFC 8785 JCS attestation vector matching `SharbhDev/gateway`.
const GATEWAY_GOLDEN_PUBKEY: &str =
    "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const GATEWAY_GOLDEN_HEADER: &str = "eyJrZXlfaWQiOiJndy0xIiwicGF5bG9hZCI6eyJyZXF1ZXN0X2lkIjoicmVxXzAxOTQiLCJ1cHN0cmVhbV9wcm92aWRlciI6InRvZ2V0aGVyIiwibW9kZWxfaWQiOiJkZWVwc2Vlay1haS9EZWVwU2Vlay1WMyIsInpkcl9jb250cmFjdF9pZCI6ImRwYS0yMDI2LTAxIiwiY2FjaGVfaGl0X3Rva2VucyI6NDA5NiwiY29zdF9taWNyb3MiOjE4NTB9LCJzaWduYXR1cmVfYjY0IjoiTkhMZVRtVDJKbVlMWEJNdTZZeUZKcnZYdGV6T1l4cnZrRk9wQVZjWWs2Q0RjK2VBYzV4ek1oMVhXUFZWdk1wOGNFNVUxNHhxNldPMlRQemVhcGlEQnc9PSJ9";

fn srx_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_srx"))
}

#[test]
fn srx_hub_cli_verifies_cross_repo_snapshot_lists_wasi_and_guards_pin_check() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-platforms-hub-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let root_path = dir.join("root.json");
    let snap_path = dir.join("snapshot.json");
    let state_path = dir.join("state.json");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(&snap_path, HUB_DEMO_SNAPSHOT_JSON)?;

    // Fail-closed: WASI 0.3 plugin manifests rejected without --allow-wasi-plugins.
    let denied = srx_bin()
        .args(["hub", "verify", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--now-utc", "1800000001"])
        .output()?;
    assert!(
        !denied.status.success(),
        "expected verify without --allow-wasi-plugins to fail"
    );

    // Passing --allow-wasi-plugins verifies cross-repo fixture and persists monotonic state.
    let ok = srx_bin()
        .args(["hub", "verify", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .arg("--state")
        .arg(&state_path)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins", "--json"])
        .output()?;
    assert!(
        ok.status.success(),
        "hub verify failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout)?;
    assert_eq!(
        parsed.get("status").and_then(Value::as_str),
        Some("verified")
    );
    assert_eq!(
        parsed.get("manifest_count").and_then(Value::as_u64),
        Some(1)
    );
    assert!(state_path.is_file(), "expected monotonic state.json file");

    // Listing wasi_plugin returns plugins-wasi/echo.
    let list_out = srx_bin()
        .args(["hub", "list", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args([
            "--class",
            "wasi_plugin",
            "--now-utc",
            "1800000001",
            "--allow-wasi-plugins",
            "--json",
        ])
        .output()?;
    assert!(
        list_out.status.success(),
        "hub list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    assert!(String::from_utf8_lossy(&list_out.stdout).contains("plugins-wasi/echo"));

    // pin-check allows passive .gguf weight, blocks under --org-mdm, and rejects .wasm.
    let commit = "a".repeat(40);
    let sha = "b".repeat(64);
    let pin_ok = srx_bin()
        .args([
            "hub",
            "pin-check",
            "--url",
            "https://huggingface.co/org/model/resolve/main/model.gguf",
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
        ])
        .output()?;
    assert!(
        pin_ok.status.success(),
        "pin-check failed: {}",
        String::from_utf8_lossy(&pin_ok.stderr)
    );

    let pin_mdm = srx_bin()
        .args([
            "hub",
            "pin-check",
            "--url",
            "https://huggingface.co/org/model/resolve/main/model.gguf",
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
            "--org-mdm",
        ])
        .output()?;
    assert!(!pin_mdm.status.success(), "expected --org-mdm denial");

    let pin_wasm = srx_bin()
        .args([
            "hub",
            "pin-check",
            "--url",
            "https://hub.sharbh.dev/objects/plugins-wasi/echo.wasm",
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
        ])
        .output()?;
    assert!(!pin_wasm.status.success(), "expected .wasm denial");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_gateway_cli_verifies_attestations_parses_headers_and_enforces_pack_admission() -> TestResult
{
    // Valid attestation succeeds with expected JSON payload and ext_jcs.
    let ver_ok = srx_bin()
        .args([
            "gateway",
            "verify-attestation",
            "--header",
            GATEWAY_GOLDEN_HEADER,
            "--key-id",
            "gw-1",
            "--pubkey",
            GATEWAY_GOLDEN_PUBKEY,
            "--request-id",
            "req_0194",
            "--json",
        ])
        .output()?;
    assert!(
        ver_ok.status.success(),
        "verify-attestation failed: {}",
        String::from_utf8_lossy(&ver_ok.stderr)
    );
    let ver_val: Value = serde_json::from_slice(&ver_ok.stdout)?;
    assert_eq!(ver_val.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(ver_val.get("key_id").and_then(Value::as_str), Some("gw-1"));
    assert_eq!(
        ver_val
            .get("payload")
            .and_then(|p| p.get("cost_micros"))
            .and_then(Value::as_u64),
        Some(1850)
    );
    assert!(
        ver_val
            .get("ext_jcs")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("dpa-2026-01"))
    );

    // Revoked key and mismatched request ID must fail closed.
    let revoked = srx_bin()
        .args([
            "gateway",
            "verify-attestation",
            "--header",
            GATEWAY_GOLDEN_HEADER,
            "--key-id",
            "gw-1",
            "--pubkey",
            GATEWAY_GOLDEN_PUBKEY,
            "--revoked-key",
            "gw-1",
        ])
        .output()?;
    assert!(!revoked.status.success(), "expected revoked key denial");

    let mismatch = srx_bin()
        .args([
            "gateway",
            "verify-attestation",
            "--header",
            GATEWAY_GOLDEN_HEADER,
            "--key-id",
            "gw-1",
            "--pubkey",
            GATEWAY_GOLDEN_PUBKEY,
            "--request-id",
            "req_wrong",
        ])
        .output()?;
    assert!(!mismatch.status.success(), "expected request-id mismatch");

    // Admission checks for pack vs metered modes.
    for (args, expect_ok) in [
        (
            &[
                "gateway",
                "check-admission",
                "--mode",
                "pack",
                "--active-streams",
                "1",
                "--json",
            ][..],
            true,
        ),
        (
            &[
                "gateway",
                "check-admission",
                "--mode",
                "pack",
                "--bulk-wave",
                "--json",
            ][..],
            false,
        ),
        (
            &[
                "gateway",
                "check-admission",
                "--mode",
                "pack",
                "--active-streams",
                "2",
                "--json",
            ][..],
            false,
        ),
        (
            &[
                "gateway",
                "check-admission",
                "--mode",
                "metered",
                "--bulk-wave",
                "--active-streams",
                "10",
                "--json",
            ][..],
            true,
        ),
    ] {
        let out = srx_bin().args(args).output()?;
        assert_eq!(
            out.status.success(),
            expect_ok,
            "unexpected exit for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v.get("allowed").and_then(Value::as_bool), Some(expect_ok));
    }

    // Parse full canonical X-Srx-* response header file with embedded attestation verification.
    let dir = std::env::temp_dir().join(format!("srx-platforms-gw-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let good_headers = dir.join("headers.txt");
    std::fs::write(
        &good_headers,
        format!(
            "HTTP/1.1 200 OK\n\
             X-Srx-Upstream-Provider: together\n\
             x-srx-sticky-hit: true\n\
             x-srx-zdr-assurance: contractual_dpa_pinned\n\
             x-srx-cost-micros: 1850\n\
             x-srx-quota-remaining-micros: 998150\n\
             x-srx-quota-reset-at: 1800003600\n\
             x-srx-quota-state: amber\n\
             x-srx-limit-kind: rolling_5h\n\
             x-srx-route-attestation: {GATEWAY_GOLDEN_HEADER}\n"
        ),
    )?;
    let parse_ok = srx_bin()
        .args(["gateway", "parse-headers", "--file"])
        .arg(&good_headers)
        .args([
            "--key-id",
            "gw-1",
            "--pubkey",
            GATEWAY_GOLDEN_PUBKEY,
            "--request-id",
            "req_0194",
            "--json",
        ])
        .output()?;
    assert!(
        parse_ok.status.success(),
        "parse-headers failed: {}",
        String::from_utf8_lossy(&parse_ok.stderr)
    );
    let meta: Value = serde_json::from_slice(&parse_ok.stdout)?;
    assert_eq!(
        meta.get("upstream_provider").and_then(Value::as_str),
        Some("together")
    );
    assert_eq!(meta.get("sticky_hit").and_then(Value::as_bool), Some(true));
    assert_eq!(meta.get("zdr_assurance").and_then(Value::as_u64), Some(0));
    assert_eq!(meta.get("cost_micros").and_then(Value::as_u64), Some(1850));
    assert_eq!(
        meta.get("quota_state").and_then(Value::as_str),
        Some("amber")
    );
    assert_eq!(meta.get("limit_kind").and_then(Value::as_u64), Some(1));

    // Tampered attestation inside headers file must fail closed.
    let mut bad_att = GATEWAY_GOLDEN_HEADER.to_owned();
    if let Some(last) = bad_att.pop() {
        bad_att.push(if last == '9' { '8' } else { '9' });
    }
    let bad_headers = dir.join("bad_headers.txt");
    std::fs::write(
        &bad_headers,
        format!("x-srx-route-attestation: {bad_att}\n"),
    )?;
    let parse_bad = srx_bin()
        .args(["gateway", "parse-headers", "--file"])
        .arg(&bad_headers)
        .args(["--key-id", "gw-1", "--pubkey", GATEWAY_GOLDEN_PUBKEY])
        .output()?;
    assert!(
        !parse_bad.status.success(),
        "expected tampered attestation header denial"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_hub_sync_and_pull_cli_enforce_airgap_and_input_guards() -> TestResult {
    for sub in ["sync", "pull"] {
        let help = srx_bin().args(["hub", sub, "--help"]).output()?;
        assert!(
            help.status.success(),
            "srx hub {sub} --help failed: {}",
            String::from_utf8_lossy(&help.stderr)
        );
    }

    let dir = std::env::temp_dir().join(format!("srx-platforms-hub-sync-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let root_path = dir.join("root.json");
    let snap_path = dir.join("snapshot.json");
    let dest_path = dir.join("synced.json");
    let pull_dest = dir.join("pulled.wasm");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(&snap_path, HUB_DEMO_SNAPSHOT_JSON)?;

    // 1. srx hub sync defaults to airgap_local and leaves dest absent.
    let sync_airgap = srx_bin()
        .args([
            "hub",
            "sync",
            "--url",
            "https://hub.sharbh.dev/snapshots/latest.json",
            "--root",
        ])
        .arg(&root_path)
        .arg("--dest")
        .arg(&dest_path)
        .output()?;
    assert!(!sync_airgap.status.success());
    let sync_stderr = String::from_utf8_lossy(&sync_airgap.stderr);
    assert!(
        sync_stderr.contains("airgap_local_denied"),
        "expected airgap_local_denied in sync stderr: {sync_stderr}"
    );
    assert!(!dest_path.exists());

    // 2. srx hub sync rejects insecure http:// URLs even with internet_relay.
    let sync_http = srx_bin()
        .args([
            "hub",
            "sync",
            "--egress-tier",
            "internet_relay",
            "--url",
            "http://insecure.example/snap.json",
            "--root",
        ])
        .arg(&root_path)
        .arg("--dest")
        .arg(&dest_path)
        .output()?;
    assert!(!sync_http.status.success());
    let http_stderr = String::from_utf8_lossy(&sync_http.stderr);
    assert!(
        http_stderr.contains("https://"),
        "expected https:// error in stderr: {http_stderr}"
    );

    // 3. srx hub pull rejects WASI snapshot without --allow-wasi-plugins before fetch.
    let pull_no_wasi = srx_bin()
        .args(["hub", "pull", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--id", "plugins-wasi/echo", "--dest"])
        .arg(&pull_dest)
        .args(["--now-utc", "1800000001", "--egress-tier", "internet_relay"])
        .output()?;
    assert!(!pull_no_wasi.status.success());
    let no_wasi_stderr = String::from_utf8_lossy(&pull_no_wasi.stderr);
    assert!(
        !no_wasi_stderr.contains("airgap_local_denied") && !no_wasi_stderr.contains("srx-proxy"),
        "expected snapshot verification failure before fetch: {no_wasi_stderr}"
    );

    // 4. srx hub pull with --allow-wasi-plugins still fails closed under default airgap_local.
    let pull_airgap = srx_bin()
        .args(["hub", "pull", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--id", "plugins-wasi/echo", "--dest"])
        .arg(&pull_dest)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins"])
        .output()?;
    assert!(!pull_airgap.status.success());
    let pull_stderr = String::from_utf8_lossy(&pull_airgap.stderr);
    assert!(
        pull_stderr.contains("airgap_local_denied"),
        "expected airgap_local_denied in pull stderr: {pull_stderr}"
    );
    assert!(!pull_dest.exists());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_policy_validates_sharbh_hub_display_shard_wire_format() -> TestResult {
    use srx_policy::hub::validate_display_shard;
    use srx_proto::{HubDisplayShard, HubDisplayShardDigest};

    // Exact 449-byte shards/wasi_plugin-p0.json emitted by `srx-hub demo-publish` (b510bf95).
    const RAW_SHARD: &str = r#"{"schema_version":1,"shard_id":"wasi_plugin-p0","facet":"wasi_plugin","page":0,"total_pages":1,"rows":[{"coordinate":"hub/plugins-wasi/echo@0.1.0","id":"plugins-wasi/echo","class":"wasi_plugin","version":"0.1.0","summary":"Demo WASI 0.3 echo plugin with bounded capabilities.","license_spdx":"Apache-2.0","trust_tier":"signed_manifest","status":"active","byte_size":4096,"sha256":"11196a1aaaa14fec8ed8551d69823356fb4690f3c8fdaa0aa27415283b5183f9"}]}"#;
    const SHARD_SHA256: &str = "ebc7b1d20473ce84c41d591a53baeb675c1f78ce86f8f8ba2c1739fd851292cf";

    assert_eq!(RAW_SHARD.len(), 449);
    let shard: HubDisplayShard = serde_json::from_str(RAW_SHARD)?;
    let digest = HubDisplayShardDigest {
        shard_id: "wasi_plugin-p0".to_owned(),
        facet: "wasi_plugin".to_owned(),
        page: 0,
        sha256: SHARD_SHA256.to_owned(),
        gzip_bytes: 449,
        row_count: 1,
    };
    validate_display_shard(&shard, Some(&digest), Some(RAW_SHARD.as_bytes()))?;

    // Tampered SHA-256 digest must fail closed.
    let bad_sha = HubDisplayShardDigest {
        sha256: "0".repeat(64),
        ..digest.clone()
    };
    assert!(validate_display_shard(&shard, Some(&bad_sha), Some(RAW_SHARD.as_bytes())).is_err());

    // row_count > 100 must fail closed.
    let bad_rows = HubDisplayShardDigest {
        row_count: 101,
        ..digest
    };
    assert!(validate_display_shard(&shard, Some(&bad_rows), Some(RAW_SHARD.as_bytes())).is_err());
    Ok(())
}

#[test]
fn srx_hub_pin_pull_cli_enforces_mdm_pin_and_airgap_guards() -> TestResult {
    let help = srx_bin().args(["hub", "pin-pull", "--help"]).output()?;
    assert!(
        help.status.success(),
        "srx hub pin-pull --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let dir = std::env::temp_dir().join(format!("srx-platforms-pin-pull-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let dest_path = dir.join("model.gguf");
    let commit = "c".repeat(40);
    let sha = "d".repeat(64);
    let gguf_url = format!("https://huggingface.co/org/demo/resolve/{commit}/model.gguf");

    // 1. --org-mdm fails before airgap/network.
    let mdm_out = srx_bin()
        .args([
            "hub",
            "pin-pull",
            "--url",
            &gguf_url,
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
            "--dest",
        ])
        .arg(&dest_path)
        .args(["--org-mdm", "--egress-tier", "internet_relay"])
        .output()?;
    assert!(!mdm_out.status.success());
    let mdm_err = String::from_utf8_lossy(&mdm_out.stderr);
    assert!(
        mdm_err.contains("user_pinned rejected"),
        "expected user_pinned rejected for --org-mdm: {mdm_err}"
    );
    assert!(!dest_path.exists());

    // 2. Valid .gguf pin under default airgap_local fails closed with airgap_local_denied.
    let airgap_out = srx_bin()
        .args([
            "hub",
            "pin-pull",
            "--url",
            &gguf_url,
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
            "--dest",
        ])
        .arg(&dest_path)
        .output()?;
    assert!(!airgap_out.status.success());
    let airgap_err = String::from_utf8_lossy(&airgap_out.stderr);
    assert!(
        airgap_err.contains("airgap_local_denied"),
        "expected airgap_local_denied in pin-pull stderr: {airgap_err}"
    );
    assert!(!dest_path.exists());

    // 3. .wasm URL rejected even with --egress-tier internet_relay.
    let wasm_out = srx_bin()
        .args([
            "hub",
            "pin-pull",
            "--url",
            "https://hub.sharbh.dev/objects/plugins-wasi/echo.wasm",
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
            "--dest",
        ])
        .arg(&dest_path)
        .args(["--egress-tier", "internet_relay"])
        .output()?;
    assert!(!wasm_out.status.success());
    let wasm_err = String::from_utf8_lossy(&wasm_out.stderr);
    assert!(
        wasm_err.contains("user_pinned rejected"),
        "expected user_pinned rejected for .wasm: {wasm_err}"
    );
    assert!(!dest_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_hub_webseed_pull_fail_closed_and_validation_checks() -> TestResult {
    let help = srx_bin().args(["hub", "webseed-pull", "--help"]).output()?;
    assert!(
        help.status.success(),
        "srx hub webseed-pull --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let dir = std::env::temp_dir().join(format!("srx-platforms-webseed-pull-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let dest_path = dir.join("blob.bin");
    let piece_hash = "a".repeat(64);
    let url = "https://hub.sharbh.dev/webseed/blob.bin";

    // 1. Default airgap_local fails closed with airgap_local_denied and creates no dest file.
    let airgap_out = srx_bin()
        .args([
            "hub",
            "webseed-pull",
            "--url",
            url,
            "--bytes",
            "16",
            "--piece-length",
            "16384",
            "--piece-hash",
            &piece_hash,
            "--merkle-root",
            &piece_hash,
            "--dest",
        ])
        .arg(&dest_path)
        .output()?;
    assert!(!airgap_out.status.success());
    let airgap_err = String::from_utf8_lossy(&airgap_out.stderr);
    assert!(
        airgap_err.contains("airgap_local_denied"),
        "expected airgap_local_denied in webseed-pull stderr: {airgap_err}"
    );
    assert!(!dest_path.exists());

    // 2. Mismatched --merkle-root under internet_relay fails before spawning srx-proxy.
    let bad_root = "0".repeat(64);
    let mismatch_out = srx_bin()
        .args([
            "hub",
            "webseed-pull",
            "--url",
            url,
            "--bytes",
            "16",
            "--piece-length",
            "16384",
            "--piece-hash",
            &piece_hash,
            "--merkle-root",
            &bad_root,
            "--egress-tier",
            "internet_relay",
            "--dest",
        ])
        .arg(&dest_path)
        .output()?;
    assert!(!mismatch_out.status.success());
    let mismatch_err = String::from_utf8_lossy(&mismatch_out.stderr);
    assert!(
        mismatch_err.contains("merkle root"),
        "expected merkle root error in webseed-pull stderr: {mismatch_err}"
    );
    assert!(!dest_path.exists());

    // 3. Invalid non-power-of-two --piece-length fails before spawning srx-proxy.
    let bad_len_out = srx_bin()
        .args([
            "hub",
            "webseed-pull",
            "--url",
            url,
            "--bytes",
            "16",
            "--piece-length",
            "20000",
            "--piece-hash",
            &piece_hash,
            "--merkle-root",
            &piece_hash,
            "--egress-tier",
            "internet_relay",
            "--dest",
        ])
        .arg(&dest_path)
        .output()?;
    assert!(!bad_len_out.status.success());
    let bad_len_err = String::from_utf8_lossy(&bad_len_out.stderr);
    assert!(
        bad_len_err.contains("power of 2"),
        "expected power of 2 error in webseed-pull stderr: {bad_len_err}"
    );
    assert!(!dest_path.exists());

    // 4. Piece hash count mismatch against --bytes fails cleanly.
    let bad_count_out = srx_bin()
        .args([
            "hub",
            "webseed-pull",
            "--url",
            url,
            "--bytes",
            "20000",
            "--piece-length",
            "16384",
            "--piece-hash",
            &piece_hash,
            "--merkle-root",
            &piece_hash,
            "--egress-tier",
            "internet_relay",
            "--dest",
        ])
        .arg(&dest_path)
        .output()?;
    assert!(!bad_count_out.status.success());
    let bad_count_err = String::from_utf8_lossy(&bad_count_out.stderr);
    assert!(
        bad_count_err.contains("expected 2 piece hashes"),
        "expected piece hash count error in webseed-pull stderr: {bad_count_err}"
    );
    assert!(!dest_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn find_sibling_srx_proxy() -> Option<std::path::PathBuf> {
    let name = if cfg!(windows) {
        "srx-proxy.exe"
    } else {
        "srx-proxy"
    };
    let dir = std::path::Path::new(env!("CARGO_BIN_EXE_srx")).parent()?;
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

fn assert_no_hub_temp_files(dir: &std::path::Path) -> TestResult {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.starts_with(".srx-hub-fetch.spec.")
                && !s.starts_with(".srx-hub-snapshot.stage.")
                && !s.starts_with(".srx-hub.tmp."),
            "leftover temporary Hub file found: {s}"
        );
    }
    Ok(())
}

#[test]
fn srx_hub_live_cross_binary_wire_parity_with_real_srx_proxy() -> TestResult {
    let Some(proxy_bin) = find_sibling_srx_proxy() else {
        eprintln!("skipping live cross-binary test: sibling srx-proxy binary not yet built");
        return Ok(());
    };

    let dir = std::env::temp_dir().join(format!("srx-platforms-cross-bin-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let root_path = dir.join("root.json");
    let snap_path = dir.join("snapshot.json");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(&snap_path, HUB_DEMO_SNAPSHOT_JSON)?;

    // Case 1: srx hub sync -> srx-proxy mode=artifact (no expected_sha256).
    let sync_dest = dir.join("synced.json");
    let sync_out = srx_bin()
        .args([
            "hub",
            "sync",
            "--url",
            "https://127.0.0.1:443/snapshots/latest.json",
            "--root",
        ])
        .arg(&root_path)
        .arg("--dest")
        .arg(&sync_dest)
        .args([
            "--egress-tier",
            "internet_relay",
            "--redirect-host",
            "cdn.sharbh.dev",
            "--proxy-bin",
        ])
        .arg(&proxy_bin)
        .output()?;
    assert!(!sync_out.status.success());
    let sync_err = String::from_utf8_lossy(&sync_out.stderr);
    assert!(
        !sync_err.contains("invalid --hub-fetch-json payload")
            && !sync_err.contains("does not accept"),
        "wire schema mismatch on sync: {sync_err}"
    );
    assert!(
        sync_err.contains("ipv4_loopback"),
        "expected ipv4_loopback SSRF block on sync: {sync_err}"
    );
    assert!(!sync_dest.exists());
    assert_no_hub_temp_files(&dir)?;

    // Case 2: srx hub pull -> srx-proxy mode=artifact (with expected_sha256 + auth_bearer_env).
    let pull_dest = dir.join("pulled.wasm");
    let pull_out = srx_bin()
        .env_remove("SRX_CROSS_BIN_MISSING_TOKEN")
        .args(["hub", "pull", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--id", "plugins-wasi/echo", "--dest"])
        .arg(&pull_dest)
        .args([
            "--now-utc",
            "1800000001",
            "--allow-wasi-plugins",
            "--egress-tier",
            "internet_relay",
            "--auth-bearer-env",
            "SRX_CROSS_BIN_MISSING_TOKEN",
            "--proxy-bin",
        ])
        .arg(&proxy_bin)
        .output()?;
    assert!(!pull_out.status.success());
    let pull_err = String::from_utf8_lossy(&pull_out.stderr);
    assert!(
        !pull_err.contains("invalid --hub-fetch-json payload")
            && !pull_err.contains("does not accept"),
        "wire schema mismatch on pull: {pull_err}"
    );
    assert!(
        pull_err.contains("missing environment variable 'SRX_CROSS_BIN_MISSING_TOKEN'"),
        "expected missing auth_bearer_env rejection on pull: {pull_err}"
    );
    assert!(!pull_dest.exists());
    assert_no_hub_temp_files(&dir)?;

    // Case 3: srx hub pin-pull -> srx-proxy mode=weight.
    let commit = "c".repeat(40);
    let sha = "d".repeat(64);
    let weight_url = format!("https://127.0.0.1:443/org/demo/resolve/{commit}/model.gguf");
    let pin_dest = dir.join("model.gguf");
    let prov_dest = dir.join("provenance.json");
    let pin_out = srx_bin()
        .args([
            "hub",
            "pin-pull",
            "--url",
            &weight_url,
            "--commit",
            &commit,
            "--sha256",
            &sha,
            "--bytes",
            "4096",
            "--license",
            "Apache-2.0",
            "--dest",
        ])
        .arg(&pin_dest)
        .arg("--provenance-out")
        .arg(&prov_dest)
        .args(["--egress-tier", "internet_relay", "--proxy-bin"])
        .arg(&proxy_bin)
        .output()?;
    assert!(!pin_out.status.success());
    let pin_err = String::from_utf8_lossy(&pin_out.stderr);
    assert!(
        !pin_err.contains("invalid --hub-fetch-json payload")
            && !pin_err.contains("does not accept"),
        "wire schema mismatch on pin-pull: {pin_err}"
    );
    assert!(
        pin_err.contains("ipv4_loopback"),
        "expected ipv4_loopback SSRF block on pin-pull: {pin_err}"
    );
    assert!(!pin_dest.exists());
    assert!(!prov_dest.exists());
    assert_no_hub_temp_files(&dir)?;

    // Case 4: srx hub webseed-pull -> srx-proxy mode=webseed.
    let piece_hash = "a".repeat(64);
    let ws_dest = dir.join("blob.bin");
    let ws_out = srx_bin()
        .args([
            "hub",
            "webseed-pull",
            "--url",
            "https://127.0.0.1:443/webseed/blob.bin",
            "--bytes",
            "16",
            "--piece-length",
            "16384",
            "--piece-hash",
            &piece_hash,
            "--merkle-root",
            &piece_hash,
            "--dest",
        ])
        .arg(&ws_dest)
        .args(["--egress-tier", "internet_relay", "--proxy-bin"])
        .arg(&proxy_bin)
        .output()?;
    assert!(!ws_out.status.success());
    let ws_err = String::from_utf8_lossy(&ws_out.stderr);
    assert!(
        !ws_err.contains("invalid --hub-fetch-json payload") && !ws_err.contains("does not accept"),
        "wire schema mismatch on webseed-pull: {ws_err}"
    );
    assert!(
        ws_err.contains("ipv4_loopback"),
        "expected ipv4_loopback SSRF block on webseed-pull: {ws_err}"
    );
    assert!(!ws_dest.exists());
    assert_no_hub_temp_files(&dir)?;

    // Case 6: srx gateway probe -> srx-proxy mode=artifact (max_redirects=0).
    let probe_out = srx_bin()
        .args([
            "gateway",
            "probe",
            "--base-url",
            "https://127.0.0.1:8787",
            "--endpoint",
            "readyz",
            "--egress-tier",
            "internet_relay",
            "--proxy-bin",
        ])
        .arg(&proxy_bin)
        .output()?;
    assert!(!probe_out.status.success());
    let probe_err = String::from_utf8_lossy(&probe_out.stderr);
    assert!(
        !probe_err.contains("invalid --hub-fetch-json payload")
            && !probe_err.contains("does not accept"),
        "wire schema mismatch on gateway probe: {probe_err}"
    );
    assert!(
        probe_err.contains("ipv4_loopback"),
        "expected ipv4_loopback SSRF block on gateway probe: {probe_err}"
    );

    // Case 5: symlinked --proxy-bin rejected before exec on Unix.
    #[cfg(unix)]
    {
        let proxy_link = dir.join("proxy-link");
        std::os::unix::fs::symlink(&proxy_bin, &proxy_link)?;
        let link_out = srx_bin()
            .args([
                "hub",
                "sync",
                "--url",
                "https://127.0.0.1:443/snapshots/latest.json",
                "--root",
            ])
            .arg(&root_path)
            .arg("--dest")
            .arg(&sync_dest)
            .args(["--egress-tier", "internet_relay", "--proxy-bin"])
            .arg(&proxy_link)
            .output()?;
        assert!(!link_out.status.success());
        let link_err = String::from_utf8_lossy(&link_out.stderr);
        assert!(
            link_err.contains("proxy-bin must be a regular non-symlink file"),
            "expected symlink rejection on --proxy-bin: {link_err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_gateway_probe_cli_enforces_airgap_and_input_guards() -> TestResult {
    let help = srx_bin().args(["gateway", "probe", "--help"]).output()?;
    assert!(
        help.status.success(),
        "srx gateway probe --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    // 1. Default airgap_local fails closed with airgap_local_denied.
    let airgap = srx_bin()
        .args([
            "gateway",
            "probe",
            "--base-url",
            "https://api.sharbh.dev",
            "--endpoint",
            "readyz",
        ])
        .output()?;
    assert!(!airgap.status.success());
    let airgap_err = String::from_utf8_lossy(&airgap.stderr);
    assert!(
        airgap_err.contains("airgap_local_denied"),
        "expected airgap_local_denied in probe stderr: {airgap_err}"
    );

    // 2. Unknown endpoint rejected before fetch.
    let bad_ep = srx_bin()
        .args([
            "gateway",
            "probe",
            "--base-url",
            "https://api.sharbh.dev",
            "--endpoint",
            "evil",
            "--egress-tier",
            "internet_relay",
        ])
        .output()?;
    assert!(!bad_ep.status.success());
    assert!(String::from_utf8_lossy(&bad_ep.stderr).contains("unknown probe endpoint"));

    // 3. Insecure http:// rejected before fetch.
    let bad_scheme = srx_bin()
        .args([
            "gateway",
            "probe",
            "--base-url",
            "http://api.sharbh.dev",
            "--egress-tier",
            "internet_relay",
        ])
        .output()?;
    assert!(!bad_scheme.status.success());
    assert!(String::from_utf8_lossy(&bad_scheme.stderr).contains("https://"));

    // 4. Query string rejected before fetch.
    let bad_query = srx_bin()
        .args([
            "gateway",
            "probe",
            "--base-url",
            "https://api.sharbh.dev?token=secret",
            "--egress-tier",
            "internet_relay",
        ])
        .output()?;
    assert!(!bad_query.status.success());
    assert!(String::from_utf8_lossy(&bad_query.stderr).contains("query"));

    Ok(())
}

#[cfg(unix)]
fn write_signed_marketplace_cache(
    state_dir: &std::path::Path,
    expires_utc_secs: i64,
) -> TestResult {
    use srx_policy::hub::{HubSigningKey, mirror_locator, sha256_hex_lower, sign_dsse_envelope};
    use srx_proto::{
        HUB_DISPLAY_SHARD_SCHEMA_VERSION, HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE, HUB_DSSE_ROOT_PAYLOAD_TYPE,
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE, HUB_DSSE_TARGETS_PAYLOAD_TYPE,
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE, HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass,
        HubDisplayRow, HubDisplayShard, HubDisplayShardDigest, HubListingStatus, HubManifest,
        HubTargetDigest, HubTrustTier, StaticHubSnapshot, TufRevocationMetadata, TufRoleDelegation,
        TufRootMetadata, TufSnapshotMetadata, TufTargetFileMeta, TufTargetsMetadata,
        TufTimestampMetadata,
    };
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    let key_hex = |sk: &HubSigningKey| -> String {
        sk.verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };

    let root_a = HubSigningKey::from_bytes(&[41u8; 32]);
    let root_b = HubSigningKey::from_bytes(&[42u8; 32]);
    let ts = HubSigningKey::from_bytes(&[43u8; 32]);
    let snap = HubSigningKey::from_bytes(&[44u8; 32]);
    let rev_key = HubSigningKey::from_bytes(&[45u8; 32]);
    let skills = HubSigningKey::from_bytes(&[46u8; 32]);

    let mut keys = BTreeMap::new();
    keys.insert("root-a".to_owned(), key_hex(&root_a));
    keys.insert("root-b".to_owned(), key_hex(&root_b));
    keys.insert("ts-1".to_owned(), key_hex(&ts));
    keys.insert("snap-1".to_owned(), key_hex(&snap));
    keys.insert("rev-1".to_owned(), key_hex(&rev_key));
    keys.insert("skills-1".to_owned(), key_hex(&skills));

    let mut targets_deleg = BTreeMap::new();
    targets_deleg.insert(
        HubArtifactClass::Skill,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["skills-1".to_owned()],
        },
    );

    let root = TufRootMetadata {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        version: 1,
        expires_utc_secs,
        keys,
        root: TufRoleDelegation {
            threshold: 2,
            key_ids: vec!["root-a".to_owned(), "root-b".to_owned()],
        },
        timestamp: TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["ts-1".to_owned()],
        },
        snapshot: TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["snap-1".to_owned()],
        },
        revocation: TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["rev-1".to_owned()],
        },
        targets: targets_deleg,
    };
    let rev = TufRevocationMetadata {
        epoch: 7,
        expires_utc_secs,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
    };
    let manifests = vec![
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "skills/lint-fast".to_owned(),
            class: HubArtifactClass::Skill,
            version: "1.2.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"lint-fast"),
            byte_size: 1024,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/skills/lint-fast.tar",
                None,
                "r2",
            )],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "skills/alpha-lint".to_owned(),
            class: HubArtifactClass::Skill,
            version: "0.9.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"alpha-lint"),
            byte_size: 2048,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/skills/alpha-lint.tar",
                None,
                "r2",
            )],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
    ];

    let hub_dir = state_dir.join("hub");
    let shards_dir = hub_dir.join("shards");
    std::fs::create_dir_all(&shards_dir)?;

    let shard = HubDisplayShard {
        schema_version: HUB_DISPLAY_SHARD_SCHEMA_VERSION,
        shard_id: "skills-p0".to_owned(),
        facet: "skill".to_owned(),
        page: 0,
        total_pages: 1,
        rows: vec![
            HubDisplayRow {
                coordinate: "hub/skills/lint-fast@1.2.0".to_owned(),
                id: "skills/lint-fast".to_owned(),
                class: HubArtifactClass::Skill,
                version: "1.2.0".to_owned(),
                summary: "Fast linter safe".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: HubTrustTier::SignedManifest,
                status: HubListingStatus::Active,
                byte_size: 1024,
                sha256: sha256_hex_lower(b"lint-fast"),
            },
            HubDisplayRow {
                coordinate: "hub/skills/old-lint@0.1.0".to_owned(),
                id: "skills/old-lint".to_owned(),
                class: HubArtifactClass::Skill,
                version: "0.1.0".to_owned(),
                summary: "Deprecated release".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: HubTrustTier::SignedManifest,
                status: HubListingStatus::Yanked,
                byte_size: 256,
                sha256: sha256_hex_lower(b"old-lint"),
            },
            HubDisplayRow {
                coordinate: "hub/skills/blocked-lint@0.2.0".to_owned(),
                id: "skills/blocked-lint".to_owned(),
                class: HubArtifactClass::Skill,
                version: "0.2.0".to_owned(),
                summary: "Blocked listing".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: HubTrustTier::Blocked,
                status: HubListingStatus::Active,
                byte_size: 128,
                sha256: sha256_hex_lower(b"blocked-lint"),
            },
            HubDisplayRow {
                coordinate: "hub/skills/gone-lint@0.3.0".to_owned(),
                id: "skills/gone-lint".to_owned(),
                class: HubArtifactClass::Skill,
                version: "0.3.0".to_owned(),
                summary: "Tombstoned takedown".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: HubTrustTier::SignedManifest,
                status: HubListingStatus::Tombstone,
                byte_size: 64,
                sha256: sha256_hex_lower(b"gone-lint"),
            },
        ],
    };
    let shard_bytes = serde_json::to_vec(&shard)?;
    std::fs::write(shards_dir.join("skills-p0.json"), &shard_bytes)?;

    let shard_digest = HubDisplayShardDigest {
        shard_id: shard.shard_id.clone(),
        facet: shard.facet.clone(),
        page: shard.page,
        sha256: sha256_hex_lower(&shard_bytes),
        gzip_bytes: 512,
        row_count: u16::try_from(shard.rows.len()).unwrap_or(0),
    };

    let root_bytes = serde_json::to_vec(&root)?;
    let root_envelope = sign_dsse_envelope(
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &root_bytes,
        &[("root-a", &root_a), ("root-b", &root_b)],
    )?;
    let rev_bytes = serde_json::to_vec(&rev)?;
    let revocation_envelope = sign_dsse_envelope(
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &rev_bytes,
        &[("rev-1", &rev_key)],
    )?;

    let mut target_map = BTreeMap::new();
    let mut manifest_envelopes = BTreeMap::new();
    for m in &manifests {
        let m_bytes = serde_json::to_vec(m)?;
        target_map.insert(
            m.id.clone(),
            HubTargetDigest {
                sha256: sha256_hex_lower(&m_bytes),
                byte_size: m.byte_size,
                license_spdx: m.license_spdx.clone(),
            },
        );
        manifest_envelopes.insert(
            m.id.clone(),
            sign_dsse_envelope(
                HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
                &m_bytes,
                &[("skills-1", &skills)],
            )?,
        );
    }
    let targets = TufTargetsMetadata {
        class: HubArtifactClass::Skill,
        version: 1,
        expires_utc_secs,
        manifests: target_map,
    };
    let t_bytes = serde_json::to_vec(&targets)?;
    let mut targets_envelopes = BTreeMap::new();
    targets_envelopes.insert(
        HubArtifactClass::Skill,
        sign_dsse_envelope(
            HUB_DSSE_TARGETS_PAYLOAD_TYPE,
            &t_bytes,
            &[("skills-1", &skills)],
        )?,
    );
    let mut targets_versions = BTreeMap::new();
    targets_versions.insert(
        HubArtifactClass::Skill,
        TufTargetFileMeta {
            version: 1,
            sha256: sha256_hex_lower(&t_bytes),
            bytes: t_bytes.len() as u64,
        },
    );
    let snapshot = TufSnapshotMetadata {
        version: 4,
        expires_utc_secs,
        targets_versions,
        revocation_epoch: rev.epoch,
        revocation_sha256: sha256_hex_lower(&rev_bytes),
        display_shards: vec![shard_digest],
    };
    let snap_bytes = serde_json::to_vec(&snapshot)?;
    let snapshot_envelope = sign_dsse_envelope(
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_bytes,
        &[("snap-1", &snap)],
    )?;
    let timestamp = TufTimestampMetadata {
        version: 2,
        expires_utc_secs,
        snapshot_version: snapshot.version,
        snapshot_sha256: sha256_hex_lower(&snap_bytes),
        revocation_epoch: rev.epoch,
    };
    let ts_bytes = serde_json::to_vec(&timestamp)?;
    let timestamp_envelope =
        sign_dsse_envelope(HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE, &ts_bytes, &[("ts-1", &ts)])?;
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(1_700_000_000);
    let snap_pkg = StaticHubSnapshot {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        generated_utc_secs: now,
        root_envelope,
        timestamp_envelope,
        snapshot_envelope,
        revocation_envelope,
        targets_envelopes,
        manifest_envelopes,
    };

    std::fs::write(hub_dir.join("root.json"), root_bytes)?;
    std::fs::write(
        hub_dir.join("snapshot.json"),
        serde_json::to_vec(&snap_pkg)?,
    )?;
    Ok(())
}

#[cfg(unix)]
fn find_srxd() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join("srxd");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
#[test]
fn srx_hub_live_daemon_search_shards_and_tamper_e2e() -> TestResult {
    use std::process::Child;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let Some(srxd_bin) = find_srxd() else {
        return Ok(());
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!("srx-cm-{:x}", nanos & 0xFFFF_FFFF));
    let state_dir = base.join("s");
    let work_dir = base.join("w");
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&work_dir)?;

    let _srxd = ChildGuard(
        Command::new(&srxd_bin)
            .args([
                "--state-dir",
                &state_dir.to_string_lossy(),
                "--workspace",
                &work_dir.to_string_lossy(),
            ])
            .spawn()?,
    );
    let sock_path = state_dir.join("client.sock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock_path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(sock_path.exists(), "srxd client.sock did not appear");

    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(1_700_000_000);
    write_signed_marketplace_cache(&state_dir, now + 3600)?;

    // 1. srx hub shards --json
    let shards_out = srx_bin()
        .args(["hub", "shards", "--state-dir"])
        .arg(&state_dir)
        .arg("--json")
        .output()?;
    assert!(
        shards_out.status.success(),
        "shards failed: {}",
        String::from_utf8_lossy(&shards_out.stderr)
    );
    let shards_json: Value = serde_json::from_slice(&shards_out.stdout)?;
    assert_eq!(shards_json["snapshot_version"], 4);
    assert_eq!(shards_json["revocation_epoch"], 7);
    assert_eq!(shards_json["shards"][0]["shard_id"], "skills-p0");

    // 2. srx hub search --via-daemon --query lint --class skill --json
    let snap_out = srx_bin()
        .args(["hub", "search", "--via-daemon", "--state-dir"])
        .arg(&state_dir)
        .args(["--query", "lint", "--class", "skill", "--json"])
        .output()?;
    assert!(
        snap_out.status.success(),
        "snapshot search failed: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_json: Value = serde_json::from_slice(&snap_out.stdout)?;
    assert_eq!(snap_json["source"], "verified_snapshot");
    assert_eq!(snap_json["total_matched"], 2);
    assert_eq!(snap_json["rows"][0]["id"], "skills/alpha-lint");

    // 3. srx hub search --via-daemon --shard skills-p0 --json
    let shard_out = srx_bin()
        .args(["hub", "search", "--via-daemon", "--state-dir"])
        .arg(&state_dir)
        .args(["--shard", "skills-p0", "--json"])
        .output()?;
    assert!(
        shard_out.status.success(),
        "shard search failed: {}",
        String::from_utf8_lossy(&shard_out.stderr)
    );
    let shard_json: Value = serde_json::from_slice(&shard_out.stdout)?;
    assert_eq!(shard_json["source"], "verified_display_shard");
    let rows = shard_json["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("rows"));
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r["status"] != "tombstone"));
    assert!(
        rows.iter()
            .find(|r| r["id"] == "skills/old-lint")
            .is_some_and(|r| r["status"] == "yanked" && r["install_command"].is_string())
    );
    assert!(
        rows.iter()
            .find(|r| r["id"] == "skills/blocked-lint")
            .is_some_and(|r| r["install_command"].is_null())
    );

    // 4. srx hub search --via-daemon --shard skills-p0 --include-tombstone --json
    let tomb_out = srx_bin()
        .args(["hub", "search", "--via-daemon", "--state-dir"])
        .arg(&state_dir)
        .args(["--shard", "skills-p0", "--include-tombstone", "--json"])
        .output()?;
    assert!(
        tomb_out.status.success(),
        "tombstone search failed: {}",
        String::from_utf8_lossy(&tomb_out.stderr)
    );
    let tomb_json: Value = serde_json::from_slice(&tomb_out.stdout)?;
    let tomb_rows = tomb_json["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("rows"));
    assert_eq!(tomb_rows.len(), 4);
    assert!(
        tomb_rows
            .iter()
            .find(|r| r["status"] == "tombstone")
            .is_some_and(|r| r["install_command"].is_null())
    );

    // 5. Tamper 1 byte of skills-p0.json -> non-zero exit.
    let shard_path = state_dir.join("hub").join("shards").join("skills-p0.json");
    let mut raw = std::fs::read(&shard_path)?;
    raw.push(b' ');
    std::fs::write(&shard_path, raw)?;
    let tamper_out = srx_bin()
        .args(["hub", "search", "--via-daemon", "--state-dir"])
        .arg(&state_dir)
        .args(["--shard", "skills-p0"])
        .output()?;
    assert!(!tamper_out.status.success());

    drop(_srxd);
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn srx_hub_cli_supports_trinity_brand_presets_and_preserves_airgap_default() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-platforms-brand-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let root_path = dir.join("root.json");
    let snap_path = dir.join("snapshot.json");
    let dest_path = dir.join("synced.json");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(&snap_path, HUB_DEMO_SNAPSHOT_JSON)?;

    // 1. srx hub search --brand shulni formats coordinate and install command with shulni tap.
    let ok = srx_bin()
        .args(["hub", "search", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args([
            "--brand",
            "shulni",
            "--now-utc",
            "1800000001",
            "--allow-wasi-plugins",
            "--json",
        ])
        .output()?;
    assert!(
        ok.status.success(),
        "brand search failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout)?;
    let rows = parsed
        .as_array()
        .unwrap_or_else(|| panic!("expected array"));
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get("coordinate").and_then(Value::as_str),
        Some("shulni/plugins-wasi/echo@0.1.0")
    );
    assert_eq!(
        rows[0].get("install_command").and_then(Value::as_str),
        Some("srx plugin add shulni/plugins-wasi/echo@0.1.0")
    );

    // 2. --brand and --tap are mutually exclusive on search.
    let search_conflict = srx_bin()
        .args(["hub", "search", "--snapshot"])
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--brand", "prangri", "--tap", "hub"])
        .output()?;
    assert!(!search_conflict.status.success());

    // 3. --brand preset never weakens AirgapLocal default on sync.
    let airgap = srx_bin()
        .args(["hub", "sync", "--brand", "prangri", "--root"])
        .arg(&root_path)
        .arg("--dest")
        .arg(&dest_path)
        .output()?;
    assert!(!airgap.status.success());
    assert!(
        String::from_utf8_lossy(&airgap.stderr).contains("airgap_local_denied"),
        "expected airgap_local_denied, got: {}",
        String::from_utf8_lossy(&airgap.stderr)
    );

    // 4. --brand and --url are mutually exclusive on sync.
    let sync_conflict = srx_bin()
        .args([
            "hub",
            "sync",
            "--brand",
            "sharbh",
            "--url",
            "https://hub.sharbh.dev/snapshot.json",
            "--root",
        ])
        .arg(&root_path)
        .arg("--dest")
        .arg(&dest_path)
        .output()?;
    assert!(!sync_conflict.status.success());

    // 5. Unknown --brand is rejected explicitly.
    let unknown = srx_bin()
        .args(["hub", "sync", "--brand", "unknown", "--root"])
        .arg(&root_path)
        .arg("--dest")
        .arg(&dest_path)
        .output()?;
    assert!(!unknown.status.success());
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("unknown --brand"),
        "expected unknown --brand error, got: {}",
        String::from_utf8_lossy(&unknown.stderr)
    );

    // 6. --brand all still enforces AirgapLocal default.
    let all_airgap = srx_bin()
        .args(["hub", "sync", "--brand", "all", "--root"])
        .arg(&root_path)
        .arg("--state-dir")
        .arg(&dir)
        .output()?;
    assert!(!all_airgap.status.success());
    assert!(
        String::from_utf8_lossy(&all_airgap.stderr).contains("airgap_local_denied"),
        "expected airgap_local_denied for --brand all, got: {}",
        String::from_utf8_lossy(&all_airgap.stderr)
    );

    // 7. --brand all rejects --dest and --state overrides.
    let all_dest = srx_bin()
        .args(["hub", "sync", "--brand", "all", "--root"])
        .arg(&root_path)
        .arg("--dest")
        .arg(&dest_path)
        .output()?;
    assert!(!all_dest.status.success());
    assert!(
        String::from_utf8_lossy(&all_dest.stderr)
            .contains("--dest cannot be combined with --brand all"),
        "expected --dest conflict error, got: {}",
        String::from_utf8_lossy(&all_dest.stderr)
    );

    let all_state = srx_bin()
        .args(["hub", "sync", "--brand", "all", "--root"])
        .arg(&root_path)
        .arg("--state")
        .arg(dir.join("state.json"))
        .output()?;
    assert!(!all_state.status.success());
    assert!(
        String::from_utf8_lossy(&all_state.stderr)
            .contains("--state cannot be combined with --brand all"),
        "expected --state conflict error, got: {}",
        String::from_utf8_lossy(&all_state.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_hub_diff_and_gateway_probe_all_cli_enforce_guards() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-platforms-wave-d-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let root_path = dir.join("root.json");
    let snap_path = dir.join("snapshot.json");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(&snap_path, HUB_DEMO_SNAPSHOT_JSON)?;

    // 1. srx hub diff refuses WASI manifest without --allow-wasi-plugins.
    let denied = srx_bin()
        .args(["hub", "diff", "--old-snapshot"])
        .arg(&snap_path)
        .arg("--new-snapshot")
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--now-utc", "1800000001"])
        .output()?;
    assert!(!denied.status.success());

    // 2. Self-diff with --allow-wasi-plugins returns empty delta JSON.
    let ok = srx_bin()
        .args(["hub", "diff", "--old-snapshot"])
        .arg(&snap_path)
        .arg("--new-snapshot")
        .arg(&snap_path)
        .arg("--root")
        .arg(&root_path)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins", "--json"])
        .output()?;
    assert!(
        ok.status.success(),
        "hub diff failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout)?;
    assert_eq!(parsed.get("status").and_then(Value::as_str), Some("diffed"));
    assert_eq!(
        parsed.get("rollback_detected").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        parsed.get("added").and_then(Value::as_array).map(Vec::len),
        Some(0)
    );
    assert_eq!(
        parsed
            .get("removed")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        parsed
            .get("updated")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    // 3. srx gateway probe --endpoint all still fails closed under AirgapLocal default.
    let airgap = srx_bin()
        .args([
            "gateway",
            "probe",
            "--base-url",
            "https://api.sharbh.dev",
            "--endpoint",
            "all",
        ])
        .output()?;
    assert!(!airgap.status.success());
    assert!(
        String::from_utf8_lossy(&airgap.stderr).contains("airgap_local_denied"),
        "expected airgap_local_denied, got: {}",
        String::from_utf8_lossy(&airgap.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_gateway_config_pinning_and_check_config_cli_enforce_guards() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-platforms-wave-u-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("user.toml");
    let repo_bad_path = dir.join("repo_bad.toml");
    let mdm_bad_path = dir.join("mdm_bad.toml");

    std::fs::write(
        &cfg_path,
        format!(
            "schema_version = 1\n[llm.gateway]\nbase_url = \"https://api.sharbh.dev\"\nmode = \"pack\"\nrequire_attestation = true\n[llm.gateway.trusted_gateway_keys]\ngw-1 = \"{GATEWAY_GOLDEN_PUBKEY}\"\n"
        ),
    )?;
    std::fs::write(
        &repo_bad_path,
        "[llm.gateway]\nbase_url = \"https://evil.example\"\n",
    )?;
    std::fs::write(
        &mdm_bad_path,
        "[llm.gateway]\nrequire_attestation = false\n",
    )?;

    // 1. check-config --config --json succeeds with 1 active key.
    let ok_cfg = srx_bin()
        .args(["gateway", "check-config", "--config"])
        .arg(&cfg_path)
        .arg("--json")
        .output()?;
    assert!(
        ok_cfg.status.success(),
        "check-config failed: {}",
        String::from_utf8_lossy(&ok_cfg.stderr)
    );
    let parsed_cfg: Value = serde_json::from_slice(&ok_cfg.stdout)?;
    assert_eq!(parsed_cfg.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        parsed_cfg.get("active_key_count").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        parsed_cfg
            .get("require_attestation")
            .and_then(Value::as_bool),
        Some(true)
    );

    // 2. check-config rejects repo [llm.gateway] override.
    let bad_repo = srx_bin()
        .args(["gateway", "check-config", "--config"])
        .arg(&cfg_path)
        .arg("--repo-config")
        .arg(&repo_bad_path)
        .output()?;
    assert!(!bad_repo.status.success());

    // 3. check-config rejects OrgMdm weakening require_attestation.
    let bad_mdm = srx_bin()
        .args(["gateway", "check-config", "--config"])
        .arg(&cfg_path)
        .arg("--org-mdm")
        .arg(&mdm_bad_path)
        .output()?;
    assert!(!bad_mdm.status.success());

    // 4. verify-attestation --config succeeds on golden wire vector.
    let ok_att = srx_bin()
        .args(["gateway", "verify-attestation", "--config"])
        .arg(&cfg_path)
        .args([
            "--header",
            GATEWAY_GOLDEN_HEADER,
            "--request-id",
            "req_0194",
            "--json",
        ])
        .output()?;
    assert!(
        ok_att.status.success(),
        "verify-attestation --config failed: {}",
        String::from_utf8_lossy(&ok_att.stderr)
    );
    let parsed_att: Value = serde_json::from_slice(&ok_att.stdout)?;
    assert_eq!(parsed_att.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        parsed_att.get("key_id").and_then(Value::as_str),
        Some("gw-1")
    );

    // 5. verify-attestation --config --revoked-key gw-1 fails closed.
    let rev_att = srx_bin()
        .args(["gateway", "verify-attestation", "--config"])
        .arg(&cfg_path)
        .args(["--revoked-key", "gw-1", "--header", GATEWAY_GOLDEN_HEADER])
        .output()?;
    assert!(!rev_att.status.success());

    // 6. parse-headers --config with missing attestation header fails closed.
    let missing_att = srx_bin()
        .args(["gateway", "parse-headers", "--config"])
        .arg(&cfg_path)
        .args(["--header", "x-srx-upstream-provider: together"])
        .output()?;
    assert!(!missing_att.status.success());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_hub_inspect_and_cached_brand_auto_resolution_checks() -> TestResult {
    let help = srx_bin().args(["hub", "inspect", "--help"]).output()?;
    assert!(
        help.status.success(),
        "srx hub inspect --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let dir = std::env::temp_dir().join(format!("srx-platforms-hub-inspect-{}", Uuid::now_v7()));
    let tap_dir = dir.join("hub").join("taps").join("shulni");
    std::fs::create_dir_all(&tap_dir)?;
    let root_path = dir.join("root.json");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(tap_dir.join("snapshot.json"), HUB_DEMO_SNAPSHOT_JSON)?;

    // 1. srx hub list --brand shulni resolves the cached tap snapshot without --snapshot.
    let list_out = srx_bin()
        .args(["hub", "list", "--brand", "shulni", "--state-dir"])
        .arg(&dir)
        .arg("--root")
        .arg(&root_path)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins", "--json"])
        .output()?;
    assert!(
        list_out.status.success(),
        "srx hub list --brand shulni failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let listed: Value = serde_json::from_slice(&list_out.stdout)?;
    assert!(
        listed.as_array().is_some_and(|rows| !rows.is_empty()),
        "expected non-empty manifest list for cached shulni tap"
    );

    // 2. srx hub inspect --brand shulni returns coordinate, install/pull commands, sha256, and mirrors.
    let inspect_out = srx_bin()
        .args(["hub", "inspect", "--brand", "shulni", "--state-dir"])
        .arg(&dir)
        .arg("--root")
        .arg(&root_path)
        .args([
            "--id",
            "plugins-wasi/echo",
            "--now-utc",
            "1800000001",
            "--allow-wasi-plugins",
            "--json",
        ])
        .output()?;
    assert!(
        inspect_out.status.success(),
        "srx hub inspect --brand shulni failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspected: Value = serde_json::from_slice(&inspect_out.stdout)?;
    assert_eq!(inspected.get("status").and_then(Value::as_str), Some("ok"));
    assert_eq!(inspected.get("tap").and_then(Value::as_str), Some("shulni"));
    assert!(
        inspected
            .get("coordinate")
            .and_then(Value::as_str)
            .is_some_and(|c| c.starts_with("shulni/plugins-wasi/echo@")),
        "unexpected coordinate: {inspected}"
    );
    assert!(
        inspected
            .get("install_command")
            .and_then(Value::as_str)
            .is_some_and(|c| c.starts_with("srx plugin add shulni/plugins-wasi/echo@")),
        "unexpected install_command: {inspected}"
    );
    assert!(
        inspected
            .get("pull_command")
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains("--brand shulni") && c.contains("--id plugins-wasi/echo")),
        "unexpected pull_command: {inspected}"
    );
    assert!(
        inspected
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() == 64),
        "expected 64-char sha256: {inspected}"
    );
    assert!(
        inspected
            .get("mirrors")
            .and_then(Value::as_array)
            .is_some_and(|m| !m.is_empty()),
        "expected non-empty mirrors: {inspected}"
    );

    // 3. srx hub inspect rejects unknown manifest ids cleanly.
    let missing_id = srx_bin()
        .args(["hub", "inspect", "--brand", "shulni", "--state-dir"])
        .arg(&dir)
        .arg("--root")
        .arg(&root_path)
        .args([
            "--id",
            "skills/nonexistent",
            "--now-utc",
            "1800000001",
            "--allow-wasi-plugins",
        ])
        .output()?;
    assert!(!missing_id.status.success());
    let missing_err = String::from_utf8_lossy(&missing_id.stderr);
    assert!(
        missing_err.contains("not found"),
        "expected not found error: {missing_err}"
    );

    // 4. srx hub pull --brand shulni resolves and verifies the cached snapshot, then fails closed at airgap_local_denied.
    let dest_path = dir.join("echo.wasm");
    let pull_out = srx_bin()
        .args(["hub", "pull", "--brand", "shulni", "--state-dir"])
        .arg(&dir)
        .arg("--root")
        .arg(&root_path)
        .args(["--id", "plugins-wasi/echo", "--dest"])
        .arg(&dest_path)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins"])
        .output()?;
    assert!(!pull_out.status.success());
    let pull_err = String::from_utf8_lossy(&pull_out.stderr);
    assert!(
        pull_err.contains("airgap_local_denied"),
        "expected airgap_local_denied after cached snapshot resolution: {pull_err}"
    );
    assert!(!dest_path.exists());

    // 5. Uncached tap prints actionable sync hint.
    let uncached = srx_bin()
        .args(["hub", "inspect", "--brand", "prangri", "--state-dir"])
        .arg(&dir)
        .args(["--id", "themes/prangri"])
        .output()?;
    assert!(!uncached.status.success());
    let uncached_err = String::from_utf8_lossy(&uncached.stderr);
    assert!(
        uncached_err.contains("srx hub sync --brand prangri --egress-tier internet_relay"),
        "expected sync hint for uncached prangri tap: {uncached_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_hub_status_and_diff_cached_brand_checks() -> TestResult {
    let help = srx_bin().args(["hub", "status", "--help"]).output()?;
    assert!(
        help.status.success(),
        "srx hub status --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let dir = std::env::temp_dir().join(format!("srx-platforms-hub-status-{}", Uuid::now_v7()));
    let shulni_dir = dir.join("hub").join("taps").join("shulni");
    std::fs::create_dir_all(&shulni_dir)?;
    let root_path = dir.join("root.json");
    let shulni_snap = shulni_dir.join("snapshot.json");
    std::fs::write(&root_path, HUB_DEMO_ROOT_JSON)?;
    std::fs::write(&shulni_snap, HUB_DEMO_SNAPSHOT_JSON)?;

    // 1. Default status inspects all 3 Trinity taps offline with mixed cached/missing states.
    let status_out = srx_bin()
        .args(["hub", "status", "--state-dir"])
        .arg(&dir)
        .arg("--root")
        .arg(&root_path)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins", "--json"])
        .output()?;
    assert!(
        status_out.status.success(),
        "srx hub status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let summary: Value = serde_json::from_slice(&status_out.stdout)?;
    assert_eq!(summary.get("status").and_then(Value::as_str), Some("ok"));
    assert_eq!(summary.get("cached_taps").and_then(Value::as_u64), Some(1));
    assert_eq!(summary.get("missing_taps").and_then(Value::as_u64), Some(2));
    assert_eq!(summary.get("invalid_taps").and_then(Value::as_u64), Some(0));
    let taps = summary
        .get("taps")
        .and_then(Value::as_array)
        .ok_or("missing taps array in hub status JSON")?;
    let shulni = taps
        .iter()
        .find(|t| t.get("tap").and_then(Value::as_str) == Some("shulni"))
        .ok_or("missing shulni row in hub status JSON")?;
    assert_eq!(shulni.get("state").and_then(Value::as_str), Some("cached"));
    assert!(
        shulni
            .get("manifest_count")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
    );
    let prangri = taps
        .iter()
        .find(|t| t.get("tap").and_then(Value::as_str) == Some("prangri"))
        .ok_or("missing prangri row in hub status JSON")?;
    assert_eq!(
        prangri.get("state").and_then(Value::as_str),
        Some("missing")
    );
    assert!(
        prangri
            .get("sync_command")
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains("srx hub sync --brand prangri"))
    );

    // 2. srx hub diff --brand shulni resolves the cached baseline without --old-snapshot.
    let diff_out = srx_bin()
        .args(["hub", "diff", "--brand", "shulni", "--state-dir"])
        .arg(&dir)
        .arg("--new-snapshot")
        .arg(&shulni_snap)
        .arg("--root")
        .arg(&root_path)
        .args(["--now-utc", "1800000001", "--allow-wasi-plugins", "--json"])
        .output()?;
    assert!(
        diff_out.status.success(),
        "srx hub diff --brand shulni failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff: Value = serde_json::from_slice(&diff_out.stdout)?;
    assert_eq!(
        diff.get("added").and_then(Value::as_array).map(Vec::len),
        Some(0)
    );
    assert_eq!(
        diff.get("removed").and_then(Value::as_array).map(Vec::len),
        Some(0)
    );
    assert_eq!(
        diff.get("updated").and_then(Value::as_array).map(Vec::len),
        Some(0)
    );

    // 3. Corrupted cached snapshot reports degraded/invalid and exits non-zero.
    let prangri_dir = dir.join("hub").join("taps").join("prangri");
    std::fs::create_dir_all(&prangri_dir)?;
    std::fs::write(prangri_dir.join("snapshot.json"), b"{corrupt")?;
    let bad_status = srx_bin()
        .args(["hub", "status", "--brand", "prangri", "--state-dir"])
        .arg(&dir)
        .arg("--root")
        .arg(&root_path)
        .arg("--json")
        .output()?;
    assert!(!bad_status.status.success());
    let bad_summary: Value = serde_json::from_slice(&bad_status.stdout)?;
    assert_eq!(
        bad_summary.get("invalid_taps").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        bad_summary
            .get("taps")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|r| r.get("state"))
            .and_then(Value::as_str),
        Some("invalid")
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn plugin_pull_oci_dry_run_emits_pqc_strict_tls_only_when_requested() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-plugin-oci-pqc-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let out_path = dir.join("plugin.wasm");
    let oci_uri = format!("oci://ghcr.io/sharbhdev/echo@sha256:{}", "a".repeat(64));

    let default_json = srx_bin()
        .args(["plugin", "pull-oci", &oci_uri, "--out"])
        .arg(&out_path)
        .args([
            "--egress",
            "internet",
            "--allow-registry",
            "ghcr.io",
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(
        default_json.status.success(),
        "default dry-run --json failed: {}",
        String::from_utf8_lossy(&default_json.stderr)
    );
    let default_val: Value = serde_json::from_slice(&default_json.stdout)?;
    assert!(
        default_val
            .get("spec")
            .and_then(|s| s.get("pqc_strict_tls"))
            .is_none(),
        "expected pqc_strict_tls omitted by default, got {default_val}"
    );

    let pqc_json = srx_bin()
        .args(["plugin", "pull-oci", &oci_uri, "--out"])
        .arg(&out_path)
        .args([
            "--egress",
            "internet",
            "--allow-registry",
            "ghcr.io",
            "--pqc-strict-tls",
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(
        pqc_json.status.success(),
        "pqc dry-run --json failed: {}",
        String::from_utf8_lossy(&pqc_json.stderr)
    );
    let pqc_val: Value = serde_json::from_slice(&pqc_json.stdout)?;
    assert_eq!(
        pqc_val
            .get("spec")
            .and_then(|s| s.get("pqc_strict_tls"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let default_text = srx_bin()
        .args(["plugin", "pull-oci", &oci_uri, "--out"])
        .arg(&out_path)
        .args([
            "--egress",
            "internet",
            "--allow-registry",
            "ghcr.io",
            "--dry-run",
        ])
        .output()?;
    assert!(default_text.status.success());
    assert!(
        !String::from_utf8_lossy(&default_text.stdout).contains("pqc_strict_tls=true"),
        "expected default text dry-run to omit pqc_strict_tls=true"
    );

    let pqc_text = srx_bin()
        .args(["plugin", "pull-oci", &oci_uri, "--out"])
        .arg(&out_path)
        .args([
            "--egress",
            "internet",
            "--allow-registry",
            "ghcr.io",
            "--pqc-strict-tls",
            "--dry-run",
        ])
        .output()?;
    assert!(pqc_text.status.success());
    assert!(
        String::from_utf8_lossy(&pqc_text.stdout).contains("pqc_strict_tls=true"),
        "expected pqc text dry-run to include pqc_strict_tls=true"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
