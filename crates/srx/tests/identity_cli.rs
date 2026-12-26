#![forbid(unsafe_code)]

use srx_kit::TvEnrollmentView;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const SRX_BIN: &str = env!("CARGO_BIN_EXE_srx");

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("srx-id-cli-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::create_dir_all(&p);
    p
}

fn run_srx(args: &[&str]) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = Command::new(SRX_BIN).args(args).output()?;
    if !out.status.success() {
        return Err(format!(
            "srx {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn identity_cli_covers_cuj1_through_cuj4_and_doctor_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let state_a = temp_dir("host-a");
    let state_b = temp_dir("host-b");
    let sa = state_a.to_str().ok_or("non-utf8 path")?;
    let sb = state_b.to_str().ok_or("non-utf8 path")?;

    // CUJ 1: init, status, recovery export, doctor --identity.
    let init = run_srx(&["id", "init", "--label", "Desk", "--state-dir", sa, "--json"])?;
    let srx_id = init["srx_id"].as_str().ok_or("missing srx_id")?;
    let kit = init["recovery_kit"]
        .as_str()
        .ok_or("missing recovery_kit")?;
    assert!(srx_id.starts_with("srx:id:"));
    assert!(kit.starts_with("SRX-RK1-"));

    let status = run_srx(&["id", "status", "--state-dir", sa, "--json"])?;
    assert_eq!(status["active"], serde_json::json!(true));
    assert_eq!(status["srx_id"], serde_json::json!(srx_id));

    let rec_export = run_srx(&["id", "recovery", "export", "--state-dir", sa, "--json"])?;
    assert_eq!(rec_export["key_prefix"], serde_json::json!("SRX-RK1-"));
    assert!(!rec_export.to_string().contains(kit));

    let doctor = run_srx(&["doctor", "--identity", "--state-dir", sa, "--json"])?;
    assert_eq!(doctor["active"], serde_json::json!(true));
    assert!(!doctor.to_string().contains("SRX-RK1-"));

    // CUJ 2: add laptop + link-tv ABCD-1234 + list.
    let laptop_hex = "22".repeat(32);
    let added = run_srx(&[
        "id",
        "device",
        "add",
        "--label",
        "Laptop",
        "--surface",
        "desktop",
        "--node-id",
        &laptop_hex,
        "--state-dir",
        sa,
        "--json",
    ])?;
    assert_eq!(added["vault_mask"], serde_json::json!(3));
    assert_eq!(added["read_only"], serde_json::json!(false));

    let tv = run_srx(&[
        "id",
        "link-tv",
        "ABCD-1234",
        "--label",
        "Office TV",
        "--state-dir",
        sa,
        "--json",
    ])?;
    assert_eq!(tv["vault_mask"], serde_json::json!(1));
    assert_eq!(tv["read_only"], serde_json::json!(true));

    let list = run_srx(&["id", "device", "list", "--state-dir", sa, "--json"])?;
    assert_eq!(list.as_array().map(Vec::len), Some(3));

    // CUJ 3: revoke laptop rotates both vaults.
    let rev = run_srx(&[
        "id",
        "device",
        "revoke",
        "--node-id",
        &laptop_hex,
        "--reason",
        "replaced",
        "--state-dir",
        sa,
        "--json",
    ])?;
    assert_eq!(rev["rotated_epochs"].as_array().map(Vec::len), Some(2));

    let sync = run_srx(&["id", "sync", "--state-dir", sa, "--json"])?;
    assert_eq!(sync["code"], serde_json::json!("ID_AIRGAP_BLOCKED"));

    // CUJ 1 unlink removes both srx-identity.db and .identity-admin.seed.
    assert!(state_a.join(".identity-admin.seed").exists());
    let unlink = run_srx(&["id", "unlink", "--state-dir", sa, "--json"])?;
    assert_eq!(unlink["unlinked"], serde_json::json!(true));
    assert!(!state_a.join("srx-identity.db").exists());
    assert!(!state_a.join(".identity-admin.seed").exists());
    let inactive = run_srx(&["id", "status", "--state-dir", sa, "--json"])?;
    assert_eq!(inactive["active"], serde_json::json!(false));

    // CUJ 4: fresh host restores identical SrxId from SRX-RK1- Recovery Kit.
    let recovered = run_srx(&[
        "id",
        "recovery",
        "import",
        "--kit",
        kit,
        "--state-dir",
        sb,
        "--json",
    ])?;
    assert_eq!(recovered["srx_id"], serde_json::json!(srx_id));

    // Verify TvEnrollmentView stays distinct from StepUpChallenge (INV-SURF-10).
    let view = TvEnrollmentView::new("abcd-1234", srx_id, 120)
        .map_err(|e| format!("TvEnrollmentView: {e}"))?;
    assert!(view.is_enrollment_not_step_up);
    assert_eq!(view.pairing_code, "ABCD-1234");
    assert!(view.banner.contains("Read-Only Vault 0"));
    assert!(TvEnrollmentView::new("BAD!", srx_id, 60).is_err());

    let _ = fs::remove_dir_all(&state_a);
    let _ = fs::remove_dir_all(&state_b);
    Ok(())
}

#[test]
fn identity_cli_rejects_traversal_bad_labels_and_unsafe_files()
-> Result<(), Box<dyn std::error::Error>> {
    let base = temp_dir("hardening");
    let state = base.join("state");
    let state_str = state.to_str().ok_or("non-utf8 path")?;

    // ParentDir traversal rejected.
    let traversal = format!("{state_str}/../escape");
    let out_trav = Command::new(SRX_BIN)
        .args(["id", "status", "--state-dir", &traversal, "--json"])
        .output()?;
    assert!(!out_trav.status.success());

    // Empty and BiDi labels rejected with ASD-STE100 error format.
    for bad_label in ["   ", "Desk\u{202E}tv"] {
        let out_lbl = Command::new(SRX_BIN)
            .args([
                "id",
                "init",
                "--label",
                bad_label,
                "--state-dir",
                state_str,
                "--json",
            ])
            .output()?;
        assert!(!out_lbl.status.success());
        let stderr = String::from_utf8_lossy(&out_lbl.stderr);
        assert!(stderr.contains("What happened:"));
    }

    // Initialize valid state to test Unix permission and symlink rejection.
    let _ = run_srx(&[
        "id",
        "init",
        "--label",
        "Desk",
        "--state-dir",
        state_str,
        "--json",
    ])?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // World-readable admin seed rejected fail-closed.
        let seed_path = state.join(".identity-admin.seed");
        fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o644))?;
        let out_mode = Command::new(SRX_BIN)
            .args([
                "id",
                "device",
                "add",
                "--label",
                "Laptop",
                "--node-id",
                &"33".repeat(32),
                "--state-dir",
                state_str,
                "--json",
            ])
            .output()?;
        assert!(!out_mode.status.success());

        // Symlinked state_dir rejected fail-closed.
        let state_link = base.join("state-link");
        symlink(&state, &state_link)?;
        let link_str = state_link.to_str().ok_or("non-utf8 path")?;
        let out_dir_link = Command::new(SRX_BIN)
            .args(["id", "status", "--state-dir", link_str, "--json"])
            .output()?;
        assert!(!out_dir_link.status.success());

        // Symlinked srx-identity.db rejected fail-closed.
        let db_path = state.join("srx-identity.db");
        let real_db = state.join("real.db");
        fs::rename(&db_path, &real_db)?;
        symlink(&real_db, &db_path)?;
        let out_db_link = Command::new(SRX_BIN)
            .args(["id", "status", "--state-dir", state_str, "--json"])
            .output()?;
        assert!(!out_db_link.status.success());
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn identity_cli_via_daemon_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::Path;
    use std::process::Child;
    use std::time::Duration;

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let tag = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0))
        % 100_000;
    let state_dir = std::env::temp_dir().join(format!("sc-{tag}"));
    let work_dir = std::env::temp_dir().join(format!("cw-{tag}"));
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&work_dir);
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::create_dir_all(&work_dir);
    let sdir = state_dir.to_str().ok_or("non-utf8 state_dir")?;

    // --via-daemon fails with 3-part ASD-STE100 error when srxd is absent.
    let fail_out = Command::new(SRX_BIN)
        .args([
            "id",
            "status",
            "--via-daemon",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!fail_out.status.success());
    let stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(stderr.contains("What happened:"));
    assert!(stderr.contains("Why:"));
    assert!(stderr.contains("Fix:"));

    let srxd_bin = Path::new(SRX_BIN).with_file_name(srx_sys::platform_bin_name("srxd"));
    assert!(
        srxd_bin.is_file(),
        "expected sibling srxd binary at {}",
        srxd_bin.display()
    );
    let child = Command::new(&srxd_bin)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--workspace")
        .arg(&work_dir)
        .spawn()?;
    let _guard = ChildGuard(child);

    let sock = state_dir.join("client.sock");
    for _ in 0..80 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(sock.exists(), "srxd client.sock did not appear");

    let init = run_srx(&[
        "id",
        "init",
        "--label",
        "DaemonDesk",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    let srx_id = init["srx_id"].as_str().ok_or("missing srx_id")?;
    let kit = init["recovery_kit"]
        .as_str()
        .ok_or("missing recovery_kit")?;
    assert!(srx_id.starts_with("srx:id:"));
    assert!(kit.starts_with("SRX-RK1-"));

    let status = run_srx(&[
        "id",
        "status",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(status["active"], serde_json::json!(true));
    assert_eq!(status["srx_id"], serde_json::json!(srx_id));

    let laptop_hex = "44".repeat(32);
    let added = run_srx(&[
        "id",
        "device",
        "add",
        "--label",
        "DaemonLaptop",
        "--surface",
        "desktop",
        "--node-id",
        &laptop_hex,
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(added["vault_mask"], serde_json::json!(3));
    assert_eq!(added["read_only"], serde_json::json!(false));

    let tv = run_srx(&[
        "id",
        "link-tv",
        "EFGH-5678",
        "--label",
        "Lobby TV",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(tv["vault_mask"], serde_json::json!(1));
    assert_eq!(tv["read_only"], serde_json::json!(true));

    let list = run_srx(&[
        "id",
        "device",
        "list",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(list.as_array().map(Vec::len), Some(3));

    let rev = run_srx(&[
        "id",
        "device",
        "revoke",
        "--node-id",
        &laptop_hex,
        "--reason",
        "upgrade",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(rev["rotated_epochs"].as_array().map(Vec::len), Some(2));

    let rec = run_srx(&[
        "id",
        "recovery",
        "export",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(rec["key_prefix"], serde_json::json!("SRX-RK1-"));
    assert!(!rec.to_string().contains(kit));

    let sync = run_srx(&["id", "sync", "--via-daemon", "--state-dir", sdir, "--json"])?;
    assert_eq!(sync["code"], serde_json::json!("ID_AIRGAP_BLOCKED"));

    let unlink = run_srx(&[
        "id",
        "unlink",
        "--via-daemon",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(unlink["unlinked"], serde_json::json!(true));

    drop(_guard);
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&work_dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn identity_cli_sync_relay_fail_closed_and_lan_status() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::process::Child;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let tag = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0))
        % 100_000;
    let state_air = std::env::temp_dir().join(format!("sa-{tag}"));
    let state_lan = std::env::temp_dir().join(format!("sl-{tag}"));
    let _ = fs::remove_dir_all(&state_air);
    let _ = fs::remove_dir_all(&state_lan);
    fs::create_dir_all(&state_air)?;
    fs::create_dir_all(&state_lan)?;
    let sair = state_air.to_str().ok_or("non-utf8 state_air")?;
    let slan = state_lan.to_str().ok_or("non-utf8 state_lan")?;

    // 1. Offline mode blocks --relay without contacting any socket.
    let off = run_srx(&[
        "id",
        "sync",
        "--offline",
        "--relay",
        "http://127.0.0.1:1",
        "--state-dir",
        sair,
        "--json",
    ])?;
    assert_eq!(off["ok"], serde_json::json!(false));
    assert_eq!(off["code"], serde_json::json!("ID_AIRGAP_BLOCKED"));

    // 2. Non-loopback plain HTTP relay URL is refused fail-closed.
    let bad_url = Command::new(SRX_BIN)
        .args([
            "id",
            "sync",
            "--relay",
            "http://example.com:7840",
            "--state-dir",
            sair,
            "--json",
        ])
        .output()?;
    assert!(!bad_url.status.success());

    // Start local loopback HTTP stub tracking hits.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let relay_url = format!("http://127.0.0.1:{port}");
    let hits = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let done_bg = Arc::clone(&done);
    let server = std::thread::spawn(move || {
        while !done_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    hits_bg.fetch_add(1, Ordering::Relaxed);
                    let body = r#"{"pending_envelopes":2,"pad_buckets_bytes":[4096,65536]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let srxd_bin = Path::new(SRX_BIN).with_file_name(srx_sys::platform_bin_name("srxd"));
    assert!(srxd_bin.is_file());

    // 3. AirgapLocal daemon blocks sync before contacting relay (hits == 0).
    let child_air = Command::new(&srxd_bin)
        .arg("--state-dir")
        .arg(&state_air)
        .arg("--workspace")
        .arg(&state_air)
        .spawn()?;
    let guard_air = ChildGuard(child_air);
    for _ in 0..80 {
        if state_air.join("client.sock").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let sync_air = run_srx(&[
        "id",
        "sync",
        "--via-daemon",
        "--relay",
        &relay_url,
        "--token",
        "tok-cli-test",
        "--state-dir",
        sair,
        "--json",
    ])?;
    assert_eq!(sync_air["ok"], serde_json::json!(false));
    assert_eq!(sync_air["code"], serde_json::json!("ID_AIRGAP_BLOCKED"));
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    drop(guard_air);

    // 4. LanVpnMesh daemon allows sync and queries BlindMailbox status endpoint.
    let child_lan = Command::new(&srxd_bin)
        .arg("--state-dir")
        .arg(&state_lan)
        .arg("--workspace")
        .arg(&state_lan)
        .arg("--egress")
        .arg("lan")
        .spawn()?;
    let guard_lan = ChildGuard(child_lan);
    for _ in 0..80 {
        if state_lan.join("client.sock").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = run_srx(&[
        "id",
        "init",
        "--label",
        "LanCliHost",
        "--via-daemon",
        "--state-dir",
        slan,
        "--json",
    ])?;
    let sync_lan = run_srx(&[
        "id",
        "sync",
        "--via-daemon",
        "--relay",
        &relay_url,
        "--token",
        "tok-cli-test",
        "--state-dir",
        slan,
        "--json",
    ])?;
    assert_eq!(sync_lan["ok"], serde_json::json!(true));
    assert_eq!(sync_lan["relay"]["pending_envelopes"], serde_json::json!(2));
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    done.store(true, Ordering::Relaxed);
    let _ = server.join();
    drop(guard_lan);
    let _ = fs::remove_dir_all(&state_air);
    let _ = fs::remove_dir_all(&state_lan);
    Ok(())
}

#[test]
fn identity_cli_v030_rotate_purge_and_policy_apply_offline_and_daemon()
-> Result<(), Box<dyn std::error::Error>> {
    use ed25519_dalek::{Signer, SigningKey};
    use srx_collab::canonical_approval_receipt_digest;
    use srx_proto::{
        ApprovalDecision, ApprovalReceipt, ContentDigest, HardwareSig, SessionId, Sha256Digest,
    };
    use srx_store::IdentityStore;

    let state = temp_dir("v030-off");
    let sdir = state.to_str().ok_or("non-utf8 path")?;
    let _ = run_srx(&[
        "id",
        "init",
        "--label",
        "V030Desk",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;

    // 1. Offline recovery rotate: rejects missing args, updates export, sorts checklist, rejects downgrade.
    let missing_rot = Command::new(SRX_BIN)
        .args([
            "id",
            "recovery",
            "rotate",
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!missing_rot.status.success());

    let new_pk_hex = "ab".repeat(32);
    let rot = run_srx(&[
        "id",
        "recovery",
        "rotate",
        "--pk-rec-hex",
        &new_pk_hex,
        "--min-envelope-ver",
        "2",
        "--provider",
        "openai",
        "--provider",
        "anthropic",
        "--provider",
        "openai",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(rot["new_pk_rec_x25519_hex"], serde_json::json!(new_pk_hex));
    assert_eq!(rot["min_envelope_ver"], serde_json::json!(2));
    assert_eq!(
        rot["rotation_checklist"],
        serde_json::json!([
            "Rotate BYOK static API key for provider `anthropic`",
            "Rotate BYOK static API key for provider `openai`",
        ])
    );

    let exp = run_srx(&[
        "id",
        "recovery",
        "export",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(exp["pk_rec_x25519"], serde_json::json!(new_pk_hex));

    let downgrade = Command::new(SRX_BIN)
        .args([
            "id",
            "recovery",
            "rotate",
            "--pk-rec-hex",
            &"cd".repeat(32),
            "--min-envelope-ver",
            "1",
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!downgrade.status.success());

    // 2. Offline vault purge: rejects epoch 0 / zero hash, records tombstone.
    let bad_epoch = Command::new(SRX_BIN)
        .args([
            "id",
            "vault",
            "purge",
            "--epoch",
            "0",
            "--chunk-hash",
            &"ef".repeat(32),
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!bad_epoch.status.success());

    let zero_hash = Command::new(SRX_BIN)
        .args([
            "id",
            "vault",
            "purge",
            "--epoch",
            "1",
            "--chunk-hash",
            &"00".repeat(32),
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!zero_hash.status.success());

    let chunk_hex = "ef".repeat(32);
    let purge = run_srx(&[
        "id",
        "vault",
        "purge",
        "--epoch",
        "1",
        "--chunk-hash",
        &chunk_hex,
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(purge["purged"], serde_json::json!(true));
    assert_eq!(purge["chunk_hash_hex"], serde_json::json!(chunk_hex));
    let store = IdentityStore::open(&state.join("srx-identity.db"))?;
    assert!(store.is_chunk_purged([0xEFu8; 32])?);
    drop(store);

    // 3. Offline policy apply: missing receipt fails closed (code 6); valid signed receipt succeeds.
    let policy_digest = [0x55u8; 32];
    let policy_hex = "55".repeat(32);
    let miss = run_srx(&[
        "id",
        "policy",
        "apply",
        "--epoch",
        "1",
        "--policy-digest",
        &policy_hex,
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(miss["applied"], serde_json::json!(false));
    assert_eq!(miss["failure_code"], serde_json::json!(6));

    let seed_bytes = fs::read(state.join(".identity-admin.seed"))?;
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&seed_bytes);
    let admin_sk = SigningKey::from_bytes(&seed_arr);
    let mut receipt = ApprovalReceipt {
        receipt_id: [1u8; 16],
        host_node_id: admin_sk.verifying_key().to_bytes(),
        device_id: [2u8; 16],
        session_id: SessionId([3u8; 16]),
        request_id: [4u8; 16],
        challenge_nonce: [5u8; 32],
        card_display_digest: Sha256Digest([6u8; 32]),
        action_digest: ContentDigest(policy_digest),
        decision: ApprovalDecision::ApproveOnce,
        expires_ns: i64::MAX / 2,
        signature: HardwareSig::Ed25519([0u8; 64]),
    };
    let digest = canonical_approval_receipt_digest(&receipt);
    receipt.signature = HardwareSig::Ed25519(admin_sk.sign(&digest).to_bytes());
    let receipt_path = state.join("receipt.json");
    fs::write(&receipt_path, serde_json::to_vec(&receipt)?)?;
    let receipt_str = receipt_path.to_str().ok_or("non-utf8 receipt path")?;

    let applied = run_srx(&[
        "id",
        "policy",
        "apply",
        "--epoch",
        "1",
        "--policy-digest",
        &policy_hex,
        "--receipt-file",
        receipt_str,
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(applied["applied"], serde_json::json!(true));
    assert_eq!(applied["failure_code"], serde_json::Value::Null);

    // 4. Reject --vault 5; Vault 2 classical sync after min_envelope_ver=2 rotation rejects downgrade.
    let bad_vault = Command::new(SRX_BIN)
        .args([
            "id",
            "sync",
            "--vault",
            "5",
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!bad_vault.status.success());
    let v2_sync = Command::new(SRX_BIN)
        .args([
            "id",
            "sync",
            "--vault",
            "2",
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!v2_sync.status.success());
    let v2_json: serde_json::Value = serde_json::from_slice(&v2_sync.stdout)?;
    assert_eq!(
        v2_json["code"],
        serde_json::json!("ID_ENVELOPE_DOWNGRADE_REJECTED")
    );

    // 5. Daemon round-trip over --via-daemon.
    #[cfg(unix)]
    {
        use std::path::Path;
        use std::process::Child;
        use std::time::Duration;

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let tag = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0))
            % 100_000;
        let ddir = std::env::temp_dir().join(format!("sd-{tag}"));
        let _ = fs::remove_dir_all(&ddir);
        fs::create_dir_all(&ddir)?;
        let dstr = ddir.to_str().ok_or("non-utf8 ddir")?;

        let srxd_bin = Path::new(SRX_BIN).with_file_name(srx_sys::platform_bin_name("srxd"));
        assert!(srxd_bin.is_file());
        let child = Command::new(&srxd_bin)
            .arg("--state-dir")
            .arg(&ddir)
            .arg("--workspace")
            .arg(&ddir)
            .spawn()?;
        let _guard = ChildGuard(child);
        for _ in 0..80 {
            if ddir.join("client.sock").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let _ = run_srx(&[
            "id",
            "init",
            "--label",
            "V030Daemon",
            "--via-daemon",
            "--state-dir",
            dstr,
            "--json",
        ])?;
        let d_rot = run_srx(&[
            "id",
            "recovery",
            "rotate",
            "--generate-kit",
            "--min-envelope-ver",
            "2",
            "--provider",
            "gemini",
            "--via-daemon",
            "--state-dir",
            dstr,
            "--json",
        ])?;
        assert!(
            d_rot["recovery_kit"]
                .as_str()
                .is_some_and(|k| k.starts_with("SRX-RK1-"))
        );
        assert_eq!(d_rot["min_envelope_ver"], serde_json::json!(2));
        assert_eq!(
            d_rot["rotation_checklist"],
            serde_json::json!(["Rotate BYOK static API key for provider `gemini`"])
        );

        let d_purge = run_srx(&[
            "id",
            "vault",
            "purge",
            "--epoch",
            "1",
            "--chunk-hash",
            &chunk_hex,
            "--via-daemon",
            "--state-dir",
            dstr,
            "--json",
        ])?;
        assert_eq!(d_purge["purged"], serde_json::json!(true));

        let d_pol = run_srx(&[
            "id",
            "policy",
            "apply",
            "--epoch",
            "1",
            "--policy-digest",
            &policy_hex,
            "--via-daemon",
            "--state-dir",
            dstr,
            "--json",
        ])?;
        assert_eq!(d_pol["applied"], serde_json::json!(false));
        assert_eq!(d_pol["failure_code"], serde_json::json!(6));

        drop(_guard);
        let _ = fs::remove_dir_all(&ddir);
    }

    let _ = fs::remove_dir_all(&state);
    Ok(())
}

fn b64url_nopad(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    if i < input.len() {
        let rem = input.len() - i;
        let n = (u32::from(input[i]) << 16)
            | if rem == 2 {
                u32::from(input[i + 1]) << 8
            } else {
                0
            };
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if rem == 2 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn identity_cli_v040_federation_and_profile_isolation() -> Result<(), Box<dyn std::error::Error>> {
    use ed25519_dalek::{Signer, SigningKey};

    let state = temp_dir("v040-cli");
    let sdir = state.to_str().ok_or("non-utf8 path")?;

    // Isolated profile init rejects traversal and creates distinct SrxIds.
    let bad_slug = Command::new(SRX_BIN)
        .args([
            "id",
            "profile",
            "init",
            "--slug",
            "../escape",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    assert!(!bad_slug.status.success());

    let work = run_srx(&[
        "id",
        "profile",
        "init",
        "--slug",
        "work",
        "--label",
        "Work",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    let personal = run_srx(&[
        "id",
        "profile",
        "init",
        "--slug",
        "personal",
        "--label",
        "Personal",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_ne!(work["srx_id"], personal["srx_id"]);

    let profs = run_srx(&[
        "id",
        "profile",
        "list",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    let slugs: Vec<&str> = profs["profiles"]
        .as_array()
        .ok_or("missing profiles array")?
        .iter()
        .filter_map(|p| p["slug"].as_str())
        .collect();
    assert_eq!(slugs, vec!["default", "personal", "work"]);

    // Init default profile and test offline federation bind, list, revoke.
    let _ = run_srx(&[
        "id",
        "init",
        "--label",
        "Default",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;

    let sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let h = b64url_nopad(
        serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "k1" })
            .to_string()
            .as_bytes(),
    );
    let p = b64url_nopad(
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "bob",
            "aud": "sharbh-cli",
            "iat": now_secs - 5,
            "exp": now_secs + 600,
        })
        .to_string()
        .as_bytes(),
    );
    let sig_in = format!("{h}.{p}");
    let jwt = format!(
        "{sig_in}.{}",
        b64url_nopad(&sk.sign(sig_in.as_bytes()).to_bytes())
    );
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "kid": "k1",
            "x": b64url_nopad(&sk.verifying_key().to_bytes()),
        }]
    })
    .to_string();
    let jwt_path = state.join("token.jwt");
    let jwks_path = state.join("jwks.json");
    fs::write(&jwt_path, &jwt)?;
    fs::write(&jwks_path, &jwks)?;

    let bound = run_srx(&[
        "id",
        "federation",
        "bind",
        "--jwt-file",
        jwt_path.to_str().ok_or("bad jwt path")?,
        "--jwks-file",
        jwks_path.to_str().ok_or("bad jwks path")?,
        "--issuer",
        "https://idp.example.com",
        "--audience",
        "sharbh-cli",
        "--did-web",
        "did:web:idp.example.com",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(bound["bound"], serde_json::json!(true));
    let att_id = bound["record"]["attestation_id_hex"]
        .as_str()
        .ok_or("missing attestation_id_hex")?;

    let list = run_srx(&[
        "id",
        "federation",
        "list",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(list["bindings"].as_array().map(Vec::len), Some(1));

    let rev = run_srx(&[
        "id",
        "federation",
        "revoke",
        "--attestation-id",
        att_id,
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(rev["revoked"], serde_json::json!(true));

    let _ = fs::remove_dir_all(&state);
    Ok(())
}

#[test]
fn identity_cli_v040_pqc_rotate_and_sync_fail_closed_or_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let state = temp_dir("v040-pqc");
    let sdir = state.to_str().ok_or("bad state dir")?;

    let _init = run_srx(&["id", "init", "--offline", "--state-dir", sdir, "--json"])?;

    // Conflicting --pqc --min-envelope-ver 1 must fail closed.
    let bad_rot = Command::new(SRX_BIN)
        .args([
            "id",
            "recovery",
            "rotate",
            "--generate-kit",
            "--pqc",
            "--min-envelope-ver",
            "1",
            "--offline",
            "--state-dir",
            sdir,
        ])
        .output()?;
    assert!(!bad_rot.status.success());

    // Rotate with --pqc raises policy to min_envelope_ver = 2.
    let rot = run_srx(&[
        "id",
        "recovery",
        "rotate",
        "--generate-kit",
        "--pqc",
        "--offline",
        "--state-dir",
        sdir,
        "--json",
    ])?;
    assert_eq!(rot["min_envelope_ver"], serde_json::json!(2));
    assert_eq!(rot["pqc_xwing_required"], serde_json::json!(true));

    // Classical sync without --pqc must fail closed with ID_ENVELOPE_DOWNGRADE_REJECTED.
    let down = Command::new(SRX_BIN)
        .args(["id", "sync", "--offline", "--state-dir", sdir, "--json"])
        .output()?;
    assert!(!down.status.success());
    let down_json: serde_json::Value = serde_json::from_slice(&down.stdout)?;
    assert_eq!(
        down_json["code"],
        serde_json::json!("ID_ENVELOPE_DOWNGRADE_REJECTED")
    );

    // Sync with --pqc either succeeds with envelope_ver = 2 (linked identity-pqc) or fails closed.
    let pqc_out = Command::new(SRX_BIN)
        .args([
            "id",
            "sync",
            "--pqc",
            "--offline",
            "--state-dir",
            sdir,
            "--json",
        ])
        .output()?;
    if cfg!(feature = "identity-pqc") && srx_sandbox_sys::pqc::is_pqc_archive_linked() {
        assert!(
            pqc_out.status.success(),
            "expected live X-Wing sync ok: stdout={} stderr={}",
            String::from_utf8_lossy(&pqc_out.stdout),
            String::from_utf8_lossy(&pqc_out.stderr)
        );
        let ok_json: serde_json::Value = serde_json::from_slice(&pqc_out.stdout)?;
        assert_eq!(ok_json["envelope_ver"], serde_json::json!(2));
        assert_eq!(ok_json["pqc_xwing"], serde_json::json!(true));
    } else {
        eprintln!(
            "skipping live X-Wing identity CLI sync: archive unlinked or identity-pqc disabled"
        );
        assert!(
            !pqc_out.status.success(),
            "unlinked or default build must fail closed on --pqc"
        );
    }

    let _ = fs::remove_dir_all(&state);
    Ok(())
}
