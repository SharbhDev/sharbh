#![forbid(unsafe_code)]
#![cfg(feature = "identity-sync")]

//! Live two-host `srxd` + `srx-relay` BlindMailbox HTTP E2E test for Vault 0 and Vault 1 preference sync.

#[cfg(unix)]
mod unix_live_relay_sync_tests {
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};
    use srx_collab::{
        CrdtOp, LocalCrdtStore, VAULT_DISPLAY_DOC_ID, VAULT_WORKSPACE_DOC_ID, VaultCipherEnvelope,
        X25519Key, decode_recovery_kit, derive_recovery_x25519_keypair, derive_root_ed25519_seed,
        open_vault_snapshot, parse_srx_id, seal_vault_snapshot, verify_vault_writer_sig,
    };
    use srx_proto::{
        DeviceCert, SignerRole, SurfaceKind, VAULT_MASK_ALL_V020, VAULT_MASK_DISPLAY, VaultId,
    };
    use srx_relay::push::{
        MAILBOX_PAD_SMALL_BYTES, pad_mailbox_ciphertext, unpad_mailbox_ciphertext,
    };
    use srx_relay::{GatewayConfig, serve_gateway};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn short_temp_dir(tag: &str) -> Result<PathBuf, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
            % 1_000_000;
        let dir = std::env::temp_dir().join(format!("cl-{tag}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn find_srxd() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("SRX_TEST_SRXD_BIN") {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
        let exe = std::env::current_exe().ok()?;
        for ancestor in exe.ancestors().skip(1) {
            let candidate = ancestor.join("srxd");
            if candidate.is_file() {
                return Some(candidate);
            }
            if ancestor.file_name().and_then(|s| s.to_str()) == Some("target") {
                break;
            }
        }
        None
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_decode_vec(raw: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
            return Err("invalid hex length".into());
        }
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for [hi, lo] in bytes.as_chunks::<2>().0 {
            let hv = match hi {
                b'0'..=b'9' => hi - b'0',
                b'a'..=b'f' => hi - b'a' + 10,
                b'A'..=b'F' => hi - b'A' + 10,
                _ => return Err("invalid hex nibble".into()),
            };
            let lv = match lo {
                b'0'..=b'9' => lo - b'0',
                b'a'..=b'f' => lo - b'a' + 10,
                b'A'..=b'F' => lo - b'A' + 10,
                _ => return Err("invalid hex nibble".into()),
            };
            out.push((hv << 4) | lv);
        }
        Ok(out)
    }

    fn hex_decode_32(raw: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
        let v = hex_decode_vec(raw)?;
        let arr: [u8; 32] = v.try_into().map_err(|_| "expected 32 bytes")?;
        Ok(arr)
    }

    async fn spawn_srxd_and_gateway(
        srxd_bin: &Path,
        tag: &str,
        egress: &str,
        token: &str,
    ) -> Result<
        (
            PathBuf,
            ChildGuard,
            u16,
            Arc<Notify>,
            tokio::task::JoinHandle<Result<(), srx_relay::RelayError>>,
        ),
        Box<dyn std::error::Error>,
    > {
        let state_dir = short_temp_dir(tag)?;
        let child = Command::new(srxd_bin)
            .arg("--state-dir")
            .arg(&state_dir)
            .arg("--workspace")
            .arg(&state_dir)
            .arg("--egress")
            .arg(egress)
            .spawn()?;
        let guard = ChildGuard(child);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let shutdown = Arc::new(Notify::new());
        let cfg = GatewayConfig {
            listen_addr: format!("127.0.0.1:{port}"),
            state_dir: state_dir.clone(),
            bearer_token: Some(token.to_owned()),
            allow_lan: false,
            allowed_origin: None,
        };
        let gw_task = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // Wait for daemon socket readiness via /api/v1/health.
        let mut ready = false;
        for _ in 0..80 {
            if let Ok((_, body)) = http_get(port, "/api/v1/health", None).await
                && body.contains("\"daemon_connected\":true")
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !ready {
            shutdown.notify_waiters();
            let _ = gw_task.await;
            return Err(format!("srxd ({tag}) did not become ready").into());
        }
        Ok((state_dir, guard, port, shutdown, gw_task))
    }

    async fn http_raw(
        port: u16,
        raw: &str,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
        s.write_all(raw.as_bytes()).await?;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await?;
        let text = String::from_utf8_lossy(&out).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        Ok((head.to_owned(), body.to_owned()))
    }

    async fn http_get(
        port: u16,
        path: &str,
        token: Option<&str>,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let raw = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n");
        http_raw(port, &raw).await
    }

    async fn http_post(
        port: u16,
        path: &str,
        token: &str,
        body: &str,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        http_raw(port, &raw).await
    }

    #[tokio::test]
    async fn live_two_host_encrypted_vault_preference_sync_over_blind_mailbox_http()
    -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_srxd() else {
            return Err("srxd binary not built; run `cargo build -p srxd` first".into());
        };
        let token = "tok-live-vault-sync";

        // Boot Host A (lan), Host B (lan), and Host Airgap (default airgap).
        let (dir_a, guard_a, port_a, stop_a, task_a) =
            spawn_srxd_and_gateway(&srxd_bin, "a", "lan", token).await?;
        let (dir_b, guard_b, port_b, stop_b, task_b) =
            spawn_srxd_and_gateway(&srxd_bin, "b", "lan", token).await?;
        let (dir_air, guard_air, port_air, stop_air, task_air) =
            spawn_srxd_and_gateway(&srxd_bin, "g", "airgap", token).await?;

        // 1. Initialize identity on Host A and confirm Host Airgap blocks sync.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/init",
            token,
            &json!({
                "device_label": "Host A Studio",
                "export_recovery_kit": true,
                "source_trust_rank": 4,
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let init_a: Value = serde_json::from_str(&body)?;
        let srx_id = parse_srx_id(init_a["srx_id"].as_str().ok_or("missing srx_id")?)?;
        let kit = init_a["recovery_kit"]
            .as_str()
            .ok_or("missing recovery_kit")?;
        let master_seed = decode_recovery_kit(kit)?;
        let root_seed = derive_root_ed25519_seed(&master_seed);
        let root_sk = SigningKey::from_bytes(&root_seed);
        let rec_x = derive_recovery_x25519_keypair(&master_seed);
        let rec_id = [0xFEu8; 32];

        // Host B operational & X25519 keys, Host C TV keys.
        let desk_b_sk = SigningKey::from_bytes(&[0x21u8; 32]);
        let desk_b_x = X25519Key::from_secret_bytes([0x22u8; 32]);
        let desk_b_id = desk_b_sk.verifying_key().to_bytes();

        let tv_c_sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let tv_c_x = X25519Key::from_secret_bytes([0x32u8; 32]);
        let tv_c_id = tv_c_sk.verifying_key().to_bytes();

        // Register Host B (DesktopGui, vault_mask=3) and Host C (TvKiosk, vault_mask=1) on Host A.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/devices/add",
            token,
            &json!({
                "node_id_hex": hex_encode(&desk_b_id),
                "device_label": "Host B Laptop",
                "surface_kind": 3,
                "vault_mask": VAULT_MASK_ALL_V020,
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let add_b: Value = serde_json::from_str(&body)?;
        assert_eq!(add_b["device"]["vault_mask"], json!(VAULT_MASK_ALL_V020));

        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/link-tv",
            token,
            &json!({
                "pairing_code": "SYNC-2026",
                "device_label": "Host C Wallboard",
                "tv_node_id_hex": hex_encode(&tv_c_id),
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let tv_resp: Value = serde_json::from_str(&body)?;
        assert_eq!(tv_resp["vault_mask"], json!(VAULT_MASK_DISPLAY));
        assert_eq!(tv_resp["read_only"], json!(true));

        // 2. Verify live Cedar sync policy across Host A (lan), TV write refusal, and Host Airgap.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/sync",
            token,
            &json!({ "actor_surface": 3, "write_intent": true }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let sync_ok: Value = serde_json::from_str(&body)?;
        assert_eq!(sync_ok["ok"], json!(true));

        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/sync",
            token,
            &json!({ "actor_surface": 7, "write_intent": true }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let sync_tv: Value = serde_json::from_str(&body)?;
        assert_eq!(sync_tv["ok"], json!(false));
        assert_eq!(sync_tv["failure_code"], json!(4));

        // Also initialize Host B and Host Airgap so Host B is live under lan and Airgap refuses sync.
        let (head, body) = http_post(
            port_b,
            "/api/v1/identity/init",
            token,
            &json!({ "device_label": "Host B Local", "export_recovery_kit": false }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let (head, body) = http_post(
            port_air,
            "/api/v1/identity/sync",
            token,
            &json!({ "actor_surface": 3, "write_intent": false }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let sync_air: Value = serde_json::from_str(&body)?;
        assert_eq!(sync_air["ok"], json!(false));
        assert_eq!(sync_air["failure_code"], json!(5));

        // 3. Seal Vault 0 (AppearanceWallboard) and Vault 1 (Workspace) preferences on Host A.
        let writer_id = root_sk.verifying_key().to_bytes();
        let writer_x = X25519Key::from_secret_bytes([0x12u8; 32]);
        let writer_cert = DeviceCert {
            srx_id,
            node_id: writer_id,
            device_label: "Host A Studio".to_owned(),
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: VAULT_MASK_ALL_V020,
            role: SignerRole::DeviceAdmin,
            issued_entry_hash: hex_decode_32(
                init_a["genesis_entry_hash_hex"]
                    .as_str()
                    .ok_or("missing genesis_entry_hash_hex")?,
            )?,
        };

        let store_a = LocalCrdtStore::new();
        store_a.apply_op(
            VAULT_DISPLAY_DOC_ID,
            CrdtOp {
                op_id: [1u8; 32],
                lamport: 1,
                peer_id: writer_id,
                key: "theme".to_owned(),
                value: Some("sandhya-dark".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        )?;
        store_a.apply_op(
            VAULT_DISPLAY_DOC_ID,
            CrdtOp {
                op_id: [2u8; 32],
                lamport: 2,
                peer_id: writer_id,
                key: "wallboard_layout".to_owned(),
                value: Some("grid-2x2".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        )?;
        store_a.apply_op(
            VAULT_WORKSPACE_DOC_ID,
            CrdtOp {
                op_id: [3u8; 32],
                lamport: 1,
                peer_id: writer_id,
                key: "keymap".to_owned(),
                value: Some("vim".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        )?;
        store_a.apply_op(
            VAULT_WORKSPACE_DOC_ID,
            CrdtOp {
                op_id: [4u8; 32],
                lamport: 2,
                peer_id: writer_id,
                key: "default_model".to_owned(),
                value: Some("local-default".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        )?;

        let frame_v0_e1 = store_a.export_shallow_snapshot_frame(VAULT_DISPLAY_DOC_ID)?;
        let frame_v1_e1 = store_a.export_shallow_snapshot_frame(VAULT_WORKSPACE_DOC_ID)?;

        let v0_e1 = seal_vault_snapshot(
            srx_id,
            VaultId::AppearanceWallboard,
            1,
            &writer_cert,
            &root_sk,
            &[
                (writer_id, writer_x.public_key()),
                (desk_b_id, desk_b_x.public_key()),
                (tv_c_id, tv_c_x.public_key()),
                (rec_id, rec_x.public_key()),
            ],
            &frame_v0_e1,
        )?;
        let v1_e1 = seal_vault_snapshot(
            srx_id,
            VaultId::Workspace,
            1,
            &writer_cert,
            &root_sk,
            &[
                (writer_id, writer_x.public_key()),
                (desk_b_id, desk_b_x.public_key()),
                (rec_id, rec_x.public_key()),
            ],
            &frame_v1_e1,
        )?;

        let v0_bytes = postcard::to_allocvec(&v0_e1)?;
        let v1_bytes = postcard::to_allocvec(&v1_e1)?;
        let v0_padded = pad_mailbox_ciphertext(&v0_bytes)?;
        let v1_padded = pad_mailbox_ciphertext(&v1_bytes)?;
        assert_eq!(v0_padded.len(), MAILBOX_PAD_SMALL_BYTES);
        assert_eq!(v1_padded.len(), MAILBOX_PAD_SMALL_BYTES);

        // Plaintext preferences must never appear in sealed wire envelopes.
        assert!(!v0_bytes.windows(12).any(|w| w == b"sandhya-dark"));
        assert!(!v1_bytes.windows(3).any(|w| w == b"vim"));

        // 4. Deposit padded envelopes into live BlindMailbox HTTP gateway on Host A.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &json!({
                "envelope_id_hex": hex_encode(&[0xA1u8; 16]),
                "recipient_node_id_hex": hex_encode(&desk_b_id),
                "sender_node_id_hex": hex_encode(&writer_id),
                "ttl_secs": 300,
                "ciphertext_hex": hex_encode(&v0_padded),
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &json!({
                "envelope_id_hex": hex_encode(&[0xA2u8; 16]),
                "recipient_node_id_hex": hex_encode(&desk_b_id),
                "sender_node_id_hex": hex_encode(&writer_id),
                "ttl_secs": 300,
                "ciphertext_hex": hex_encode(&v1_padded),
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &json!({
                "envelope_id_hex": hex_encode(&[0xA3u8; 16]),
                "recipient_node_id_hex": hex_encode(&tv_c_id),
                "sender_node_id_hex": hex_encode(&writer_id),
                "ttl_secs": 300,
                "ciphertext_hex": hex_encode(&v0_padded),
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");

        // 5. Host B drains via HTTP, unpads, verifies writer sig, opens both vaults, and converges.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/drain",
            token,
            &json!({ "recipient_node_id_hex": hex_encode(&desk_b_id) }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let drain_b: Value = serde_json::from_str(&body)?;
        let envs_b = drain_b["envelopes"].as_array().ok_or("missing envelopes")?;
        assert_eq!(envs_b.len(), 2);

        let rx_v0_bytes = unpad_mailbox_ciphertext(&hex_decode_vec(
            envs_b[0]["ciphertext_hex"].as_str().ok_or("hex")?,
        )?)?;
        let rx_v1_bytes = unpad_mailbox_ciphertext(&hex_decode_vec(
            envs_b[1]["ciphertext_hex"].as_str().ok_or("hex")?,
        )?)?;
        let rx_v0: VaultCipherEnvelope = postcard::from_bytes(&rx_v0_bytes)?;
        let rx_v1: VaultCipherEnvelope = postcard::from_bytes(&rx_v1_bytes)?;
        verify_vault_writer_sig(&rx_v0.header, &writer_cert)?;
        verify_vault_writer_sig(&rx_v1.header, &writer_cert)?;

        let store_b = LocalCrdtStore::new();
        store_b.import_shallow_snapshot(
            VAULT_DISPLAY_DOC_ID,
            &open_vault_snapshot(&rx_v0, &writer_cert, desk_b_id, &desk_b_x, 1)?,
        )?;
        store_b.import_shallow_snapshot(
            VAULT_WORKSPACE_DOC_ID,
            &open_vault_snapshot(&rx_v1, &writer_cert, desk_b_id, &desk_b_x, 1)?,
        )?;
        assert_eq!(
            store_b.snapshot_map(VAULT_DISPLAY_DOC_ID)?,
            store_a.snapshot_map(VAULT_DISPLAY_DOC_ID)?
        );
        assert_eq!(
            store_b.snapshot_map(VAULT_WORKSPACE_DOC_ID)?,
            store_a.snapshot_map(VAULT_WORKSPACE_DOC_ID)?
        );

        // 6. Host C (TvKiosk) drains Vault 0 cleanly, but Vault 1 decryption fails closed.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/drain",
            token,
            &json!({ "recipient_node_id_hex": hex_encode(&tv_c_id) }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let drain_c: Value = serde_json::from_str(&body)?;
        let envs_c = drain_c["envelopes"]
            .as_array()
            .ok_or("missing tv envelopes")?;
        assert_eq!(envs_c.len(), 1);
        let tv_v0_bytes = unpad_mailbox_ciphertext(&hex_decode_vec(
            envs_c[0]["ciphertext_hex"].as_str().ok_or("hex")?,
        )?)?;
        let tv_v0: VaultCipherEnvelope = postcard::from_bytes(&tv_v0_bytes)?;
        let store_c = LocalCrdtStore::new();
        store_c.import_shallow_snapshot(
            VAULT_DISPLAY_DOC_ID,
            &open_vault_snapshot(&tv_v0, &writer_cert, tv_c_id, &tv_c_x, 1)?,
        )?;
        assert_eq!(
            store_c.snapshot_map(VAULT_DISPLAY_DOC_ID)?,
            store_a.snapshot_map(VAULT_DISPLAY_DOC_ID)?
        );
        assert!(open_vault_snapshot(&rx_v1, &writer_cert, tv_c_id, &tv_c_x, 1).is_err());

        // 7. Revoke Host B on live Host A, rotate epoch 2 excluding Host B, deposit via HTTP, verify denial.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/devices/revoke",
            token,
            &json!({ "node_id_hex": hex_encode(&desk_b_id), "reason": "rotated" }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let rev: Value = serde_json::from_str(&body)?;
        let next_epoch = rev["rotated_vaults"][0]["current_epoch"]
            .as_u64()
            .ok_or("missing rotated epoch")?;
        assert!(next_epoch >= 2);

        let v1_e2 = seal_vault_snapshot(
            srx_id,
            VaultId::Workspace,
            next_epoch,
            &writer_cert,
            &root_sk,
            &[
                (writer_id, writer_x.public_key()),
                (rec_id, rec_x.public_key()),
            ],
            &frame_v1_e1,
        )?;
        let v1_e2_padded = pad_mailbox_ciphertext(&postcard::to_allocvec(&v1_e2)?)?;
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &json!({
                "envelope_id_hex": hex_encode(&[0xB1u8; 16]),
                "recipient_node_id_hex": hex_encode(&desk_b_id),
                "sender_node_id_hex": hex_encode(&writer_id),
                "ttl_secs": 300,
                "ciphertext_hex": hex_encode(&v1_e2_padded),
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/drain",
            token,
            &json!({ "recipient_node_id_hex": hex_encode(&desk_b_id) }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let drain_b2: Value = serde_json::from_str(&body)?;
        let envs_b2 = drain_b2["envelopes"]
            .as_array()
            .ok_or("missing e2 envelopes")?;
        assert_eq!(envs_b2.len(), 1);
        let e2_bytes = unpad_mailbox_ciphertext(&hex_decode_vec(
            envs_b2[0]["ciphertext_hex"].as_str().ok_or("hex")?,
        )?)?;
        let rx_v1_e2: VaultCipherEnvelope = postcard::from_bytes(&e2_bytes)?;
        assert!(
            open_vault_snapshot(&rx_v1_e2, &writer_cert, desk_b_id, &desk_b_x, next_epoch).is_err()
        );

        stop_a.notify_waiters();
        stop_b.notify_waiters();
        stop_air.notify_waiters();
        let _ = task_a.await;
        let _ = task_b.await;
        let _ = task_air.await;
        drop(guard_a);
        drop(guard_b);
        drop(guard_air);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&dir_air);
        Ok(())
    }

    #[cfg(feature = "identity-pqc")]
    #[tokio::test]
    async fn live_two_host_xwing_v2_blind_mailbox_sync_and_downgrade_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        use srx_collab::{
            IdentityError, derive_recovery_xwing_keypair, enforce_min_envelope_ver,
            open_vault_snapshot_v2_xwing, seal_vault_snapshot_v2_xwing,
        };
        use srx_proto::IdentityFailureCode;

        if !srx_sandbox_sys::pqc::is_pqc_archive_linked() {
            eprintln!(
                "skipping live two-host X-Wing v2 sync test: srx-pqc-sys archive is not linked"
            );
            assert!(derive_recovery_xwing_keypair(&[0x55u8; 32]).is_err());
            return Ok(());
        }

        let Some(srxd_bin) = find_srxd() else {
            return Err("srxd binary not built; run `cargo build -p srxd` first".into());
        };
        let token = "tok-live-xwing-v2";

        let (dir_a, guard_a, port_a, stop_a, task_a) =
            spawn_srxd_and_gateway(&srxd_bin, "pa", "lan", token).await?;
        let (dir_b, guard_b, port_b, stop_b, task_b) =
            spawn_srxd_and_gateway(&srxd_bin, "pb", "lan", token).await?;

        // 1. Init Host A and export SRX-RK1- Recovery Kit.
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/init",
            token,
            &json!({
                "device_label": "Host A PQC Studio",
                "export_recovery_kit": true,
                "source_trust_rank": 4,
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let init_a: Value = serde_json::from_str(&body)?;
        let srx_id = parse_srx_id(init_a["srx_id"].as_str().ok_or("missing srx_id")?)?;
        let kit = init_a["recovery_kit"]
            .as_str()
            .ok_or("missing recovery_kit")?;
        let master_seed = decode_recovery_kit(kit)?;
        let root_sk = SigningKey::from_bytes(&derive_root_ed25519_seed(&master_seed));
        let writer_id = root_sk.verifying_key().to_bytes();
        let writer_cert = DeviceCert {
            srx_id,
            node_id: writer_id,
            device_label: "Host A PQC Studio".to_owned(),
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: VAULT_MASK_ALL_V020,
            role: SignerRole::DeviceAdmin,
            issued_entry_hash: hex_decode_32(
                init_a["genesis_entry_hash_hex"]
                    .as_str()
                    .ok_or("missing genesis_entry_hash_hex")?,
            )?,
        };

        // Initialize Host B so both daemons are active under lan egress.
        let (head, body) = http_post(
            port_b,
            "/api/v1/identity/init",
            token,
            &json!({ "device_label": "Host B PQC Mobile", "export_recovery_kit": false })
                .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");

        // 2. Rotate Host A policy to min_envelope_ver = 2 and verify export reflects it.
        let new_pk_x = derive_recovery_xwing_keypair(&[0x61u8; 32])?;
        let new_pk_x25519_hex = hex_encode(&new_pk_x.x25519.public_key());
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/recovery/rotate",
            token,
            &json!({
                "new_pk_rec_x25519_hex": new_pk_x25519_hex,
                "min_envelope_ver": 2,
                "active_secret_providers": ["anthropic"],
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let rot: Value = serde_json::from_str(&body)?;
        assert_eq!(rot["min_envelope_ver"], json!(2));

        let (head, body) =
            http_get(port_a, "/api/v1/identity/recovery/export", Some(token)).await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let exported: Value = serde_json::from_str(&body)?;
        assert_eq!(exported["min_envelope_ver"], json!(2));

        // 3. Derive Host B deterministic X-Wing keypair from the SRX-RK1- seed.
        let host_b_xwing = derive_recovery_xwing_keypair(&master_seed)?;
        assert_eq!(host_b_xwing.public_key_bytes().len(), 1216);
        let wrong_xwing = derive_recovery_xwing_keypair(&[0x99u8; 32])?;
        let host_b_node_id = SigningKey::from_bytes(&[0x41u8; 32])
            .verifying_key()
            .to_bytes();
        let host_b_x_v1 = X25519Key::from_secret_bytes([0x42u8; 32]);

        let store_a = LocalCrdtStore::new();
        store_a.apply_op(
            VAULT_WORKSPACE_DOC_ID,
            CrdtOp {
                op_id: [0x51u8; 32],
                lamport: 1,
                peer_id: writer_id,
                key: "pqc_mode".to_owned(),
                value: Some("xwing-v2".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        )?;
        let frame_v1 = store_a.export_shallow_snapshot_frame(VAULT_WORKSPACE_DOC_ID)?;

        // 4. Downgrade rejection over live BlindMailbox HTTP (classical v1 rejected under min_ver = 2).
        let downgraded_v1 = seal_vault_snapshot(
            srx_id,
            VaultId::Workspace,
            1,
            &writer_cert,
            &root_sk,
            &[(host_b_node_id, host_b_x_v1.public_key())],
            &frame_v1,
        )?;
        assert_eq!(downgraded_v1.header.envelope_ver, 1);
        let v1_padded = pad_mailbox_ciphertext(&postcard::to_allocvec(&downgraded_v1)?)?;
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &json!({
                "envelope_id_hex": hex_encode(&[0xD1u8; 16]),
                "recipient_node_id_hex": hex_encode(&host_b_node_id),
                "sender_node_id_hex": hex_encode(&writer_id),
                "ttl_secs": 300,
                "ciphertext_hex": hex_encode(&v1_padded),
            })
            .to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");

        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/drain",
            token,
            &json!({ "recipient_node_id_hex": hex_encode(&host_b_node_id) }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let drain_v1: Value = serde_json::from_str(&body)?;
        let v1_envs = drain_v1["envelopes"]
            .as_array()
            .ok_or("missing v1 envelopes")?;
        assert_eq!(v1_envs.len(), 1);
        let v1_bytes = unpad_mailbox_ciphertext(&hex_decode_vec(
            v1_envs[0]["ciphertext_hex"].as_str().ok_or("v1 hex")?,
        )?)?;
        let rx_v1: VaultCipherEnvelope = postcard::from_bytes(&v1_bytes)?;
        assert!(matches!(
            enforce_min_envelope_ver(&rx_v1.header, 2),
            Err(IdentityError::Failure(
                IdentityFailureCode::EnvelopeDowngradeRejected,
                _
            ))
        ));

        // 5. Live X-Wing v2 sync over BlindMailbox HTTP (plus duplicate 409 replay protection).
        let v2_env = seal_vault_snapshot_v2_xwing(
            srx_id,
            VaultId::Workspace,
            1,
            &writer_cert,
            &root_sk,
            &[(host_b_node_id, host_b_xwing.public_key_bytes())],
            &frame_v1,
        )?;
        assert_eq!(v2_env.header.envelope_ver, 2);
        assert_eq!(v2_env.header.stanzas[0].encap_pk.len(), 1120);
        let v2_padded = pad_mailbox_ciphertext(&postcard::to_allocvec(&v2_env)?)?;
        let v2_dep_body = json!({
            "envelope_id_hex": hex_encode(&[0xD2u8; 16]),
            "recipient_node_id_hex": hex_encode(&host_b_node_id),
            "sender_node_id_hex": hex_encode(&writer_id),
            "ttl_secs": 300,
            "ciphertext_hex": hex_encode(&v2_padded),
        })
        .to_string();
        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &v2_dep_body,
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let (head, _) = http_post(
            port_a,
            "/api/v1/identity/mailbox/deposit",
            token,
            &v2_dep_body,
        )
        .await?;
        assert!(
            head.contains("409"),
            "duplicate deposit must return 409: {head}"
        );

        let (head, body) = http_post(
            port_a,
            "/api/v1/identity/mailbox/drain",
            token,
            &json!({ "recipient_node_id_hex": hex_encode(&host_b_node_id) }).to_string(),
        )
        .await?;
        assert!(head.contains("200 OK"), "{head} {body}");
        let drain_v2: Value = serde_json::from_str(&body)?;
        let v2_envs = drain_v2["envelopes"]
            .as_array()
            .ok_or("missing v2 envelopes")?;
        assert_eq!(v2_envs.len(), 1);
        let v2_bytes = unpad_mailbox_ciphertext(&hex_decode_vec(
            v2_envs[0]["ciphertext_hex"].as_str().ok_or("v2 hex")?,
        )?)?;
        let rx_v2: VaultCipherEnvelope = postcard::from_bytes(&v2_bytes)?;
        assert!(enforce_min_envelope_ver(&rx_v2.header, 2).is_ok());

        let opened = open_vault_snapshot_v2_xwing(
            &rx_v2,
            &writer_cert,
            host_b_node_id,
            &host_b_xwing,
            1,
            2,
        )?;
        let store_b = LocalCrdtStore::new();
        store_b.import_shallow_snapshot(VAULT_WORKSPACE_DOC_ID, &opened)?;
        assert_eq!(
            store_b.snapshot_map(VAULT_WORKSPACE_DOC_ID)?,
            store_a.snapshot_map(VAULT_WORKSPACE_DOC_ID)?
        );

        // Wrong X-Wing keypair and epoch rollback fail closed.
        assert!(
            open_vault_snapshot_v2_xwing(&rx_v2, &writer_cert, host_b_node_id, &wrong_xwing, 1, 2)
                .is_err()
        );
        assert!(
            open_vault_snapshot_v2_xwing(&rx_v2, &writer_cert, host_b_node_id, &host_b_xwing, 2, 2)
                .is_err()
        );

        stop_a.notify_waiters();
        stop_b.notify_waiters();
        let _ = task_a.await;
        let _ = task_b.await;
        drop(guard_a);
        drop(guard_b);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        Ok(())
    }
}
