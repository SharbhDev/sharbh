#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use srx_collab::canonical_approval_receipt_digest;
use srx_kernel::{AuditCategory, BreakerConfig};
use srx_proto::{
    ApprovalDecision, ApprovalReceipt, CapFlags, ClientHello, ContentDigest, EgressTier,
    HandshakeAuth, HardwareSig, IdDeviceAddReq, IdDeviceListResp, IdDeviceRevokeReq,
    IdDeviceRevokeResp, IdFederationBindReq, IdFederationBindResp, IdFederationListResp,
    IdFederationRevokeReq, IdFederationRevokeResp, IdInitReq, IdInitResp, IdLinkTvReq,
    IdLinkTvResp, IdProfileListResp, IdRecoveryExportResp, IdRecoveryRotateReq,
    IdRecoveryRotateResp, IdStatusResp, IdUnlinkResp, IdVaultPurgeChunkReq, IdVaultPurgeChunkResp,
    IdVaultSyncReq, IdVaultSyncResp, IdentityFailureCode, PolicyVaultApplyReq,
    PolicyVaultApplyResp, RpcEnvelope, SessionId, Sha256Digest, SocketPlane, SurfaceKind,
    VAULT_MASK_DISPLAY,
};
use srx_store::{AuditStore, IdentityStore};
use srxd::server::should_drop_revoked_identity_peer;
use srxd::{
    CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE, CMD_ID_FEDERATION_BIND,
    CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE, CMD_ID_INIT, CMD_ID_LINK_TV,
    CMD_ID_POLICY_APPLY, CMD_ID_PROFILE_LIST, CMD_ID_RECOVERY_EXPORT, CMD_ID_RECOVERY_ROTATE,
    CMD_ID_STATUS, CMD_ID_UNLINK, CMD_ID_VAULT_PURGE_CHUNK, CMD_ID_VAULT_SYNC, CMD_PING,
    DAEMON_PROTO_VERSION, DaemonConfig, DaemonRuntime, DaemonStatus,
};
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "srxd-id-rpc-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn rpc_env(kind: u16, body: Vec<u8>) -> RpcEnvelope {
    RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        ext_bytes: Vec::new(),
        body_bytes: body,
    }
}

#[test]
fn identity_rpcs_enforce_worker_wall_airgap_audit_and_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("state");
    let workspace = temp_dir("ws");
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    // Handshake negotiates IDENTITY_V1.
    let hello = ClientHello {
        min_ver: DAEMON_PROTO_VERSION,
        max_ver: DAEMON_PROTO_VERSION,
        plane: SocketPlane::Client,
        client_nonce: [0x11; 32],
        client_caps: CapFlags::IDENTITY_V1.bits(),
        auth: HandshakeAuth::OsPeerCredOnly,
    };
    let (server_hello, _) = DaemonRuntime::handshake(&hello)?;
    assert_ne!(server_hello.session_caps & CapFlags::IDENTITY_V1.bits(), 0);

    // Worker plane is rejected on all identity opcodes.
    for op in [
        CMD_ID_INIT,
        CMD_ID_STATUS,
        CMD_ID_UNLINK,
        CMD_ID_DEVICE_LIST,
        CMD_ID_DEVICE_ADD,
        CMD_ID_DEVICE_REVOKE,
        CMD_ID_LINK_TV,
        CMD_ID_RECOVERY_EXPORT,
        CMD_ID_VAULT_SYNC,
        CMD_ID_RECOVERY_ROTATE,
        CMD_ID_VAULT_PURGE_CHUNK,
        CMD_ID_POLICY_APPLY,
        CMD_ID_FEDERATION_BIND,
        CMD_ID_FEDERATION_LIST,
        CMD_ID_FEDERATION_REVOKE,
        CMD_ID_PROFILE_LIST,
    ] {
        assert!(
            rt.handle_rpc(SocketPlane::Worker, &rpc_env(op, vec![]))
                .is_err()
        );
    }

    // Legacy DaemonStatus JSON omitting identity_active deserializes cleanly.
    let (ping_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_PING, vec![]))?;
    let mut ping_val: serde_json::Value = serde_json::from_slice(&ping_bytes)?;
    assert_eq!(ping_val["identity_active"], serde_json::json!(false));
    if let Some(obj) = ping_val.as_object_mut() {
        obj.remove("identity_active");
    }
    let legacy_status: DaemonStatus = serde_json::from_value(ping_val)?;
    assert!(!legacy_status.identity_active);

    // CMD_ID_INIT denies untrusted sourceTrustRank (< 4) via inv-16d.
    let untrusted = serde_json::to_vec(&IdInitReq {
        device_label: "Evil".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 1,
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, untrusted))
            .is_err()
    );

    // CMD_ID_INIT succeeds for operator-signed context.
    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: true,
        source_trust_rank: 4,
    })?;
    let (init_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;
    let init_resp: IdInitResp = serde_json::from_slice(&init_bytes)?;
    assert!(init_resp.srx_id.starts_with("srx:id:"));
    assert!(
        init_resp
            .recovery_kit
            .as_deref()
            .is_some_and(|k| k.starts_with("SRX-RK1-"))
    );

    // CMD_ID_STATUS reflects active identity.
    let (status_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_STATUS, vec![]))?;
    let status: IdStatusResp = serde_json::from_slice(&status_bytes)?;
    assert!(status.active);
    assert_eq!(status.device_count, 1);

    // CMD_ID_DEVICE_ADD + CMD_ID_LINK_TV + CMD_ID_DEVICE_LIST.
    let laptop_hex = "11".repeat(32);
    let add_req = serde_json::to_vec(&IdDeviceAddReq {
        node_id_hex: laptop_hex.clone(),
        device_label: "Laptop".to_owned(),
        surface_kind: SurfaceKind::DesktopGui,
        vault_mask: None,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, add_req))?;

    let tv_req = serde_json::to_vec(&IdLinkTvReq {
        pairing_code: "ABCD-1234".to_owned(),
        device_label: "Lobby TV".to_owned(),
        tv_node_id_hex: None,
    })?;
    let (tv_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_LINK_TV, tv_req))?;
    let tv_resp: IdLinkTvResp = serde_json::from_slice(&tv_bytes)?;
    assert_eq!(tv_resp.vault_mask, VAULT_MASK_DISPLAY);
    assert!(tv_resp.read_only);

    let (list_bytes, _) =
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_LIST, vec![]))?;
    let list_resp: IdDeviceListResp = serde_json::from_slice(&list_bytes)?;
    assert_eq!(list_resp.devices.len(), 3);

    // CMD_ID_RECOVERY_EXPORT never exposes raw SRX-RK1- seed.
    let (rec_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_RECOVERY_EXPORT, vec![]),
    )?;
    let rec_resp: IdRecoveryExportResp = serde_json::from_slice(&rec_bytes)?;
    assert_eq!(rec_resp.key_prefix, "SRX-RK1-");
    assert_eq!(rec_resp.pk_rec_x25519_hex.len(), 64);

    // CMD_ID_VAULT_SYNC blocks under default AirgapLocal.
    let sync_req = serde_json::to_vec(&IdVaultSyncReq {
        vault_id: None,
        actor_surface: Some(SurfaceKind::DesktopGui),
        write_intent: false,
    })?;
    let (sync_bytes, _) =
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_VAULT_SYNC, sync_req))?;
    let sync_resp: IdVaultSyncResp = serde_json::from_slice(&sync_bytes)?;
    assert!(!sync_resp.ok);
    assert_eq!(
        sync_resp.failure_code,
        Some(IdentityFailureCode::AirgapBlocked)
    );

    // CMD_ID_DEVICE_REVOKE rotates epochs and triggers should_drop_revoked_identity_peer.
    assert!(!should_drop_revoked_identity_peer(&rt, &[0x11u8; 32]));
    let rev_req = serde_json::to_vec(&IdDeviceRevokeReq {
        node_id_hex: laptop_hex,
        reason: Some("lost".to_owned()),
    })?;
    let (rev_bytes, _) =
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_REVOKE, rev_req))?;
    let rev_resp: IdDeviceRevokeResp = serde_json::from_slice(&rev_bytes)?;
    assert_eq!(rev_resp.rotated_vaults.len(), 2);
    assert!(should_drop_revoked_identity_peer(&rt, &[0x11u8; 32]));

    // Verify IdentityEvent rows logged in srx-audit.db without raw recovery kit.
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    let events = audit.recent_events(50, Some(AuditCategory::IdentityEvent))?;
    assert!(!events.is_empty());
    for ev in &events {
        assert!(!ev.payload_jcs.contains("SRX-RK1-"));
    }

    // CMD_ID_UNLINK removes srx-identity.db and .identity-admin.seed cleanly.
    assert!(state_dir.join(".identity-admin.seed").exists());
    let (unlink_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_UNLINK, vec![]))?;
    let unlink_resp: IdUnlinkResp = serde_json::from_slice(&unlink_bytes)?;
    assert!(unlink_resp.unlinked);
    assert!(!state_dir.join("srx-identity.db").exists());
    assert!(!state_dir.join(".identity-admin.seed").exists());

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_rpcs_reject_bad_labels_reasons_and_unsafe_files()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("hardening");
    let workspace = temp_dir("hardening-ws");
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    // Init cleanly first.
    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;

    // BiDi / control / oversized device_label rejected.
    let bidi_add = serde_json::to_vec(&IdDeviceAddReq {
        node_id_hex: "aa".repeat(32),
        device_label: "Bad\u{202E}Label".to_owned(),
        surface_kind: SurfaceKind::DesktopGui,
        vault_mask: None,
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, bidi_add))
            .is_err()
    );

    let big_add = serde_json::to_vec(&IdDeviceAddReq {
        node_id_hex: "aa".repeat(32),
        device_label: "x".repeat(129),
        surface_kind: SurfaceKind::DesktopGui,
        vault_mask: None,
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, big_add))
            .is_err()
    );

    // Control / oversized reason rejected.
    let bad_rev = serde_json::to_vec(&IdDeviceRevokeReq {
        node_id_hex: "aa".repeat(32),
        reason: Some("lost\nkey".to_owned()),
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_REVOKE, bad_rev))
            .is_err()
    );

    let big_rev = serde_json::to_vec(&IdDeviceRevokeReq {
        node_id_hex: "aa".repeat(32),
        reason: Some("r".repeat(257)),
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_REVOKE, big_rev))
            .is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // World-readable admin seed rejected fail-closed.
        let seed_path = state_dir.join(".identity-admin.seed");
        fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o644))?;
        let add_req = serde_json::to_vec(&IdDeviceAddReq {
            node_id_hex: "bb".repeat(32),
            device_label: "Laptop".to_owned(),
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: None,
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, add_req))
                .is_err()
        );

        // Symlinked admin seed rejected fail-closed.
        let real_seed = state_dir.join("real.seed");
        fs::write(&real_seed, [0x42u8; 32])?;
        fs::set_permissions(&real_seed, fs::Permissions::from_mode(0o600))?;
        fs::remove_file(&seed_path)?;
        symlink(&real_seed, &seed_path)?;
        let add_req2 = serde_json::to_vec(&IdDeviceAddReq {
            node_id_hex: "cc".repeat(32),
            device_label: "Tablet".to_owned(),
            surface_kind: SurfaceKind::Tablet,
            vault_mask: None,
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, add_req2))
                .is_err()
        );

        // Symlinked srx-identity.db rejected by status, validate_identity_ctx_tlv, and identity_is_active returns false.
        let db_path = state_dir.join("srx-identity.db");
        let real_db = state_dir.join("real-identity.db");
        fs::rename(&db_path, &real_db)?;
        symlink(&real_db, &db_path)?;
        assert!(!srxd::identity::identity_is_active(&state_dir));
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_STATUS, vec![]))
                .is_err()
        );
        let ctx = srx_proto::IdentityCtxTlv {
            srx_id: [0x11; 32],
            vault_epoch: 1,
        };
        let ext_bytes = srx_proto::encode_ext_tlv(&[ctx.to_tlv_entry()])?;
        assert!(srxd::identity::validate_identity_ctx_tlv(&state_dir, &ext_bytes).is_err());
    }

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn live_uds_identity_rpc_roundtrip_and_identity_ctx_guard()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_proto::{
        CMD_SHUTDOWN, FrameFlags, IdentityCtxTlv, KIND_CLIENT_HELLO, KIND_READY, KIND_SERVER_HELLO,
        LocalRpcClient, Ready, ServerHello, StreamSeqTracker, encode_ext_tlv, read_wire_frame,
        write_wire_frame,
    };
    use srxd::server::serve_daemon;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Notify;

    let short_id = &uuid::Uuid::now_v7().simple().to_string()[..8];
    let state_dir = std::env::temp_dir().join(format!("si-{short_id}"));
    let workspace = std::env::temp_dir().join(format!("sw-{short_id}"));
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::create_dir_all(&workspace);
    let rt = Arc::new(DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?);
    let client_sock = rt.client_sock.clone();
    let admin_sock = rt.admin_sock.clone();
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    for _ in 0..80 {
        if server_task.is_finished() {
            let res = server_task.await?;
            res?;
            return Err("serve_daemon exited before creating sockets".into());
        }
        if client_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let rt_check = Arc::clone(&rt);
    let client_sock_t = client_sock.clone();
    let join_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut client = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
            .map_err(|e| format!("connect: {e}"))?;

        let init_bytes = client
            .call_raw(
                CMD_ID_INIT,
                serde_json::to_vec(&IdInitReq {
                    device_label: "LiveHost".to_owned(),
                    export_recovery_kit: true,
                    source_trust_rank: 4,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("init: {e}"))?;
        let init: IdInitResp = serde_json::from_slice(&init_bytes).map_err(|e| e.to_string())?;
        assert!(init.srx_id.starts_with("srx:id:"));
        assert!(
            init.recovery_kit
                .as_deref()
                .is_some_and(|k| k.starts_with("SRX-RK1-"))
        );

        let status_bytes = client
            .call_raw(CMD_ID_STATUS, Vec::new())
            .map_err(|e| format!("status: {e}"))?;
        let status: IdStatusResp =
            serde_json::from_slice(&status_bytes).map_err(|e| e.to_string())?;
        assert!(status.active);
        assert_eq!(status.device_count, 1);

        let laptop_hex = "33".repeat(32);
        let _ = client
            .call_raw(
                CMD_ID_DEVICE_ADD,
                serde_json::to_vec(&IdDeviceAddReq {
                    node_id_hex: laptop_hex.clone(),
                    device_label: "Laptop".to_owned(),
                    surface_kind: SurfaceKind::DesktopGui,
                    vault_mask: None,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("add: {e}"))?;

        let tv_bytes = client
            .call_raw(
                CMD_ID_LINK_TV,
                serde_json::to_vec(&IdLinkTvReq {
                    pairing_code: "WXYZ-6789".to_owned(),
                    device_label: "Studio TV".to_owned(),
                    tv_node_id_hex: None,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("link_tv: {e}"))?;
        let tv: IdLinkTvResp = serde_json::from_slice(&tv_bytes).map_err(|e| e.to_string())?;
        assert_eq!(tv.vault_mask, VAULT_MASK_DISPLAY);
        assert!(tv.read_only);

        let list_bytes = client
            .call_raw(CMD_ID_DEVICE_LIST, Vec::new())
            .map_err(|e| format!("list: {e}"))?;
        let list: IdDeviceListResp =
            serde_json::from_slice(&list_bytes).map_err(|e| e.to_string())?;
        assert_eq!(list.devices.len(), 3);

        let rev_bytes = client
            .call_raw(
                CMD_ID_DEVICE_REVOKE,
                serde_json::to_vec(&IdDeviceRevokeReq {
                    node_id_hex: laptop_hex,
                    reason: Some("rotated".to_owned()),
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("revoke: {e}"))?;
        let rev: IdDeviceRevokeResp =
            serde_json::from_slice(&rev_bytes).map_err(|e| e.to_string())?;
        assert_eq!(rev.rotated_vaults.len(), 2);
        assert!(should_drop_revoked_identity_peer(&rt_check, &[0x33u8; 32]));

        let rec_bytes = client
            .call_raw(CMD_ID_RECOVERY_EXPORT, Vec::new())
            .map_err(|e| format!("recovery_export: {e}"))?;
        let rec: IdRecoveryExportResp =
            serde_json::from_slice(&rec_bytes).map_err(|e| e.to_string())?;
        assert_eq!(rec.key_prefix, "SRX-RK1-");

        let sync_bytes = client
            .call_raw(
                CMD_ID_VAULT_SYNC,
                serde_json::to_vec(&IdVaultSyncReq {
                    vault_id: None,
                    actor_surface: Some(SurfaceKind::DesktopGui),
                    write_intent: false,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("vault_sync: {e}"))?;
        let sync: IdVaultSyncResp =
            serde_json::from_slice(&sync_bytes).map_err(|e| e.to_string())?;
        assert_eq!(sync.failure_code, Some(IdentityFailureCode::AirgapBlocked));

        // Send a raw frame carrying a mismatched EXT_TAG_IDENTITY_CTX over the live UDS socket.
        let mut raw_stream =
            UnixStream::connect(&client_sock_t).map_err(|e| format!("raw connect: {e}"))?;
        let mut recv_seq = StreamSeqTracker::new();
        let hello = ClientHello {
            min_ver: DAEMON_PROTO_VERSION,
            max_ver: DAEMON_PROTO_VERSION,
            plane: SocketPlane::Client,
            client_nonce: [0x22; 32],
            client_caps: CapFlags::IDENTITY_V1.bits(),
            auth: HandshakeAuth::OsPeerCredOnly,
        };
        let hello_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: KIND_CLIENT_HELLO,
            body_bytes: postcard::to_allocvec(&hello).map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        write_wire_frame(
            &mut raw_stream,
            SocketPlane::Client,
            FrameFlags::empty(),
            0,
            &hello_env,
            true,
        )
        .map_err(|e| e.to_string())?;
        let (_, sh_env) =
            read_wire_frame(&mut raw_stream, true, &mut recv_seq).map_err(|e| e.to_string())?;
        assert_eq!(sh_env.kind, KIND_SERVER_HELLO);
        let sh: ServerHello =
            postcard::from_bytes(&sh_env.body_bytes).map_err(|e| e.to_string())?;
        let ready = Ready {
            negotiated: sh.negotiated,
            reconnect_mac: None,
        };
        let ready_env = RpcEnvelope {
            proto_version: sh.negotiated,
            kind: KIND_READY,
            body_bytes: postcard::to_allocvec(&ready).map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        write_wire_frame(
            &mut raw_stream,
            SocketPlane::Client,
            FrameFlags::empty(),
            1,
            &ready_env,
            true,
        )
        .map_err(|e| e.to_string())?;

        let bad_ctx = IdentityCtxTlv {
            srx_id: [0xFF; 32],
            vault_epoch: 1,
        };
        let ext_bytes = encode_ext_tlv(&[bad_ctx.to_tlv_entry()]).map_err(|e| e.to_string())?;
        let bad_env = RpcEnvelope {
            proto_version: sh.negotiated,
            kind: CMD_ID_STATUS,
            body_bytes: Vec::new(),
            ext_bytes,
        };
        write_wire_frame(
            &mut raw_stream,
            SocketPlane::Client,
            FrameFlags::empty(),
            2,
            &bad_env,
            false,
        )
        .map_err(|e| e.to_string())?;
        let (resp_hdr, resp_env) =
            read_wire_frame(&mut raw_stream, false, &mut recv_seq).map_err(|e| e.to_string())?;
        assert!(resp_hdr.flags.contains(FrameFlags::ERROR));
        let err_text = String::from_utf8_lossy(&resp_env.body_bytes);
        assert!(err_text.contains("identity context SrxId mismatch"));

        // Unlink and confirm inactive.
        let unlink_bytes = client
            .call_raw(CMD_ID_UNLINK, Vec::new())
            .map_err(|e| format!("unlink: {e}"))?;
        let unlink: IdUnlinkResp =
            serde_json::from_slice(&unlink_bytes).map_err(|e| e.to_string())?;
        assert!(unlink.unlinked);
        let _ = client.call_raw(CMD_SHUTDOWN, Vec::new());
        Ok(())
    })
    .await;

    shutdown.notify_waiters();
    let _ = server_task.await;
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    join_res.map_err(|e| format!("spawn_blocking join: {e}"))??;
    Ok(())
}

fn signed_policy_receipt(
    approver_sk: &SigningKey,
    policy_digest: [u8; 32],
    expires_ns: i64,
) -> ApprovalReceipt {
    let mut receipt = ApprovalReceipt {
        receipt_id: [1u8; 16],
        host_node_id: approver_sk.verifying_key().to_bytes(),
        device_id: [2u8; 16],
        session_id: SessionId([3u8; 16]),
        request_id: [4u8; 16],
        challenge_nonce: [5u8; 32],
        card_display_digest: Sha256Digest([6u8; 32]),
        action_digest: ContentDigest(policy_digest),
        decision: ApprovalDecision::ApproveOnce,
        expires_ns,
        signature: HardwareSig::Ed25519([0u8; 64]),
    };
    let digest = canonical_approval_receipt_digest(&receipt);
    receipt.signature = HardwareSig::Ed25519(approver_sk.sign(&digest).to_bytes());
    receipt
}

#[test]
fn identity_v030_vault_rpcs_enforce_approval_rotation_and_purge()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("v030");
    let workspace = temp_dir("v030-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    // Initialize SrxId (defaults to AirgapLocal).
    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;

    // CMD_ID_RECOVERY_ROTATE rejects all-zero key.
    let zero_rotate = serde_json::to_vec(&IdRecoveryRotateReq {
        new_pk_rec_x25519_hex: "00".repeat(32),
        min_envelope_ver: 2,
        active_secret_providers: vec![],
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_RECOVERY_ROTATE, zero_rotate)
        )
        .is_err()
    );

    // CMD_ID_RECOVERY_ROTATE succeeds, returns sorted deduplicated checklist, updates export.
    let new_pk_hex = "ab".repeat(32);
    let rotate_req = serde_json::to_vec(&IdRecoveryRotateReq {
        new_pk_rec_x25519_hex: new_pk_hex.clone(),
        min_envelope_ver: 2,
        active_secret_providers: vec![
            "openai".to_owned(),
            "anthropic".to_owned(),
            "openai".to_owned(),
        ],
    })?;
    let (rot_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_RECOVERY_ROTATE, rotate_req),
    )?;
    let rot_resp: IdRecoveryRotateResp = serde_json::from_slice(&rot_bytes)?;
    assert_eq!(rot_resp.new_pk_rec_x25519_hex, new_pk_hex);
    assert_eq!(rot_resp.min_envelope_ver, 2);
    assert_eq!(rot_resp.entry_hash_hex.len(), 64);
    assert_eq!(
        rot_resp.rotation_checklist,
        vec![
            "Rotate BYOK static API key for provider `anthropic`".to_owned(),
            "Rotate BYOK static API key for provider `openai`".to_owned(),
        ]
    );
    let (exp_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_RECOVERY_EXPORT, vec![]),
    )?;
    let exp_resp: IdRecoveryExportResp = serde_json::from_slice(&exp_bytes)?;
    assert_eq!(exp_resp.pk_rec_x25519_hex, new_pk_hex);
    assert_eq!(exp_resp.min_envelope_ver, 2);

    // CMD_ID_RECOVERY_ROTATE rejects min_envelope_ver downgrade.
    let downgrade_req = serde_json::to_vec(&IdRecoveryRotateReq {
        new_pk_rec_x25519_hex: "cd".repeat(32),
        min_envelope_ver: 1,
        active_secret_providers: vec![],
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_RECOVERY_ROTATE, downgrade_req)
        )
        .is_err()
    );

    // CMD_ID_VAULT_PURGE_CHUNK rejects epoch 0 and all-zero chunk hash.
    let bad_epoch = serde_json::to_vec(&IdVaultPurgeChunkReq {
        vault_epoch: 0,
        chunk_hash_hex: "ef".repeat(32),
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_VAULT_PURGE_CHUNK, bad_epoch)
        )
        .is_err()
    );
    let zero_chunk = serde_json::to_vec(&IdVaultPurgeChunkReq {
        vault_epoch: 1,
        chunk_hash_hex: "00".repeat(32),
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_VAULT_PURGE_CHUNK, zero_chunk)
        )
        .is_err()
    );

    // CMD_ID_VAULT_PURGE_CHUNK persists tombstone and is idempotent.
    let chunk_hash = [0xEFu8; 32];
    let chunk_hex = "ef".repeat(32);
    let purge_req = serde_json::to_vec(&IdVaultPurgeChunkReq {
        vault_epoch: 1,
        chunk_hash_hex: chunk_hex.clone(),
    })?;
    let (purge_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_VAULT_PURGE_CHUNK, purge_req.clone()),
    )?;
    let purge_resp: IdVaultPurgeChunkResp = serde_json::from_slice(&purge_bytes)?;
    assert!(purge_resp.purged);
    assert_eq!(purge_resp.chunk_hash_hex, chunk_hex);
    assert_eq!(purge_resp.vault_epoch, 1);

    let store = IdentityStore::open(&state_dir.join("srx-identity.db"))?;
    assert!(store.is_chunk_purged(chunk_hash)?);
    drop(store);

    let (purge_bytes_2, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_VAULT_PURGE_CHUNK, purge_req),
    )?;
    let purge_resp_2: IdVaultPurgeChunkResp = serde_json::from_slice(&purge_bytes_2)?;
    assert!(purge_resp_2.purged);

    // CMD_ID_POLICY_APPLY: missing receipt fails closed with ApprovalReceiptRequired.
    let policy_digest = [0x55u8; 32];
    let policy_digest_hex = "55".repeat(32);
    let missing_receipt = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: policy_digest_hex.clone(),
        approval_receipt: None,
    })?;
    let (miss_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_POLICY_APPLY, missing_receipt),
    )?;
    let miss_resp: PolicyVaultApplyResp = serde_json::from_slice(&miss_bytes)?;
    assert!(!miss_resp.applied);
    assert_eq!(
        miss_resp.failure_code,
        Some(IdentityFailureCode::ApprovalReceiptRequired)
    );

    // Load host admin key to sign a real Ed25519 ApprovalReceipt.
    let seed_bytes = fs::read(state_dir.join(".identity-admin.seed"))?;
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&seed_bytes);
    let admin_sk = SigningKey::from_bytes(&seed_arr);
    let valid_receipt = signed_policy_receipt(&admin_sk, policy_digest, i64::MAX / 2);

    // Under default AirgapLocal, valid receipt is blocked by Cedar inv-16c.
    let airgap_apply = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: policy_digest_hex.clone(),
        approval_receipt: Some(valid_receipt.clone()),
    })?;
    let (airgap_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_POLICY_APPLY, airgap_apply),
    )?;
    let airgap_resp: PolicyVaultApplyResp = serde_json::from_slice(&airgap_bytes)?;
    assert!(!airgap_resp.applied);
    assert_eq!(
        airgap_resp.failure_code,
        Some(IdentityFailureCode::AirgapBlocked)
    );

    // Under LanVpnMesh: expired and wrong-key receipts fail closed; valid receipt succeeds.
    rt.axes.egress = EgressTier::LanVpnMesh;
    let expired_apply = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: policy_digest_hex.clone(),
        approval_receipt: Some(signed_policy_receipt(&admin_sk, policy_digest, 1)),
    })?;
    let (exp_apply_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_POLICY_APPLY, expired_apply),
    )?;
    let exp_apply_resp: PolicyVaultApplyResp = serde_json::from_slice(&exp_apply_bytes)?;
    assert!(!exp_apply_resp.applied);
    assert_eq!(
        exp_apply_resp.failure_code,
        Some(IdentityFailureCode::ApprovalReceiptRequired)
    );

    let wrong_sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let wrong_sig_apply = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: policy_digest_hex.clone(),
        approval_receipt: Some(signed_policy_receipt(
            &wrong_sk,
            policy_digest,
            i64::MAX / 2,
        )),
    })?;
    let (wrong_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_POLICY_APPLY, wrong_sig_apply),
    )?;
    let wrong_resp: PolicyVaultApplyResp = serde_json::from_slice(&wrong_bytes)?;
    assert!(!wrong_resp.applied);
    assert_eq!(
        wrong_resp.failure_code,
        Some(IdentityFailureCode::ApprovalReceiptRequired)
    );

    let ok_apply = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex,
        approval_receipt: Some(valid_receipt),
    })?;
    let (ok_bytes, _) =
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_POLICY_APPLY, ok_apply))?;
    let ok_resp: PolicyVaultApplyResp = serde_json::from_slice(&ok_bytes)?;
    assert!(ok_resp.applied);
    assert_eq!(ok_resp.vault_epoch, 1);
    assert_eq!(ok_resp.failure_code, None);

    // Confirm audit log recorded IdentityEvent rows with zero raw secret/key leaks.
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    let events = audit.recent_events(50, Some(AuditCategory::IdentityEvent))?;
    assert!(events.len() >= 5);
    for ev in &events {
        assert!(!ev.payload_jcs.contains("SRX-RK1-"));
        assert!(!ev.payload_jcs.contains(&new_pk_hex));
    }

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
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
fn identity_v040_federation_and_profile_rpcs() -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("v040");
    let workspace = temp_dir("v040-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;

    let sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let header = b64url_nopad(
        serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "k1" })
            .to_string()
            .as_bytes(),
    );
    let payload = b64url_nopad(
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "alice",
            "aud": "sharbh-cli",
            "iat": now_secs - 5,
            "exp": now_secs + 600,
        })
        .to_string()
        .as_bytes(),
    );
    let sig_input = format!("{header}.{payload}");
    let sig = b64url_nopad(&sk.sign(sig_input.as_bytes()).to_bytes());
    let jwt = format!("{sig_input}.{sig}");
    let jwks_json = serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "kid": "k1",
            "x": b64url_nopad(&sk.verifying_key().to_bytes()),
        }]
    })
    .to_string();

    let bind_req = IdFederationBindReq {
        jwt: jwt.clone(),
        jwks_json,
        expected_issuer: "https://idp.example.com".to_owned(),
        expected_audience: "sharbh-cli".to_owned(),
        expected_did_web: Some("did:web:idp.example.com".to_owned()),
        actor_surface: Some(SurfaceKind::DesktopGui),
        source_trust_rank: 4,
    };

    // Denied under default AirgapLocal.
    let (air_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_BIND, serde_json::to_vec(&bind_req)?),
    )?;
    let air_resp: IdFederationBindResp = serde_json::from_slice(&air_bytes)?;
    assert!(!air_resp.bound);
    assert_eq!(
        air_resp.failure_code,
        Some(IdentityFailureCode::AirgapBlocked)
    );

    // Switch to LanVpnMesh: untrusted rank and TvKiosk denied by inv-16g.
    rt.axes.egress = EgressTier::LanVpnMesh;
    let mut bad_rank = bind_req.clone();
    bad_rank.source_trust_rank = 2;
    let (rank_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_BIND, serde_json::to_vec(&bad_rank)?),
    )?;
    let rank_resp: IdFederationBindResp = serde_json::from_slice(&rank_bytes)?;
    assert!(!rank_resp.bound);
    assert_eq!(
        rank_resp.failure_code,
        Some(IdentityFailureCode::FederationTokenInvalid)
    );

    let mut tv_bind = bind_req.clone();
    tv_bind.actor_surface = Some(SurfaceKind::TvKiosk);
    let (tv_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_BIND, serde_json::to_vec(&tv_bind)?),
    )?;
    let tv_resp: IdFederationBindResp = serde_json::from_slice(&tv_bytes)?;
    assert!(!tv_resp.bound);
    assert_eq!(
        tv_resp.failure_code,
        Some(IdentityFailureCode::TvWriteRejected)
    );

    // Valid bind, list, revoke.
    let (ok_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_BIND, serde_json::to_vec(&bind_req)?),
    )?;
    let ok_resp: IdFederationBindResp = serde_json::from_slice(&ok_bytes)?;
    assert!(ok_resp.bound);
    let rec = ok_resp.record.ok_or("missing federation record")?;
    assert_eq!(rec.subject, "alice");
    assert!(!rec.revoked);

    let (list_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_LIST, vec![]),
    )?;
    let list_resp: IdFederationListResp = serde_json::from_slice(&list_bytes)?;
    assert_eq!(list_resp.bindings.len(), 1);

    let (rev_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_FEDERATION_REVOKE,
            serde_json::to_vec(&IdFederationRevokeReq {
                attestation_id_hex: rec.attestation_id_hex.clone(),
            })?,
        ),
    )?;
    let rev_resp: IdFederationRevokeResp = serde_json::from_slice(&rev_bytes)?;
    assert!(rev_resp.revoked);

    // Audit log never stores raw JWT.
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    for ev in audit.recent_events(50, Some(AuditCategory::IdentityEvent))? {
        assert!(!ev.payload_jcs.contains(&jwt));
    }

    // Profile list returns default + valid non-symlink subdirectories only.
    fs::create_dir_all(state_dir.join("profiles").join("work"))?;
    fs::create_dir_all(state_dir.join("profiles").join("BAD_UPPER"))?;
    let (prof_bytes, _) =
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_PROFILE_LIST, vec![]))?;
    let prof_resp: IdProfileListResp = serde_json::from_slice(&prof_bytes)?;
    let slugs: Vec<&str> = prof_resp.profiles.iter().map(|p| p.slug.as_str()).collect();
    assert_eq!(slugs, vec!["default", "work"]);
    assert!(prof_resp.profiles[0].active);
    assert!(prof_resp.profiles[0].is_default);
    assert!(!prof_resp.profiles[1].active);

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_v040_es256_p256_federation_rpc_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    let state_dir = temp_dir("v040-es256");
    let workspace = temp_dir("v040-es256-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;
    rt.axes.egress = EgressTier::LanVpnMesh;

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "generate p256 keypair")?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| "load p256 keypair")?;
    let pub_bytes = kp.public_key().as_ref();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let header = b64url_nopad(
        serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": "p256-k1" })
            .to_string()
            .as_bytes(),
    );
    let payload = b64url_nopad(
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "bob-es256",
            "aud": "sharbh-cli",
            "iat": now_secs - 5,
            "exp": now_secs + 600,
        })
        .to_string()
        .as_bytes(),
    );
    let sig_input = format!("{header}.{payload}");
    let sig = kp
        .sign(&rng, sig_input.as_bytes())
        .map_err(|_| "sign es256")?;
    let jwt = format!("{sig_input}.{}", b64url_nopad(sig.as_ref()));
    let jwks_json = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": "p256-k1",
            "x": b64url_nopad(&pub_bytes[1..33]),
            "y": b64url_nopad(&pub_bytes[33..65]),
        }]
    })
    .to_string();

    let bind_req = IdFederationBindReq {
        jwt,
        jwks_json,
        expected_issuer: "https://idp.example.com".to_owned(),
        expected_audience: "sharbh-cli".to_owned(),
        expected_did_web: None,
        actor_surface: Some(SurfaceKind::DesktopGui),
        source_trust_rank: 4,
    };
    let (ok_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_BIND, serde_json::to_vec(&bind_req)?),
    )?;
    let ok_resp: IdFederationBindResp = serde_json::from_slice(&ok_bytes)?;
    assert!(ok_resp.bound);
    let rec = ok_resp.record.ok_or("missing ES256 federation record")?;
    assert_eq!(rec.subject, "bob-es256");

    let (list_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_LIST, vec![]),
    )?;
    let list_resp: IdFederationListResp = serde_json::from_slice(&list_bytes)?;
    assert_eq!(list_resp.bindings.len(), 1);

    let (rev_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_FEDERATION_REVOKE,
            serde_json::to_vec(&IdFederationRevokeReq {
                attestation_id_hex: rec.attestation_id_hex,
            })?,
        ),
    )?;
    let rev_resp: IdFederationRevokeResp = serde_json::from_slice(&rev_bytes)?;
    assert!(rev_resp.revoked);

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}
