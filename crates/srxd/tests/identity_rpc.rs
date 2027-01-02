#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use srx_kernel::collab::canonical_approval_receipt_digest;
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

    // CMD_ID_UNLINK removes srx-identity.db and .identity-admin.seed cleanly.
    assert!(state_dir.join(".identity-admin.seed").exists());
    let (unlink_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_UNLINK, vec![]))?;
    let unlink_resp: IdUnlinkResp = serde_json::from_slice(&unlink_bytes)?;
    assert!(unlink_resp.unlinked);
    assert!(!state_dir.join("srx-identity.db").exists());
    assert!(!state_dir.join(".identity-admin.seed").exists());

    // Release daemon custody lock before opening srx-audit.db directly.
    drop(rt);
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    let events = audit.recent_events(50, Some(AuditCategory::IdentityEvent))?;
    assert!(!events.is_empty());
    for ev in &events {
        assert!(!ev.payload_jcs.contains("SRX-RK1-"));
    }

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
    let now_ns_valid = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos() as i64
        + 60_000_000_000;
    let valid_receipt = signed_policy_receipt(&admin_sk, policy_digest, now_ns_valid);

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

    let excessive_ttl_apply = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: policy_digest_hex.clone(),
        approval_receipt: Some(signed_policy_receipt(
            &admin_sk,
            policy_digest,
            i64::MAX / 2,
        )),
    })?;
    let (ttl_apply_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_POLICY_APPLY, excessive_ttl_apply),
    )?;
    let ttl_apply_resp: PolicyVaultApplyResp = serde_json::from_slice(&ttl_apply_bytes)?;
    assert!(!ttl_apply_resp.applied);
    assert_eq!(
        ttl_apply_resp.failure_code,
        Some(IdentityFailureCode::ApprovalReceiptRequired)
    );

    let wrong_sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let wrong_sig_apply = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: policy_digest_hex.clone(),
        approval_receipt: Some(signed_policy_receipt(
            &wrong_sk,
            policy_digest,
            now_ns_valid,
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
    drop(rt);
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

    // Audit log never stores raw JWT.
    drop(rt);
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    for ev in audit.recent_events(50, Some(AuditCategory::IdentityEvent))? {
        assert!(!ev.payload_jcs.contains(&jwt));
    }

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

// Throwaway test-only 2048-bit RSA PKCS#1 DER key for RS256 RPC integration tests.
const TEST_RSA_2048_PKCS1_DER_HEX: &str = concat!(
    "308204a20201000282010100991fd06227b27ca3fe71a651667f8821bc27681ecc76b9823e042d11d8f2d2e7d700b636",
    "c15ced44596518abd02b881768abecb084592802c3dee241723940abeca2d04413919129c0d180688328143419b9c3ef",
    "42ae9800b9e2c80f4cb6729148f4d191b0e0d16285422019cbb363e5cab48b63680952c07bc8f136cc58831a0fb279c7",
    "f5f1848e5ad80d718b8184248bac729c511fd1bc29efbfbfae9eb0a484b0638e9e80480355830f0b5baf7fd71f57b5a2",
    "181b8f4394587a5a93e157ee7359621140f88d018fdfafb1d40dac169ff1b7d6b60b7a16b0244fa2501915d66f7fb8e7",
    "51ffd2320b68dde817dcd00103950ea21afc5fac9a3923f342ed7421020301000102820100010e8e27f9f17fc3660084",
    "cf05051651c7f45701f7694e5dcec31a9ddd4077ccda82b51495ab12dc28e8760e2186b0b970a32c795f6b24c7e2c589",
    "6192ec959204dfc4238ed05a0f240c8e1fffdfbe9bf41d8073b34dc9db74c252f280160b9e6316dad21af017a1e01cea",
    "6478851ec8643e1b6ed935f9ede82ccfe00ff30071f7dce8e2e266db2bc03760fada6601169edb7c61fa839cc24d37be",
    "67f79917cf7a6fc66efe8f56f0764968a6c93f5c06d4266b22f4a193566ed1db4819b8a9db19905e3f28c4bf9861be94",
    "55e3207ac69720ccbc69a5c1084cf1c906fd57b7f573156ce3651160cdcee97d447edd6bd8d8f23a202bba9d3e229b50",
    "be012f252d02818100d4f4ee02e1e7e3f3cebb0f62fa5c3dd838080c596e7f0c96f5ab4d642c872dcd3e8156640edc77",
    "eb10db1146f02b87cf25ad3e353ee85d3202ff065405fc3da2a073244f683e80755f69b3ee5cbd1af092b973555d445f",
    "a49c7242895db2f9b320b29c56534d87967ef8098bd1caf603cf44fa49f4594b7cc1733cdf4ceb541b02818100b812f5",
    "57afa21c649000651e3316d9a89ba59589e06835710e2253347479913b7f33a70c31200a4fcadc485ce852027d376755",
    "41970f5e95e9797772157af14dd99d571d85c5ba6918b674fdafb3da4e49eef5875af27c5326b3633ffa1c2d35c588a5",
    "a10e1b10c658345c0266909981c1317a2df9abc5d987962a3ed396c4730281802dc21b4a5f443684f2ccdaf787983e69",
    "b1507966d60952a9354c83aa9caec736acd199c09238e9438731ab3ab4ec85980b1e78997454f58183874cd2cd1e7017",
    "fba6020d55f6e81f504b24307998e0ab04bbf87e453625def706ce293a0af5007a6c268f9e02b0b9b3ba944288e7b589",
    "080668496fc9a820bc688891eab33e3502818020fcfccd0f23cd54d45dcdc160c48a9365f981d828c8643373a6012558",
    "6e64f1b5b52b0dcb4c03ad131cf136fd479d3c958e46402ff3482f339d5a23aee7ce90f61bf57dcbf88894c72203cb67",
    "0ea363fe69fdc4992ef5caed179f04db2ceb8944725dc48443a378f85bc1d5884e07c4b23bccbaaa90f72f29d66691c5",
    "d7b2330281801cd55b308cae52deb50902d07997620f239a07c6d79eb80869f33417e21017c2dddf88dc96a58aa24289",
    "df07fd38afb45d46afde4a69a31dc66eb46d73ff6e86f3701ba3d139819b30af2ae1ca8bc8df3d631a364ac59e30feaf",
    "de1f7de5c6638c0a2ada2c1c7274c9d182de54e5422e636bb235e2e6a6eee2ef9a4ceb5bf38b"
);

#[test]
fn identity_v040_rs256_rsa_federation_rpc_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    use ring::rand::SystemRandom;
    use ring::rsa::{KeyPair as RsaKeyPair, PublicKeyComponents};
    use ring::signature::RSA_PKCS1_SHA256;

    let state_dir = temp_dir("v040-rs256");
    let workspace = temp_dir("v040-rs256-ws");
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

    let mut der = Vec::with_capacity(TEST_RSA_2048_PKCS1_DER_HEX.len() / 2);
    for pair in TEST_RSA_2048_PKCS1_DER_HEX.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair)?;
        der.push(u8::from_str_radix(s, 16)?);
    }
    let rng = SystemRandom::new();
    let kp = RsaKeyPair::from_der(&der).map_err(|_| "load rsa keypair")?;
    let comps = PublicKeyComponents::<Vec<u8>>::from(kp.public());
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let header = b64url_nopad(
        serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": "rsa-k1" })
            .to_string()
            .as_bytes(),
    );
    let payload = b64url_nopad(
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "carol-rs256",
            "aud": "sharbh-cli",
            "iat": now_secs - 5,
            "exp": now_secs + 600,
        })
        .to_string()
        .as_bytes(),
    );
    let sig_input = format!("{header}.{payload}");
    let mut sig = vec![0u8; kp.public().modulus_len()];
    kp.sign(&RSA_PKCS1_SHA256, &rng, sig_input.as_bytes(), &mut sig)
        .map_err(|_| "sign rs256")?;
    let jwt = format!("{sig_input}.{}", b64url_nopad(&sig));
    let jwks_json = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "rsa-k1",
            "n": b64url_nopad(&comps.n),
            "e": b64url_nopad(&comps.e),
        }]
    })
    .to_string();

    let bind_req = IdFederationBindReq {
        jwt: jwt.clone(),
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
    let rec = ok_resp.record.ok_or("missing RS256 federation record")?;
    assert_eq!(rec.subject, "carol-rs256");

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

    // Audit log never stores raw JWT.
    drop(rt);
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    for ev in audit.recent_events(50, Some(AuditCategory::IdentityEvent))? {
        assert!(!ev.payload_jcs.contains(&jwt));
    }

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_v040_es384_and_ps256_federation_rpc_roundtrip() -> Result<(), Box<dyn std::error::Error>>
{
    use ring::rand::SystemRandom;
    use ring::rsa::{KeyPair as RsaKeyPair, PublicKeyComponents};
    use ring::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PSS_SHA256};

    let state_dir = temp_dir("v040-es384-ps256");
    let workspace = temp_dir("v040-es384-ps256-ws");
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
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;

    let p384_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
        .map_err(|_| "generate p384 keypair")?;
    let p384_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, p384_pkcs8.as_ref(), &rng)
            .map_err(|_| "load p384 keypair")?;
    let p384_pub = p384_kp.public_key().as_ref();
    let es384_hdr = b64url_nopad(
        serde_json::json!({ "alg": "ES384", "typ": "JWT", "kid": "p384-k1" })
            .to_string()
            .as_bytes(),
    );
    let es384_pay = b64url_nopad(
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "dana-es384",
            "aud": "sharbh-cli",
            "iat": now_secs - 5,
            "exp": now_secs + 600,
        })
        .to_string()
        .as_bytes(),
    );
    let es384_si = format!("{es384_hdr}.{es384_pay}");
    let es384_sig = p384_kp
        .sign(&rng, es384_si.as_bytes())
        .map_err(|_| "sign es384")?;
    let es384_jwt = format!("{es384_si}.{}", b64url_nopad(es384_sig.as_ref()));
    let es384_jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-384",
            "use": "sig",
            "alg": "ES384",
            "kid": "p384-k1",
            "x": b64url_nopad(&p384_pub[1..49]),
            "y": b64url_nopad(&p384_pub[49..97]),
        }]
    })
    .to_string();

    let (es_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_FEDERATION_BIND,
            serde_json::to_vec(&IdFederationBindReq {
                jwt: es384_jwt.clone(),
                jwks_json: es384_jwks,
                expected_issuer: "https://idp.example.com".to_owned(),
                expected_audience: "sharbh-cli".to_owned(),
                expected_did_web: None,
                actor_surface: Some(SurfaceKind::DesktopGui),
                source_trust_rank: 4,
            })?,
        ),
    )?;
    let es_resp: IdFederationBindResp = serde_json::from_slice(&es_bytes)?;
    assert!(es_resp.bound);
    let es_rec = es_resp.record.ok_or("missing ES384 federation record")?;
    assert_eq!(es_rec.subject, "dana-es384");

    let mut der = Vec::with_capacity(TEST_RSA_2048_PKCS1_DER_HEX.len() / 2);
    for pair in TEST_RSA_2048_PKCS1_DER_HEX.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair)?;
        der.push(u8::from_str_radix(s, 16)?);
    }
    let rsa_kp = RsaKeyPair::from_der(&der).map_err(|_| "load rsa keypair")?;
    let comps = PublicKeyComponents::<Vec<u8>>::from(rsa_kp.public());
    let ps_hdr = b64url_nopad(
        serde_json::json!({ "alg": "PS256", "typ": "JWT", "kid": "ps-k1" })
            .to_string()
            .as_bytes(),
    );
    let ps_pay = b64url_nopad(
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "erin-ps256",
            "aud": "sharbh-cli",
            "iat": now_secs - 5,
            "exp": now_secs + 600,
        })
        .to_string()
        .as_bytes(),
    );
    let ps_si = format!("{ps_hdr}.{ps_pay}");
    let mut ps_sig = vec![0u8; rsa_kp.public().modulus_len()];
    rsa_kp
        .sign(&RSA_PSS_SHA256, &rng, ps_si.as_bytes(), &mut ps_sig)
        .map_err(|_| "sign ps256")?;
    let ps_jwt = format!("{ps_si}.{}", b64url_nopad(&ps_sig));
    let ps_jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "PS256",
            "kid": "ps-k1",
            "n": b64url_nopad(&comps.n),
            "e": b64url_nopad(&comps.e),
        }]
    })
    .to_string();

    let (ps_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_FEDERATION_BIND,
            serde_json::to_vec(&IdFederationBindReq {
                jwt: ps_jwt.clone(),
                jwks_json: ps_jwks,
                expected_issuer: "https://idp.example.com".to_owned(),
                expected_audience: "sharbh-cli".to_owned(),
                expected_did_web: None,
                actor_surface: Some(SurfaceKind::DesktopGui),
                source_trust_rank: 4,
            })?,
        ),
    )?;
    let ps_resp: IdFederationBindResp = serde_json::from_slice(&ps_bytes)?;
    assert!(ps_resp.bound);
    let ps_rec = ps_resp.record.ok_or("missing PS256 federation record")?;
    assert_eq!(ps_rec.subject, "erin-ps256");

    let (list_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_FEDERATION_LIST, vec![]),
    )?;
    let list_resp: IdFederationListResp = serde_json::from_slice(&list_bytes)?;
    assert_eq!(list_resp.bindings.len(), 2);

    for att_hex in [es_rec.attestation_id_hex, ps_rec.attestation_id_hex] {
        let (rev_bytes, _) = rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(
                CMD_ID_FEDERATION_REVOKE,
                serde_json::to_vec(&IdFederationRevokeReq {
                    attestation_id_hex: att_hex,
                })?,
            ),
        )?;
        let rev_resp: IdFederationRevokeResp = serde_json::from_slice(&rev_bytes)?;
        assert!(rev_resp.revoked);
    }

    // Audit log never stores raw JWTs.
    drop(rt);
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    for ev in audit.recent_events(50, Some(AuditCategory::IdentityEvent))? {
        assert!(!ev.payload_jcs.contains(&es384_jwt));
        assert!(!ev.payload_jcs.contains(&ps_jwt));
    }

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_device_revoke_rotates_all_active_vaults_and_preserves_min_envelope_ver()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("revoke-5v");
    let workspace = temp_dir("revoke-5v-ws");
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;

    let dev_hex = "44".repeat(32);
    let add_req = serde_json::to_vec(&IdDeviceAddReq {
        node_id_hex: dev_hex.clone(),
        device_label: "Tablet".to_owned(),
        surface_kind: SurfaceKind::Tablet,
        vault_mask: None,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, add_req))?;

    let rot_req = serde_json::to_vec(&IdRecoveryRotateReq {
        new_pk_rec_x25519_hex: "55".repeat(32),
        min_envelope_ver: 2,
        active_secret_providers: vec!["openai".to_owned()],
    })?;
    let (rot_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_RECOVERY_ROTATE, rot_req),
    )?;
    let rot_resp: IdRecoveryRotateResp = serde_json::from_slice(&rot_bytes)?;
    assert_eq!(rot_resp.min_envelope_ver, 2);

    let store = IdentityStore::open(&state_dir.join("srx-identity.db"))?;
    for v in [
        srx_proto::VaultId::SecurityPolicy,
        srx_proto::VaultId::Secrets,
        srx_proto::VaultId::HistoryMemory,
    ] {
        store.rotate_vault_epoch(v, 1, 2, [0x66; 32], 10, &[])?;
    }
    drop(store);

    let rev_req = serde_json::to_vec(&IdDeviceRevokeReq {
        node_id_hex: dev_hex,
        reason: Some("lost".to_owned()),
    })?;
    let (rev_bytes, _) =
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_REVOKE, rev_req))?;
    let rev_resp: IdDeviceRevokeResp = serde_json::from_slice(&rev_bytes)?;
    assert_eq!(rev_resp.rotated_vaults.len(), 5);
    for summary in &rev_resp.rotated_vaults {
        assert_eq!(summary.current_epoch, 2);
        assert_eq!(summary.envelope_ver, 2);
    }

    let (st_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_STATUS, vec![]))?;
    let status: IdStatusResp = serde_json::from_slice(&st_bytes)?;
    assert_eq!(status.vault_epochs.len(), 5);
    assert!(status.vault_epochs.iter().all(|v| v.envelope_ver == 2));

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_vault_sync_scopes_kiosk_to_vault0_and_rejects_zero_node_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("sync-scope");
    let workspace = temp_dir("sync-scope-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    rt.axes.egress = EgressTier::LanVpnMesh;

    let init_req = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, init_req))?;

    let store = IdentityStore::open(&state_dir.join("srx-identity.db"))?;
    for v in [
        srx_proto::VaultId::SecurityPolicy,
        srx_proto::VaultId::Secrets,
        srx_proto::VaultId::HistoryMemory,
    ] {
        store.rotate_vault_epoch(v, 1, 2, [0x77; 32], 10, &[])?;
    }
    drop(store);

    let zero_hex = "00".repeat(32);
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(
                CMD_ID_DEVICE_ADD,
                serde_json::to_vec(&IdDeviceAddReq {
                    node_id_hex: zero_hex.clone(),
                    device_label: "BadZero".to_owned(),
                    surface_kind: SurfaceKind::DesktopGui,
                    vault_mask: None,
                })?,
            ),
        )
        .is_err()
    );
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(
                CMD_ID_DEVICE_REVOKE,
                serde_json::to_vec(&IdDeviceRevokeReq {
                    node_id_hex: zero_hex.clone(),
                    reason: Some("bad".to_owned()),
                })?,
            ),
        )
        .is_err()
    );
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(
                CMD_ID_LINK_TV,
                serde_json::to_vec(&IdLinkTvReq {
                    pairing_code: "TV00-1234".to_owned(),
                    device_label: "BadTv".to_owned(),
                    tv_node_id_hex: Some(zero_hex),
                })?,
            ),
        )
        .is_err()
    );

    let (tv_v0_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_VAULT_SYNC,
            serde_json::to_vec(&IdVaultSyncReq {
                vault_id: Some(srx_proto::VaultId::AppearanceWallboard),
                actor_surface: Some(SurfaceKind::TvKiosk),
                write_intent: false,
            })?,
        ),
    )?;
    let tv_v0: IdVaultSyncResp = serde_json::from_slice(&tv_v0_bytes)?;
    assert!(tv_v0.ok);
    assert_eq!(tv_v0.synced_vaults.len(), 1);
    assert_eq!(
        tv_v0.synced_vaults[0].vault_id,
        srx_proto::VaultId::AppearanceWallboard
    );

    let (tv_v3_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_VAULT_SYNC,
            serde_json::to_vec(&IdVaultSyncReq {
                vault_id: Some(srx_proto::VaultId::Secrets),
                actor_surface: Some(SurfaceKind::TvKiosk),
                write_intent: false,
            })?,
        ),
    )?;
    let tv_v3: IdVaultSyncResp = serde_json::from_slice(&tv_v3_bytes)?;
    assert!(!tv_v3.ok);
    assert!(tv_v3.synced_vaults.is_empty());

    let (desk_v1_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(
            CMD_ID_VAULT_SYNC,
            serde_json::to_vec(&IdVaultSyncReq {
                vault_id: Some(srx_proto::VaultId::Workspace),
                actor_surface: Some(SurfaceKind::DesktopGui),
                write_intent: false,
            })?,
        ),
    )?;
    let desk_v1: IdVaultSyncResp = serde_json::from_slice(&desk_v1_bytes)?;
    assert!(desk_v1.ok);
    assert_eq!(desk_v1.synced_vaults.len(), 1);
    assert_eq!(
        desk_v1.synced_vaults[0].vault_id,
        srx_proto::VaultId::Workspace
    );

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_post_init_rpcs_fail_closed_uninitialized_and_reject_rk_and_unicode_tags()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("uninit-guard");
    let workspace = temp_dir("uninit-guard-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    rt.axes.egress = EgressTier::LanVpnMesh;

    let hex_aa = "aa".repeat(32);
    let hex_bb = "bb".repeat(32);
    for (op, body) in [
        (
            CMD_ID_DEVICE_ADD,
            serde_json::to_vec(&IdDeviceAddReq {
                node_id_hex: hex_aa.clone(),
                device_label: "Laptop".to_owned(),
                surface_kind: SurfaceKind::DesktopGui,
                vault_mask: None,
            })?,
        ),
        (
            CMD_ID_DEVICE_REVOKE,
            serde_json::to_vec(&IdDeviceRevokeReq {
                node_id_hex: hex_aa.clone(),
                reason: Some("lost".to_owned()),
            })?,
        ),
        (
            CMD_ID_LINK_TV,
            serde_json::to_vec(&IdLinkTvReq {
                pairing_code: "ABCD-1234".to_owned(),
                device_label: "TV".to_owned(),
                tv_node_id_hex: Some(hex_bb.clone()),
            })?,
        ),
        (CMD_ID_RECOVERY_EXPORT, vec![]),
        (
            CMD_ID_VAULT_SYNC,
            serde_json::to_vec(&IdVaultSyncReq {
                vault_id: Some(srx_proto::VaultId::AppearanceWallboard),
                actor_surface: Some(SurfaceKind::DesktopGui),
                write_intent: false,
            })?,
        ),
        (
            CMD_ID_RECOVERY_ROTATE,
            serde_json::to_vec(&IdRecoveryRotateReq {
                new_pk_rec_x25519_hex: hex_bb.clone(),
                min_envelope_ver: 2,
                active_secret_providers: vec![],
            })?,
        ),
        (
            CMD_ID_VAULT_PURGE_CHUNK,
            serde_json::to_vec(&IdVaultPurgeChunkReq {
                vault_epoch: 1,
                chunk_hash_hex: hex_bb.clone(),
            })?,
        ),
        (
            CMD_ID_POLICY_APPLY,
            serde_json::to_vec(&PolicyVaultApplyReq {
                vault_epoch: 1,
                policy_digest_hex: hex_bb.clone(),
                approval_receipt: None,
            })?,
        ),
        (
            CMD_ID_FEDERATION_BIND,
            serde_json::to_vec(&IdFederationBindReq {
                jwt: "a.b.c".to_owned(),
                jwks_json: "{}".to_owned(),
                expected_issuer: "https://idp.example.com".to_owned(),
                expected_audience: "sharbh-cli".to_owned(),
                expected_did_web: None,
                actor_surface: Some(SurfaceKind::DesktopGui),
                source_trust_rank: 4,
            })?,
        ),
        (
            CMD_ID_FEDERATION_REVOKE,
            serde_json::to_vec(&IdFederationRevokeReq {
                attestation_id_hex: hex_aa.clone(),
            })?,
        ),
    ] {
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(op, body))
                .is_err(),
            "expected opcode 0x{op:04X} to fail closed when uninitialized"
        );
    }
    assert!(
        !state_dir.join("srx-identity.db").exists(),
        "uninitialized post-init RPCs must not create srx-identity.db"
    );

    // CMD_ID_INIT rejects SRX-RK1- in device_label without initializing.
    let bad_init = serde_json::to_vec(&IdInitReq {
        device_label: "Host SRX-RK1-LEAK".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, bad_init))
            .is_err()
    );
    assert!(!state_dir.join("srx-identity.db").exists());

    let ok_init = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, ok_init))?;

    for bad_label in ["Tag\u{E0001}Host", "Shy\u{00AD}Host", "sRx-Rk1-SECRET"] {
        let req = serde_json::to_vec(&IdDeviceAddReq {
            node_id_hex: hex_aa.clone(),
            device_label: bad_label.to_owned(),
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: None,
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, req))
                .is_err(),
            "expected device_label rejection for {bad_label:?}"
        );
    }
    for bad_reason in ["Tag\u{E0001}Why", "Shy\u{00AD}Why", "sRx-Rk1-SECRET"] {
        let req = serde_json::to_vec(&IdDeviceRevokeReq {
            node_id_hex: hex_aa.clone(),
            reason: Some(bad_reason.to_owned()),
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_REVOKE, req))
                .is_err(),
            "expected reason rejection for {bad_reason:?}"
        );
    }

    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn identity_rpcs_never_brick_append_only_id_log_and_enforce_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("idlog-no-brick");
    let workspace = temp_dir("idlog-no-brick-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    rt.axes.egress = EgressTier::LanVpnMesh;

    let ok_init = serde_json::to_vec(&IdInitReq {
        device_label: "Primary".to_owned(),
        export_recovery_kit: false,
        source_trust_rank: 4,
    })?;
    let _ = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_INIT, ok_init))?;

    // 1. Weak Ed25519 identity point must fail without poisoning append-only IdLog.
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    let weak_hex: String = weak_pk.iter().map(|b| format!("{b:02x}")).collect();
    let weak_add = serde_json::to_vec(&IdDeviceAddReq {
        node_id_hex: weak_hex,
        device_label: "Weak".to_owned(),
        surface_kind: SurfaceKind::DesktopGui,
        vault_mask: None,
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, weak_add))
            .is_err()
    );
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_STATUS, vec![]))
            .is_ok()
    );
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_LIST, vec![]))
            .is_ok()
    );

    // 2. Revoking OfflineRoot genesis key must fail without poisoning append-only IdLog.
    let root_pk = {
        let store = IdentityStore::open(&state_dir.join("srx-identity.db"))?;
        let root = store.root()?.ok_or("missing root row after CMD_ID_INIT")?;
        root.genesis_pk
    };
    let root_hex: String = root_pk.iter().map(|b| format!("{b:02x}")).collect();
    let rev_root = serde_json::to_vec(&IdDeviceRevokeReq {
        node_id_hex: root_hex,
        reason: Some("coup".to_owned()),
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_DEVICE_REVOKE, rev_root)
        )
        .is_err()
    );
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_STATUS, vec![]))
            .is_ok()
    );
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_LIST, vec![]))
            .is_ok()
    );

    // 3. Zero policy_digest_hex rejected.
    let zero_policy = serde_json::to_vec(&PolicyVaultApplyReq {
        vault_epoch: 1,
        policy_digest_hex: "00".repeat(32),
        approval_receipt: None,
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_POLICY_APPLY, zero_policy)
        )
        .is_err()
    );

    // 4. Oversized active_secret_providers (> 256) rejected.
    let too_many_providers = serde_json::to_vec(&IdRecoveryRotateReq {
        new_pk_rec_x25519_hex: "ab".repeat(32),
        min_envelope_ver: 1,
        active_secret_providers: (0..257).map(|i| format!("p{i}")).collect(),
    })?;
    assert!(
        rt.handle_rpc(
            SocketPlane::Client,
            &rpc_env(CMD_ID_RECOVERY_ROTATE, too_many_providers)
        )
        .is_err()
    );

    // 4b. Unsupported min_envelope_ver and unsafe active_secret_providers fail before mutating state.
    let (before_exp_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_RECOVERY_EXPORT, vec![]),
    )?;
    let before_exp: IdRecoveryExportResp = serde_json::from_slice(&before_exp_bytes)?;
    for bad_ver in [0u16, 3u16] {
        let bad_ver_req = serde_json::to_vec(&IdRecoveryRotateReq {
            new_pk_rec_x25519_hex: "de".repeat(32),
            min_envelope_ver: bad_ver,
            active_secret_providers: vec!["openai".to_owned()],
        })?;
        assert!(
            rt.handle_rpc(
                SocketPlane::Client,
                &rpc_env(CMD_ID_RECOVERY_ROTATE, bad_ver_req)
            )
            .is_err(),
            "expected rejection for min_envelope_ver {bad_ver}"
        );
    }
    let long_provider = "a".repeat(65);
    for bad_provider in [
        "srx-rk1-secret",
        "S\u{200B}RX-PQC-SK1:abc",
        "openai\u{202E}",
        "open`ai",
        "   ",
        long_provider.as_str(),
    ] {
        let bad_prov_req = serde_json::to_vec(&IdRecoveryRotateReq {
            new_pk_rec_x25519_hex: "df".repeat(32),
            min_envelope_ver: before_exp.min_envelope_ver,
            active_secret_providers: vec![bad_provider.to_owned()],
        })?;
        assert!(
            rt.handle_rpc(
                SocketPlane::Client,
                &rpc_env(CMD_ID_RECOVERY_ROTATE, bad_prov_req)
            )
            .is_err(),
            "expected rejection for provider {bad_provider:?}"
        );
    }
    let (after_exp_bytes, _) = rt.handle_rpc(
        SocketPlane::Client,
        &rpc_env(CMD_ID_RECOVERY_EXPORT, vec![]),
    )?;
    let after_exp: IdRecoveryExportResp = serde_json::from_slice(&after_exp_bytes)?;
    assert_eq!(after_exp.pk_rec_x25519_hex, before_exp.pk_rec_x25519_hex);
    assert_eq!(after_exp.min_envelope_ver, before_exp.min_envelope_ver);

    // 5. Recovery-kit-shaped pairing code rejected on CMD_ID_LINK_TV.
    let rk_tv = serde_json::to_vec(&IdLinkTvReq {
        pairing_code: "SRX-RK1-AAAA".to_owned(),
        device_label: "TV".to_owned(),
        tv_node_id_hex: None,
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_LINK_TV, rk_tv))
            .is_err()
    );

    // 6. PQC secret markers rejected on device add, device revoke, and link-tv.
    for marker in ["srx-pqc-sk1:deadbeef", "srx-pqc-wrap1:cafebabe"] {
        let add_bad = serde_json::to_vec(&IdDeviceAddReq {
            node_id_hex: "cc".repeat(32),
            device_label: marker.to_owned(),
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: None,
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_ADD, add_bad))
                .is_err()
        );
        let rev_bad = serde_json::to_vec(&IdDeviceRevokeReq {
            node_id_hex: "cc".repeat(32),
            reason: Some(marker.to_owned()),
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_DEVICE_REVOKE, rev_bad))
                .is_err()
        );
        let tv_bad = serde_json::to_vec(&IdLinkTvReq {
            pairing_code: marker.to_owned(),
            device_label: "TV".to_owned(),
            tv_node_id_hex: None,
        })?;
        assert!(
            rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_LINK_TV, tv_bad))
                .is_err()
        );
    }

    // 7. CMD_ID_LINK_TV rejects uppercase/padded tv_node_id_hex and returns canonical lowercase hex.
    let tv_bytes = SigningKey::from_bytes(&[0x55u8; 32])
        .verifying_key()
        .to_bytes();
    let canon_tv_hex: String = tv_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let upper_tv = serde_json::to_vec(&IdLinkTvReq {
        pairing_code: "TV01-ABCD".to_owned(),
        device_label: "LivingRoom".to_owned(),
        tv_node_id_hex: Some(format!("  {}  ", canon_tv_hex.to_ascii_uppercase())),
    })?;
    assert!(
        rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_LINK_TV, upper_tv))
            .is_err()
    );
    let ok_tv = serde_json::to_vec(&IdLinkTvReq {
        pairing_code: "TV01-ABCD".to_owned(),
        device_label: "LivingRoom".to_owned(),
        tv_node_id_hex: Some(canon_tv_hex.clone()),
    })?;
    let (tv_resp_bytes, _) = rt.handle_rpc(SocketPlane::Client, &rpc_env(CMD_ID_LINK_TV, ok_tv))?;
    let tv_resp: IdLinkTvResp = serde_json::from_slice(&tv_resp_bytes)?;
    assert_eq!(tv_resp.tv_node_id_hex, canon_tv_hex);

    drop(rt);
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn route_config_toml_for_vault_sync_enforces_airgap_tv_kiosk_and_secret_blocks()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("config-route");
    let workspace = temp_dir("config-route-ws");
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    let sample_toml = r#"
[surface]
theme = "aranya-dark"
[ui]
banner = "ghp_1234567890abcdef1234567890abcdef1234"
[agent]
compact_buffer = 8192
[sandbox]
tier = "tier2"
[secrets]
token = "should-not-sync"
"#;

    // AirgapLocal fails closed.
    assert_eq!(
        rt.route_config_toml_for_vault_sync(None, SurfaceKind::DesktopGui, false, sample_toml),
        Err(IdentityFailureCode::AirgapBlocked)
    );

    rt.axes.egress = EgressTier::LanVpnMesh;
    let desk_plan = rt
        .route_config_toml_for_vault_sync(None, SurfaceKind::DesktopGui, true, sample_toml)
        .map_err(|c| format!("unexpected desktop rejection: {c:?}"))?;
    assert_eq!(
        desk_plan
            .appearance_wallboard
            .get("surface.theme")
            .map(String::as_str),
        Some("aranya-dark")
    );
    assert!(!desk_plan.appearance_wallboard.contains_key("ui.banner"));
    assert_eq!(
        desk_plan
            .workspace
            .get("agent.compact_buffer")
            .map(String::as_str),
        Some("8192")
    );
    assert_eq!(desk_plan.blocked_local, vec!["sandbox.tier"]);
    assert_eq!(
        desk_plan.blocked_sensitive,
        vec!["secrets.token", "ui.banner"]
    );

    // TvKiosk read receives only AppearanceWallboard (Vault 0).
    let tv_plan = rt
        .route_config_toml_for_vault_sync(None, SurfaceKind::TvKiosk, false, sample_toml)
        .map_err(|c| format!("unexpected tv read rejection: {c:?}"))?;
    assert!(tv_plan.appearance_wallboard.contains_key("surface.theme"));
    assert!(tv_plan.workspace.is_empty());

    // TvKiosk write and Workspace reads fail closed.
    assert_eq!(
        rt.route_config_toml_for_vault_sync(None, SurfaceKind::TvKiosk, true, sample_toml),
        Err(IdentityFailureCode::TvWriteRejected)
    );
    assert_eq!(
        rt.route_config_toml_for_vault_sync(
            Some(srx_proto::VaultId::Workspace),
            SurfaceKind::TvKiosk,
            false,
            sample_toml,
        ),
        Err(IdentityFailureCode::TvWriteRejected)
    );

    // ADR-0027 sensitive vaults fail closed.
    for sensitive in [
        srx_proto::VaultId::SecurityPolicy,
        srx_proto::VaultId::Secrets,
        srx_proto::VaultId::HistoryMemory,
    ] {
        assert_eq!(
            rt.route_config_toml_for_vault_sync(
                Some(sensitive),
                SurfaceKind::DesktopGui,
                false,
                sample_toml,
            ),
            Err(IdentityFailureCode::SecretLeakBlocked)
        );
    }

    drop(rt);
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&workspace);
    Ok(())
}
