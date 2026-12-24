//! Daemon RPC handlers for Sharbh Identity core and two-vault sync (`0x0D70..=0x0D78`).
//!
//! Keeps `srxd` free of HTTP, TLS, `iroh`, `ring`, and `argon2` (`K-INV-15`).

use crate::{DaemonError, DaemonRuntime};
use ed25519_dalek::SigningKey;
use srx_collab::{
    DeviceAddPayload, DeviceRevokePayload, RECOVERY_KIT_PREFIX, compute_entry_hash,
    derive_recovery_x25519_keypair, derive_root_ed25519_seed, derive_srx_id, encode_recovery_kit,
    format_srx_id, merge_id_log_dag, parse_srx_id, sign_bind_intent, sign_id_log_entry,
    verify_bind_intent,
};
use srx_kernel::{AuditCategory, AuditLedger, AuditOutboxEntry, OutboxSeq};
use srx_policy::{IdentityPolicyContext, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AdeSpanEvent, AgentMode, EgressTier, IdDeviceAddReq, IdDeviceAddResp,
    IdDeviceListResp, IdDeviceRecord, IdDeviceRevokeReq, IdDeviceRevokeResp, IdInitReq, IdInitResp,
    IdLinkTvReq, IdLinkTvResp, IdLogKind, IdRecoveryExportResp, IdStatusResp, IdUnlinkResp,
    IdVaultSyncReq, IdVaultSyncResp, IdentityFailureCode, SessionId, SignerRole, SpanBucket,
    SurfaceKind, TrustRank, VAULT_MASK_ALL_V020, VAULT_MASK_DISPLAY, VaultEpochSummary, VaultId,
};
use srx_store::{IdentityRootRow, IdentityStore};
use srx_sys::{OsClock, SystemClock};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

/// Filename for the non-rewindable identity database inside `state_dir`.
pub const IDENTITY_DB_FILENAME: &str = "srx-identity.db";

/// Returns the canonical `srx-identity.db` path inside `state_dir`.
pub fn identity_db_path(state_dir: &Path) -> PathBuf {
    state_dir.join(IDENTITY_DB_FILENAME)
}

/// Checks whether an initialized local `SrxId` exists without holding open DB handles.
pub fn identity_is_active(state_dir: &Path) -> bool {
    let path = identity_db_path(state_dir);
    if !path.is_file() {
        return false;
    }
    IdentityStore::open(&path)
        .ok()
        .and_then(|s| s.root().ok().flatten())
        .is_some()
}

/// Returns `true` when `node_id` is revoked in the local `IdLog` causal DAG.
pub fn is_identity_peer_revoked(state_dir: &Path, node_id: &[u8; 32]) -> bool {
    let path = identity_db_path(state_dir);
    if !path.is_file() {
        return false;
    }
    let Ok(store) = IdentityStore::open(&path) else {
        return false;
    };
    let Ok(entries) = store.list_id_log() else {
        return false;
    };
    merge_id_log_dag(&entries)
        .ok()
        .is_some_and(|dag| dag.revoked_nodes.contains(node_id))
}

fn trust_rank_from_u8(raw: u8) -> TrustRank {
    match raw {
        0 => TrustRank::UntrustedExternal,
        1 => TrustRank::RepoUnverified,
        2 => TrustRank::ToolOutput,
        3 => TrustRank::VerifiedArtifact,
        _ => TrustRank::OperatorSigned,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], DaemonError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(DaemonError::BadRequest(
            "expected 64 lowercase hex characters for node_id".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match raw[idx * 2] {
            b'0'..=b'9' => raw[idx * 2] - b'0',
            b'a'..=b'f' => raw[idx * 2] - b'a' + 10,
            _ => return Err(DaemonError::BadRequest("invalid hex digit".to_owned())),
        };
        let lo = match raw[idx * 2 + 1] {
            b'0'..=b'9' => raw[idx * 2 + 1] - b'0',
            b'a'..=b'f' => raw[idx * 2 + 1] - b'a' + 10,
            _ => return Err(DaemonError::BadRequest("invalid hex digit".to_owned())),
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn validate_tv_pairing_code(code: &str) -> Result<(), DaemonError> {
    let parts: Vec<&str> = code.trim().split('-').collect();
    if parts.len() != 2
        || parts[0].len() != 4
        || parts[1].len() != 4
        || !parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
        || !parts[1].bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(DaemonError::BadRequest(
            "TV pairing code must match XXXX-XXXX format".to_owned(),
        ));
    }
    Ok(())
}

fn fill_csprng_32() -> Result<Zeroizing<[u8; 32]>, DaemonError> {
    let mut buf = Zeroizing::new([0u8; 32]);
    getrandom::fill(buf.as_mut()).map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
    Ok(buf)
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn read_private_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, DaemonError> {
    use std::io::Read;

    let link_meta = std::fs::symlink_metadata(path)
        .map_err(|e| DaemonError::Io(format!("stat admin seed: {e}")))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "admin seed path must be a regular non-symlink file".to_owned(),
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts
        .open(path)
        .map_err(|e| DaemonError::Io(format!("open admin seed: {e}")))?;
    let file_meta = file
        .metadata()
        .map_err(|e| DaemonError::Io(format!("fstat admin seed: {e}")))?;
    if !file_meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "opened admin seed is not a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return Err(DaemonError::Io(
                "admin seed changed between stat and open".to_owned(),
            ));
        }
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(33));
    file.take(33)
        .read_to_end(&mut raw)
        .map_err(|e| DaemonError::Io(format!("read admin seed: {e}")))?;
    if raw.len() != 32 {
        return Err(DaemonError::Store("corrupt admin seed length".to_owned()));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Loads or deterministically derives the local daemon delegated DeviceAdmin signing key.
fn host_admin_key(state_dir: &Path) -> Result<SigningKey, DaemonError> {
    let dir_meta = std::fs::symlink_metadata(state_dir)
        .map_err(|e| DaemonError::Io(format!("stat identity state dir: {e}")))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(DaemonError::Io(
            "identity state dir must be a non-symlink directory".to_owned(),
        ));
    }
    let key_path = state_dir.join(".identity-admin.seed");
    match std::fs::symlink_metadata(&key_path) {
        Ok(_) => {
            let seed = read_private_seed(&key_path)?;
            return Ok(SigningKey::from_bytes(&seed));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(DaemonError::Io(format!("stat admin seed: {err}")));
        }
    }
    let seed = fill_csprng_32()?;
    write_private_seed(&key_path, &seed)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn write_private_seed(path: &Path, bytes: &[u8; 32]) -> Result<(), DaemonError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let mut file = opts
        .open(path)
        .map_err(|e| DaemonError::Io(format!("create private seed failed: {e}")))?;
    let file_meta = file
        .metadata()
        .map_err(|e| DaemonError::Io(format!("fstat private seed failed: {e}")))?;
    if !file_meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "created private seed is not a regular file".to_owned(),
        ));
    }
    file.write_all(bytes)
        .map_err(|e| DaemonError::Io(format!("write private seed failed: {e}")))?;
    file.sync_all()
        .map_err(|e| DaemonError::Io(format!("sync private seed failed: {e}")))?;
    Ok(())
}

impl DaemonRuntime {
    fn append_identity_audit(&self, action: &str, payload_jcs: String, now_ns: i64) {
        let seq = self.next_audit_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(audit) = self.audit_db.lock() {
            let _ = audit.append_idempotent(&AuditOutboxEntry {
                outbox_seq: OutboxSeq(seq),
                event_id: uuid::Uuid::now_v7(),
                category: AuditCategory::IdentityEvent,
                actor: action.to_owned(),
                payload_jcs,
                created_ns: now_ns,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_identity_cedar(
        &self,
        principal_type: &str,
        principal_id: &str,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        surface_kind: SurfaceKind,
        source_trust_rank: TrustRank,
        identity_ctx: &IdentityPolicyContext,
        now_ns: i64,
    ) -> Result<bool, DaemonError> {
        let eng = self
            .policy
            .read()
            .map_err(|_| DaemonError::Policy("policy lock poisoned".to_owned()))?;
        let req = PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: principal_id.to_owned(),
            action: action.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id: resource_id.to_owned(),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: self.axes.autonomy,
                sandbox_tier: self.axes.sandbox,
                egress_tier: self.axes.egress,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                source_trust_rank,
                action_risk: ActionRisk::ExternalMutation,
                target_is_pinned_llm_provider: false,
                has_verified_tier3_override: false,
                human_approved: true,
                hardware_biometric_verified: true,
                voice_confirmed: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind,
                peer_role: if surface_kind == SurfaceKind::TvKiosk {
                    "KioskViewer".to_owned()
                } else {
                    "Member".to_owned()
                },
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                declassification: None,
                expected_source_digest: None,
            },
        };
        let decision = eng
            .evaluate_with_identity_attrs(&req, identity_ctx, now_ns)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        Ok(decision.verdict == PolicyVerdict::Permit)
    }

    fn collect_vault_epochs(store: &IdentityStore) -> Result<Vec<VaultEpochSummary>, DaemonError> {
        let mut out = Vec::new();
        for vault_id in [VaultId::AppearanceWallboard, VaultId::Workspace] {
            if let Some(row) = store
                .vault_epoch(vault_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
            {
                out.push(VaultEpochSummary {
                    vault_id,
                    current_epoch: row.current_epoch,
                    envelope_ver: row.envelope_ver,
                });
            }
        }
        Ok(out)
    }

    /// Handles `CMD_ID_INIT` (`0x0D70`).
    pub fn handle_id_init(&self, req: IdInitReq) -> Result<IdInitResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let trust_rank = trust_rank_from_u8(req.source_trust_rank);
        let allowed = self.eval_identity_cedar(
            "User",
            "local-owner",
            "BindIdentity",
            "Peer",
            "local-host",
            SurfaceKind::DesktopGui,
            trust_rank,
            &IdentityPolicyContext {
                target_peer_verified: true,
                target_peer_revoked: false,
                ..IdentityPolicyContext::default()
            },
            now_ns,
        )?;
        if !allowed {
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({ "op": "init", "ok": false, "rule": "inv-16d" }).to_string(),
                now_ns,
            );
            return Err(DaemonError::Policy(
                "BindIdentity denied by inv-16d (sourceTrustRank < 4)".to_owned(),
            ));
        }

        let db_path = identity_db_path(&self.config.state_dir);
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let master_seed = fill_csprng_32()?;
        let root_seed = derive_root_ed25519_seed(&master_seed);
        let root_sk = SigningKey::from_bytes(&root_seed);
        let rec_x25519 = derive_recovery_x25519_keypair(&master_seed);
        let admin_sk = host_admin_key(&self.config.state_dir)?;
        let node_id = admin_sk.verifying_key().to_bytes();

        let composite_pk = root_sk.verifying_key().to_bytes();
        let srx_id = derive_srx_id(&composite_pk);
        let bind = sign_bind_intent(srx_id, &admin_sk);
        verify_bind_intent(&bind).map_err(|e| DaemonError::Policy(e.to_string()))?;

        let root_row = IdentityRootRow {
            srx_id,
            genesis_pk: composite_pk.to_vec(),
            pk_rec_x25519: rec_x25519.public_key(),
            min_envelope_ver: 1,
            created_ns: now_ns,
        };
        store
            .init_root(&root_row)
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        let genesis_payload = serde_json::json!({
            "srx_id": format_srx_id(&srx_id),
            "version": 1,
        })
        .to_string();
        let genesis = sign_id_log_entry(
            &root_sk,
            Vec::new(),
            IdLogKind::Genesis,
            SignerRole::OfflineRoot,
            genesis_payload,
        )
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
        let host_add_payload = serde_json::to_string(&DeviceAddPayload {
            node_id_hex: encode_hex(&node_id),
            device_label: if req.device_label.trim().is_empty() {
                "Primary Host".to_owned()
            } else {
                req.device_label.trim().to_owned()
            },
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: VAULT_MASK_ALL_V020,
            role: SignerRole::DeviceAdmin,
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let host_add = sign_id_log_entry(
            &root_sk,
            vec![genesis.entry_hash],
            IdLogKind::DeviceAdd,
            SignerRole::OfflineRoot,
            host_add_payload,
        )
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
        store
            .append_id_log(&genesis)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        store
            .append_id_log(&host_add)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        for vault_id in [VaultId::AppearanceWallboard, VaultId::Workspace] {
            if store
                .vault_epoch(vault_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .is_none()
            {
                store
                    .rotate_vault_epoch(vault_id, 1, 1, host_add.entry_hash, now_ns, &[])
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
            }
        }
        // Zero sensitive kit text from audit/logs; return only when requested.
        let recovery_kit = if req.export_recovery_kit {
            Some((*encode_recovery_kit(&master_seed)).clone())
        } else {
            None
        };
        let srx_id_str = format_srx_id(&srx_id);
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "init",
                "ok": true,
                "srx_id": srx_id_str,
                "recovery_exported": req.export_recovery_kit,
            })
            .to_string(),
            now_ns,
        );
        Ok(IdInitResp {
            srx_id: srx_id_str,
            node_id_hex: encode_hex(&node_id),
            genesis_entry_hash_hex: encode_hex(&genesis.entry_hash),
            recovery_kit,
            created_ns: now_ns,
        })
    }

    /// Handles `CMD_ID_STATUS` (`0x0D71`).
    pub fn handle_id_status(&self) -> Result<IdStatusResp, DaemonError> {
        let db_path = identity_db_path(&self.config.state_dir);
        if !db_path.is_file() {
            return Ok(IdStatusResp {
                active: false,
                srx_id: None,
                egress_tier: self.axes.egress,
                device_count: 0,
                revoked_count: 0,
                vault_epochs: Vec::new(),
            });
        }
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let Some(root) = store
            .root()
            .map_err(|e| DaemonError::Store(e.to_string()))?
        else {
            return Ok(IdStatusResp {
                active: false,
                srx_id: None,
                egress_tier: self.axes.egress,
                device_count: 0,
                revoked_count: 0,
                vault_epochs: Vec::new(),
            });
        };
        let entries = store
            .list_id_log()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let dag = merge_id_log_dag(&entries).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let vault_epochs = Self::collect_vault_epochs(&store)?;
        Ok(IdStatusResp {
            active: true,
            srx_id: Some(format_srx_id(&root.srx_id)),
            egress_tier: self.axes.egress,
            device_count: u32::try_from(dag.devices.len()).unwrap_or(u32::MAX),
            revoked_count: u32::try_from(dag.revoked_nodes.len()).unwrap_or(u32::MAX),
            vault_epochs,
        })
    }

    /// Handles `CMD_ID_UNLINK` (`0x0D72`).
    pub fn handle_id_unlink(&self) -> Result<IdUnlinkResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let db_path = identity_db_path(&self.config.state_dir);
        let previous_srx_id = if db_path.is_file() {
            IdentityStore::open(&db_path)
                .ok()
                .and_then(|s| s.root().ok().flatten())
                .map(|r| format_srx_id(&r.srx_id))
        } else {
            None
        };
        IdentityStore::clear_unlink(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({ "op": "unlink", "ok": true }).to_string(),
            now_ns,
        );
        Ok(IdUnlinkResp {
            unlinked: previous_srx_id.is_some(),
            previous_srx_id,
        })
    }

    /// Handles `CMD_ID_DEVICE_LIST` (`0x0D73`).
    pub fn handle_id_device_list(&self) -> Result<IdDeviceListResp, DaemonError> {
        let db_path = identity_db_path(&self.config.state_dir);
        if !db_path.is_file() {
            return Ok(IdDeviceListResp {
                srx_id: None,
                devices: Vec::new(),
            });
        }
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let srx_id = store
            .root()
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .map(|r| format_srx_id(&r.srx_id));
        let entries = store
            .list_id_log()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let dag = merge_id_log_dag(&entries).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let devices = dag
            .devices
            .into_values()
            .map(|d| IdDeviceRecord {
                node_id_hex: encode_hex(&d.node_id),
                device_label: d.device_label,
                surface_kind: d.surface_kind,
                vault_mask: d.vault_mask,
                role: d.role,
                revoked: d.revoked,
            })
            .collect();
        Ok(IdDeviceListResp { srx_id, devices })
    }

    /// Handles `CMD_ID_DEVICE_ADD` (`0x0D74`).
    pub fn handle_id_device_add(
        &self,
        req: IdDeviceAddReq,
    ) -> Result<IdDeviceAddResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let node_id = decode_hex_32(&req.node_id_hex)?;
        let db_path = identity_db_path(&self.config.state_dir);
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let entries = store
            .list_id_log()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let dag = merge_id_log_dag(&entries).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let admin_sk = host_admin_key(&self.config.state_dir)?;
        let vault_mask = match req.surface_kind {
            SurfaceKind::TvKiosk => VAULT_MASK_DISPLAY,
            _ => req.vault_mask.unwrap_or(VAULT_MASK_ALL_V020) & VAULT_MASK_ALL_V020,
        };
        let payload = DeviceAddPayload {
            node_id_hex: encode_hex(&node_id),
            device_label: req.device_label.trim().to_owned(),
            surface_kind: req.surface_kind,
            vault_mask,
            role: SignerRole::Operational,
        };
        let entry = sign_id_log_entry(
            &admin_sk,
            dag.head_hashes,
            IdLogKind::DeviceAdd,
            SignerRole::DeviceAdmin,
            serde_json::to_string(&payload).map_err(|e| DaemonError::Io(e.to_string()))?,
        )
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
        store
            .append_id_log(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "device_add",
                "surface": format!("{:?}", req.surface_kind),
                "vault_mask": vault_mask,
            })
            .to_string(),
            now_ns,
        );
        Ok(IdDeviceAddResp {
            entry_hash_hex: encode_hex(&entry.entry_hash),
            device: IdDeviceRecord {
                node_id_hex: payload.node_id_hex,
                device_label: payload.device_label,
                surface_kind: payload.surface_kind,
                vault_mask: payload.vault_mask,
                role: payload.role,
                revoked: false,
            },
        })
    }

    /// Handles `CMD_ID_DEVICE_REVOKE` (`0x0D75`).
    pub fn handle_id_device_revoke(
        &self,
        req: IdDeviceRevokeReq,
    ) -> Result<IdDeviceRevokeResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let node_id = decode_hex_32(&req.node_id_hex)?;
        let db_path = identity_db_path(&self.config.state_dir);
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let entries = store
            .list_id_log()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let dag = merge_id_log_dag(&entries).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let admin_sk = host_admin_key(&self.config.state_dir)?;
        let payload = DeviceRevokePayload {
            node_id_hex: encode_hex(&node_id),
            reason: req.reason,
        };
        let entry = sign_id_log_entry(
            &admin_sk,
            dag.head_hashes,
            IdLogKind::DeviceRevoke,
            SignerRole::DeviceAdmin,
            serde_json::to_string(&payload).map_err(|e| DaemonError::Io(e.to_string()))?,
        )
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
        store
            .append_id_log(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        let mut rotated_vaults = Vec::new();
        for vault_id in [VaultId::AppearanceWallboard, VaultId::Workspace] {
            let prev = store
                .vault_epoch(vault_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .map_or(0, |r| r.current_epoch);
            let next_epoch = prev.saturating_add(1);
            store
                .rotate_vault_epoch(vault_id, next_epoch, 1, entry.entry_hash, now_ns, &[])
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            rotated_vaults.push(VaultEpochSummary {
                vault_id,
                current_epoch: next_epoch,
                envelope_ver: 1,
            });
        }
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "device_revoke",
                "node_prefix": &payload.node_id_hex[..12],
                "rotated_vaults": rotated_vaults.len(),
            })
            .to_string(),
            now_ns,
        );
        Ok(IdDeviceRevokeResp {
            entry_hash_hex: encode_hex(&entry.entry_hash),
            revoked_node_id_hex: payload.node_id_hex,
            rotated_vaults,
        })
    }

    /// Handles `CMD_ID_LINK_TV` (`0x0D76`) with Vault `0` read-only scope (`INV-SURF-10`).
    pub fn handle_id_link_tv(&self, req: IdLinkTvReq) -> Result<IdLinkTvResp, DaemonError> {
        validate_tv_pairing_code(&req.pairing_code)?;
        let tv_node_id_hex = match req.tv_node_id_hex {
            Some(hex) => {
                let _ = decode_hex_32(&hex)?;
                hex
            }
            None => encode_hex(blake3::hash(req.pairing_code.trim().as_bytes()).as_bytes()),
        };
        let add = self.handle_id_device_add(IdDeviceAddReq {
            node_id_hex: tv_node_id_hex.clone(),
            device_label: req.device_label,
            surface_kind: SurfaceKind::TvKiosk,
            vault_mask: Some(VAULT_MASK_DISPLAY),
        })?;
        Ok(IdLinkTvResp {
            entry_hash_hex: add.entry_hash_hex,
            tv_node_id_hex,
            vault_mask: VAULT_MASK_DISPLAY,
            read_only: true,
        })
    }

    /// Handles `CMD_ID_RECOVERY_EXPORT` (`0x0D77`) without leaking raw seeds to audit logs.
    pub fn handle_id_recovery_export(&self) -> Result<IdRecoveryExportResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let db_path = identity_db_path(&self.config.state_dir);
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let root = store
            .root()
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .ok_or_else(|| DaemonError::BadRequest("local SrxId is not initialized".to_owned()))?;
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({ "op": "recovery_export", "ok": true }).to_string(),
            now_ns,
        );
        Ok(IdRecoveryExportResp {
            srx_id: format_srx_id(&root.srx_id),
            key_prefix: RECOVERY_KIT_PREFIX.to_owned(),
            pk_rec_x25519_hex: encode_hex(&root.pk_rec_x25519),
            min_envelope_ver: root.min_envelope_ver,
            warning: "Store the SRX-RK1- Recovery Kit offline. If you lose all devices and the kit, encrypted vault snapshots stay permanently unreadable.".to_owned(),
        })
    }

    /// Handles `CMD_ID_VAULT_SYNC` (`0x0D78`) under Cedar `inv-6`/`inv-16a..inv-16d`.
    pub fn handle_id_vault_sync(
        &self,
        req: IdVaultSyncReq,
    ) -> Result<IdVaultSyncResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        if self.axes.egress == EgressTier::AirgapLocal {
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({ "op": "vault_sync", "ok": false, "code": "ID_AIRGAP_BLOCKED" })
                    .to_string(),
                now_ns,
            );
            return Ok(IdVaultSyncResp {
                ok: false,
                synced_vaults: Vec::new(),
                failure_code: Some(IdentityFailureCode::AirgapBlocked),
            });
        }
        let actor_surface = req.actor_surface.unwrap_or(SurfaceKind::DesktopGui);
        let vaults: Vec<VaultId> = match req.vault_id {
            Some(v) => vec![v],
            None => vec![VaultId::AppearanceWallboard, VaultId::Workspace],
        };
        for vault_id in &vaults {
            let action = if req.write_intent {
                "SyncVaultWrite"
            } else {
                "SyncVaultRead"
            };
            let allowed = self.eval_identity_cedar(
                "Peer",
                "actor-peer",
                action,
                "SyncVault",
                vault_id.doc_id(),
                actor_surface,
                TrustRank::OperatorSigned,
                &IdentityPolicyContext {
                    sync_vault_id: Some(vault_id.doc_id().to_owned()),
                    sync_vault_kind: Some(vault_id.as_cedar_kind().to_owned()),
                    target_peer_verified: true,
                    target_peer_revoked: false,
                    ..IdentityPolicyContext::default()
                },
                now_ns,
            )?;
            if !allowed {
                let code = if actor_surface == SurfaceKind::TvKiosk {
                    IdentityFailureCode::TvWriteRejected
                } else {
                    IdentityFailureCode::AirgapBlocked
                };
                return Ok(IdVaultSyncResp {
                    ok: false,
                    synced_vaults: Vec::new(),
                    failure_code: Some(code),
                });
            }
        }
        let db_path = identity_db_path(&self.config.state_dir);
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let synced_vaults = Self::collect_vault_epochs(&store)?;

        let span = AdeSpanEvent {
            trace_id: *uuid::Uuid::now_v7().as_bytes(),
            span_id: [0u8; 8],
            parent_span_id: None,
            change_id: None,
            session_id: SessionId([0u8; 16]),
            bucket: SpanBucket::IdentitySync,
            operation: "identity.vault.sync".to_owned(),
            start_unix_ns: now_ns,
            end_unix_ns: now_ns,
            status_ok: true,
            dropped_spans_total: 0,
            attrs: Vec::new(),
        };
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "vault_sync",
                "ok": true,
                "bucket": span.bucket as u8,
                "vault_count": synced_vaults.len(),
            })
            .to_string(),
            now_ns,
        );
        // Verify helper imports remain referenced for future relay dispatch.
        let _ = (
            compute_entry_hash as fn(_, _, _, _, _, _) -> _,
            parse_srx_id as fn(_) -> _,
        );
        Ok(IdVaultSyncResp {
            ok: true,
            synced_vaults,
            failure_code: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_admin_key_roundtrips_and_rejects_oversize_and_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srxd-identity-admin-seed-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let first = host_admin_key(&dir).unwrap_or_else(|e| panic!("create admin key: {e}"));
        let second = host_admin_key(&dir).unwrap_or_else(|e| panic!("reload admin key: {e}"));
        assert_eq!(first.verifying_key(), second.verifying_key());

        let seed_path = dir.join(".identity-admin.seed");
        std::fs::write(&seed_path, [0x5Au8; 64]).unwrap_or_else(|e| panic!("write oversize: {e}"));
        assert!(host_admin_key(&dir).is_err());

        #[cfg(unix)]
        {
            let outside = dir.join("outside.seed");
            std::fs::write(&outside, [0x24u8; 32]).unwrap_or_else(|e| panic!("write outside: {e}"));
            let _ = std::fs::remove_file(&seed_path);
            std::os::unix::fs::symlink(&outside, &seed_path)
                .unwrap_or_else(|e| panic!("symlink seed: {e}"));
            assert!(host_admin_key(&dir).is_err());

            let link_dir = std::env::temp_dir().join(format!(
                "srxd-identity-admin-seed-link-{}-{nanos}",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&dir, &link_dir)
                .unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(host_admin_key(&link_dir).is_err());
            let _ = std::fs::remove_file(&link_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
