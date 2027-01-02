//! Daemon RPC handlers for Sharbh Identity core and vault sync (`0x0D70..=0x0D7F`).
//!
//! Keeps `srxd` free of HTTP, TLS, `iroh`, and `argon2` (`K-INV-15`); permits `ring` strictly for stateless signature verification.

use crate::{DaemonError, DaemonRuntime};
use ed25519_dalek::SigningKey;
use srx_kernel::collab::{
    DeviceAddPayload, DeviceRevokePayload, RECOVERY_KIT_PREFIX, build_recovery_rotation_checklist,
    compute_entry_hash, derive_recovery_x25519_keypair, derive_root_ed25519_seed, derive_srx_id,
    encode_recovery_kit, format_srx_id, merge_id_log_dag, parse_srx_id, sign_bind_intent,
    sign_id_log_entry, verify_bind_intent, verify_oidc_jwt_with_jwks, verify_policy_vault_apply,
};
use srx_kernel::{AuditCategory, AuditLedger, AuditOutboxEntry, OutboxSeq};
use srx_policy::{IdentityPolicyContext, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AdeSpanEvent, AgentMode, EXT_TAG_IDENTITY_CTX, EXT_TAG_REQ_ID, EgressTier,
    FederatedAttestationRecord, IDENTITY_ENVELOPE_VER_V1, IDENTITY_ENVELOPE_VER_V2_XWING,
    IdDeviceAddReq, IdDeviceAddResp, IdDeviceListResp, IdDeviceRecord, IdDeviceRevokeReq,
    IdDeviceRevokeResp, IdFederationBindReq, IdFederationBindResp, IdFederationListResp,
    IdFederationRevokeReq, IdFederationRevokeResp, IdInitReq, IdInitResp, IdLinkTvReq,
    IdLinkTvResp, IdLogKind, IdProfileListResp, IdRecoveryExportResp, IdRecoveryRotateReq,
    IdRecoveryRotateResp, IdStatusResp, IdUnlinkResp, IdVaultPurgeChunkReq, IdVaultPurgeChunkResp,
    IdVaultSyncReq, IdVaultSyncResp, IdentityCtxTlv, IdentityFailureCode, IdentityProfileSummary,
    PolicyVaultApplyReq, PolicyVaultApplyResp, SessionId, SignerRole, SpanBucket, SurfaceKind,
    TrustRank, VAULT_MASK_ALL_V020, VAULT_MASK_DISPLAY, VaultEpochSummary, VaultId, decode_ext_tlv,
};
use srx_store::{FederatedBindingRow, IdentityRootRow, IdentityStore, validate_profile_slug};
use srx_sys::{OsClock, SystemClock};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

/// Filename for the non-rewindable identity database inside `state_dir`.
pub const IDENTITY_DB_FILENAME: &str = "srx-identity.db";
/// Filename for the local daemon delegated DeviceAdmin signing seed.
const ADMIN_SEED_FILENAME: &str = ".identity-admin.seed";
const MAX_DEVICE_LABEL_BYTES: usize = 128;
const MAX_REVOKE_REASON_BYTES: usize = 256;

fn is_unsafe_identity_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E007F}')
}

fn contains_recovery_kit_prefix(raw: &str) -> bool {
    let check = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains("srx-rk1-")
            || lower.contains("srx-pqc-sk1:")
            || lower.contains("srx-pqc-wrap1:")
    };
    if check(raw) {
        return true;
    }
    let stripped: String = raw
        .chars()
        .filter(|c| !is_unsafe_identity_char(*c))
        .collect();
    check(&stripped)
}

fn validate_device_label(raw: &str, default_if_empty: Option<&str>) -> Result<String, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return match default_if_empty {
            Some(fallback) => Ok(fallback.to_owned()),
            None => Err(DaemonError::BadRequest(
                "device_label must not be empty".to_owned(),
            )),
        };
    }
    if trimmed.len() > MAX_DEVICE_LABEL_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "device_label exceeds {MAX_DEVICE_LABEL_BYTES} bytes"
        )));
    }
    if trimmed.chars().any(is_unsafe_identity_char) {
        return Err(DaemonError::BadRequest(
            "device_label contains forbidden control or BiDi characters".to_owned(),
        ));
    }
    if contains_recovery_kit_prefix(trimmed) {
        return Err(DaemonError::BadRequest(
            "device_label must not contain recovery kit material".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_revoke_reason(raw: Option<String>) -> Result<Option<String>, DaemonError> {
    let Some(reason) = raw else {
        return Ok(None);
    };
    if reason.len() > MAX_REVOKE_REASON_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "reason exceeds {MAX_REVOKE_REASON_BYTES} bytes"
        )));
    }
    if reason.chars().any(is_unsafe_identity_char) {
        return Err(DaemonError::BadRequest(
            "reason contains forbidden control or BiDi characters".to_owned(),
        ));
    }
    if contains_recovery_kit_prefix(&reason) {
        return Err(DaemonError::BadRequest(
            "reason must not contain recovery kit material".to_owned(),
        ));
    }
    Ok(Some(reason))
}

fn open_initialized_identity_store(
    state_dir: &Path,
) -> Result<(IdentityStore, IdentityRootRow), DaemonError> {
    reject_dir_symlink(state_dir)?;
    let db_path = identity_db_path(state_dir);
    if !reject_symlink_if_exists(&db_path, IDENTITY_DB_FILENAME)? {
        return Err(DaemonError::BadRequest(
            "local SrxId is not initialized".to_owned(),
        ));
    }
    let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
    let root = store
        .root()
        .map_err(|e| DaemonError::Store(e.to_string()))?
        .ok_or_else(|| DaemonError::BadRequest("local SrxId is not initialized".to_owned()))?;
    Ok((store, root))
}

fn is_macos_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn reject_dir_symlink(dir: &Path) -> Result<(), DaemonError> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() || is_macos_system_root_symlink(ancestor) {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(DaemonError::Io(
                        "identity state_dir and its ancestors must be real directories, not symlinks"
                            .to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(DaemonError::Io(format!(
                    "stat identity state_dir ancestor {}: {e}",
                    ancestor.display()
                )));
            }
        }
    }
    Ok(())
}

fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<bool, DaemonError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DaemonError::Io(format!(
                    "{label} must be a regular non-symlink file"
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(DaemonError::Io(format!("stat {label}: {e}"))),
    }
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

/// Returns the canonical `srx-identity.db` path inside `state_dir`.
pub fn identity_db_path(state_dir: &Path) -> PathBuf {
    state_dir.join(IDENTITY_DB_FILENAME)
}

/// Checks whether an initialized local `SrxId` exists without holding open DB handles.
pub fn identity_is_active(state_dir: &Path) -> bool {
    if reject_dir_symlink(state_dir).is_err() {
        return false;
    }
    let path = identity_db_path(state_dir);
    if !is_regular_non_symlink(&path) {
        return false;
    }
    IdentityStore::open(&path)
        .ok()
        .and_then(|s| s.root().ok().flatten())
        .is_some()
}

/// Validates an optional `EXT_TAG_IDENTITY_CTX` TLV carried in `env.ext_bytes`.
pub fn validate_identity_ctx_tlv(state_dir: &Path, ext_bytes: &[u8]) -> Result<(), DaemonError> {
    if ext_bytes.is_empty() {
        return Ok(());
    }
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_REQ_ID, EXT_TAG_IDENTITY_CTX])
        .map_err(|e| DaemonError::BadRequest(format!("invalid extension TLV: {e}")))?;
    let Some(entry) = entries.into_iter().find(|e| e.tag == EXT_TAG_IDENTITY_CTX) else {
        return Ok(());
    };
    let ctx = IdentityCtxTlv::from_tlv_entry(&entry)
        .map_err(|e| DaemonError::BadRequest(format!("invalid identity context TLV: {e}")))?;
    reject_dir_symlink(state_dir)?;
    let path = identity_db_path(state_dir);
    if !reject_symlink_if_exists(&path, IDENTITY_DB_FILENAME)? {
        return Err(DaemonError::BadRequest(
            "identity context supplied while local SrxId is inactive".to_owned(),
        ));
    }
    let store = IdentityStore::open(&path).map_err(|e| DaemonError::Store(e.to_string()))?;
    let Some(root) = store
        .root()
        .map_err(|e| DaemonError::Store(e.to_string()))?
    else {
        return Err(DaemonError::BadRequest(
            "identity context supplied while local SrxId is inactive".to_owned(),
        ));
    };
    let mut diff = 0u8;
    for (a, b) in ctx.srx_id.iter().zip(root.srx_id.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(DaemonError::BadRequest(
            "identity context SrxId mismatch".to_owned(),
        ));
    }
    let mut min_epoch: Option<u64> = None;
    for vault_id in [VaultId::AppearanceWallboard, VaultId::Workspace] {
        if let Some(row) = store
            .vault_epoch(vault_id)
            .map_err(|e| DaemonError::Store(e.to_string()))?
        {
            min_epoch = Some(min_epoch.map_or(row.current_epoch, |m| m.min(row.current_epoch)));
        }
    }
    if let Some(local_min) = min_epoch
        && ctx.vault_epoch < local_min
    {
        return Err(DaemonError::BadRequest(
            "stale vault epoch in identity context".to_owned(),
        ));
    }
    Ok(())
}

/// Returns `true` when `node_id` is revoked in the local `IdLog` causal DAG.
pub fn is_identity_peer_revoked(state_dir: &Path, node_id: &[u8; 32]) -> bool {
    if reject_dir_symlink(state_dir).is_err() {
        return true;
    }
    let path = identity_db_path(state_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return true;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    }
    let Ok(store) = IdentityStore::open(&path) else {
        return true;
    };
    let Ok(entries) = store.list_id_log() else {
        return true;
    };
    match merge_id_log_dag(&entries) {
        Ok(dag) => dag.revoked_nodes.contains(node_id),
        Err(_) => true,
    }
}

fn trust_rank_from_u8(raw: u8) -> TrustRank {
    match raw {
        0 => TrustRank::UntrustedExternal,
        1 => TrustRank::RepoUnverified,
        2 => TrustRank::ToolOutput,
        3 => TrustRank::VerifiedArtifact,
        4 => TrustRank::OperatorSigned,
        _ => TrustRank::UntrustedExternal,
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

/// Loads or deterministically derives the local daemon delegated DeviceAdmin signing key.
fn host_admin_key(state_dir: &Path) -> Result<SigningKey, DaemonError> {
    use std::io::Read;
    reject_dir_symlink(state_dir)?;
    let key_path = state_dir.join(ADMIN_SEED_FILENAME);
    match std::fs::symlink_metadata(&key_path) {
        Ok(pre) => {
            if pre.file_type().is_symlink() || !pre.is_file() {
                return Err(DaemonError::Io(
                    "admin seed must be a regular non-symlink file".to_owned(),
                ));
            }
            if pre.len() != 32 {
                return Err(DaemonError::Store("corrupt admin seed length".to_owned()));
            }
            let file = srx_sys::open_regular_read_nofollow(&key_path)
                .map_err(|e| DaemonError::Io(format!("open admin seed: {e}")))?;
            let post = file
                .metadata()
                .map_err(|e| DaemonError::Io(format!("fstat admin seed: {e}")))?;
            if !post.is_file() || post.len() != 32 {
                return Err(DaemonError::Store("corrupt admin seed metadata".to_owned()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if pre.dev() != post.dev() || pre.ino() != post.ino() {
                    return Err(DaemonError::Io("admin seed changed during open".to_owned()));
                }
                if post.nlink() != 1 {
                    return Err(DaemonError::Io(
                        "admin seed must not have multiple hard links".to_owned(),
                    ));
                }
                if (post.mode() & 0o077) != 0 {
                    return Err(DaemonError::Io(
                        "admin seed permissions must be owner-only (0600)".to_owned(),
                    ));
                }
            }
            let mut raw = Zeroizing::new(Vec::with_capacity(32));
            file.take(33)
                .read_to_end(&mut raw)
                .map_err(|e| DaemonError::Io(format!("read admin seed: {e}")))?;
            let mut arr = Zeroizing::new([0u8; 32]);
            if raw.len() != 32 {
                return Err(DaemonError::Store("corrupt admin seed length".to_owned()));
            }
            arr.copy_from_slice(&raw);
            Ok(SigningKey::from_bytes(&arr))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = fill_csprng_32()?;
            write_private_seed(&key_path, &seed)?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) => Err(DaemonError::Io(format!("stat admin seed: {e}"))),
    }
}

fn write_private_seed(path: &Path, bytes: &[u8; 32]) -> Result<(), DaemonError> {
    use std::io::Write;
    let mut file = srx_sys::open_new_private_file(path, "identity admin seed")
        .map_err(|e| DaemonError::Io(format!("create private seed failed: {e}")))?;
    if let Err(e) = file.write_all(bytes) {
        let _ = srx_sys::remove_regular_file_nofollow(path, "identity admin seed");
        return Err(DaemonError::Io(format!("write private seed failed: {e}")));
    }
    if let Err(e) = file.sync_all() {
        let _ = srx_sys::remove_regular_file_nofollow(path, "identity admin seed");
        return Err(DaemonError::Io(format!("sync private seed failed: {e}")));
    }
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
        for vault_id in [
            VaultId::AppearanceWallboard,
            VaultId::Workspace,
            VaultId::SecurityPolicy,
            VaultId::Secrets,
            VaultId::HistoryMemory,
        ] {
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

        let device_label = validate_device_label(&req.device_label, Some("Primary Host"))?;
        reject_dir_symlink(&self.config.state_dir)?;
        let db_path = identity_db_path(&self.config.state_dir);
        let _ = reject_symlink_if_exists(&db_path, IDENTITY_DB_FILENAME)?;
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
            device_label,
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
        reject_dir_symlink(&self.config.state_dir)?;
        let db_path = identity_db_path(&self.config.state_dir);
        if !reject_symlink_if_exists(&db_path, IDENTITY_DB_FILENAME)? {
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
        reject_dir_symlink(&self.config.state_dir)?;
        let db_path = identity_db_path(&self.config.state_dir);
        let db_exists = reject_symlink_if_exists(&db_path, IDENTITY_DB_FILENAME)?;
        let previous_srx_id = if db_exists {
            IdentityStore::open(&db_path)
                .ok()
                .and_then(|s| s.root().ok().flatten())
                .map(|r| format_srx_id(&r.srx_id))
        } else {
            None
        };
        if db_exists {
            IdentityStore::clear_unlink(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let seed_path = self.config.state_dir.join(ADMIN_SEED_FILENAME);
        if is_regular_non_symlink(&seed_path) {
            let _ = srx_sys::remove_regular_file_nofollow(&seed_path, "identity admin seed");
        }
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
        reject_dir_symlink(&self.config.state_dir)?;
        let db_path = identity_db_path(&self.config.state_dir);
        if !reject_symlink_if_exists(&db_path, IDENTITY_DB_FILENAME)? {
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
        if node_id == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "node_id_hex must not be all-zero".to_owned(),
            ));
        }
        if ed25519_dalek::VerifyingKey::from_bytes(&node_id).is_ok_and(|vk| vk.is_weak()) {
            return Err(DaemonError::BadRequest(
                "node_id must not be a weak Ed25519 public key".to_owned(),
            ));
        }
        let device_label = validate_device_label(&req.device_label, None)?;
        let (store, _root) = open_initialized_identity_store(&self.config.state_dir)?;
        let entries = store
            .list_id_log()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let dag = merge_id_log_dag(&entries).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let admin_sk = host_admin_key(&self.config.state_dir)?;
        if dag
            .revoked_nodes
            .contains(&admin_sk.verifying_key().to_bytes())
        {
            return Err(DaemonError::Policy(
                "local DeviceAdmin key is revoked".to_owned(),
            ));
        }
        let vault_mask = match req.surface_kind {
            SurfaceKind::TvKiosk => VAULT_MASK_DISPLAY,
            _ => req.vault_mask.unwrap_or(VAULT_MASK_ALL_V020) & VAULT_MASK_ALL_V020,
        };
        let payload = DeviceAddPayload {
            node_id_hex: encode_hex(&node_id),
            device_label,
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
        let mut candidate = entries;
        candidate.push(entry.clone());
        merge_id_log_dag(&candidate).map_err(|e| DaemonError::BadRequest(e.to_string()))?;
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
        if node_id == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "node_id_hex must not be all-zero".to_owned(),
            ));
        }
        let reason = validate_revoke_reason(req.reason)?;
        let (store, root) = open_initialized_identity_store(&self.config.state_dir)?;
        if root.genesis_pk.as_slice() == node_id.as_slice() {
            return Err(DaemonError::Policy(
                "DeviceAdmin cannot revoke OfflineRoot key".to_owned(),
            ));
        }
        let entries = store
            .list_id_log()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let dag = merge_id_log_dag(&entries).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let admin_sk = host_admin_key(&self.config.state_dir)?;
        if dag
            .revoked_nodes
            .contains(&admin_sk.verifying_key().to_bytes())
        {
            return Err(DaemonError::Policy(
                "local DeviceAdmin key is revoked".to_owned(),
            ));
        }
        let payload = DeviceRevokePayload {
            node_id_hex: encode_hex(&node_id),
            reason,
        };
        let entry = sign_id_log_entry(
            &admin_sk,
            dag.head_hashes,
            IdLogKind::DeviceRevoke,
            SignerRole::DeviceAdmin,
            serde_json::to_string(&payload).map_err(|e| DaemonError::Io(e.to_string()))?,
        )
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
        let mut candidate = entries;
        candidate.push(entry.clone());
        merge_id_log_dag(&candidate).map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        store
            .append_id_log(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        let min_ver = root.min_envelope_ver.max(1);
        let mut rotated_vaults = Vec::new();
        for vault_id in [
            VaultId::AppearanceWallboard,
            VaultId::Workspace,
            VaultId::SecurityPolicy,
            VaultId::Secrets,
            VaultId::HistoryMemory,
        ] {
            let existing = store
                .vault_epoch(vault_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let always_rotate =
                matches!(vault_id, VaultId::AppearanceWallboard | VaultId::Workspace);
            if !always_rotate && existing.is_none() {
                continue;
            }
            let next_epoch = existing
                .as_ref()
                .map_or(0, |r| r.current_epoch)
                .saturating_add(1);
            let next_ver = existing
                .as_ref()
                .map_or(1, |r| r.envelope_ver)
                .max(min_ver)
                .max(1);
            store
                .rotate_vault_epoch(
                    vault_id,
                    next_epoch,
                    next_ver,
                    entry.entry_hash,
                    now_ns,
                    &[],
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            rotated_vaults.push(VaultEpochSummary {
                vault_id,
                current_epoch: next_epoch,
                envelope_ver: next_ver,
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
        let device_label = validate_device_label(&req.device_label, None)?;
        let tv_node_id_hex = match req.tv_node_id_hex {
            Some(hex) => {
                let tv_node = decode_hex_32(&hex)?;
                if tv_node == [0u8; 32] {
                    return Err(DaemonError::BadRequest(
                        "tv_node_id_hex must not be all-zero".to_owned(),
                    ));
                }
                encode_hex(&tv_node)
            }
            None => encode_hex(blake3::hash(req.pairing_code.trim().as_bytes()).as_bytes()),
        };
        let add = self.handle_id_device_add(IdDeviceAddReq {
            node_id_hex: tv_node_id_hex.clone(),
            device_label,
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
        let (_store, root) = open_initialized_identity_store(&self.config.state_dir)?;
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
        let (store, _root) = open_initialized_identity_store(&self.config.state_dir)?;
        let mut synced_vaults = Self::collect_vault_epochs(&store)?;
        synced_vaults.retain(|v| {
            vaults.contains(&v.vault_id)
                && (actor_surface != SurfaceKind::TvKiosk
                    || v.vault_id == VaultId::AppearanceWallboard)
        });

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
        let mut audit_payload = serde_json::json!({
            "op": "vault_sync",
            "ok": true,
            "bucket": span.bucket as u8,
            "vault_count": synced_vaults.len(),
        });
        let cfg_path = self.config.state_dir.join("config.toml");
        if let Ok(raw_bytes) = srx_sys::read_regular_file_capped(
            &cfg_path,
            srx_kernel::MAX_CONFIG_TOML_BYTES as u64,
            "config.toml",
        ) && let Ok(raw_toml) = std::str::from_utf8(&raw_bytes)
            && let Ok(plan) = srx_kernel::partition_config_toml_for_vault_sync(raw_toml)
        {
            audit_payload["config_routed_appearance"] =
                serde_json::json!(plan.appearance_wallboard.len());
            audit_payload["config_routed_workspace"] = serde_json::json!(plan.workspace.len());
            audit_payload["config_blocked_local"] = serde_json::json!(plan.blocked_local.len());
            audit_payload["config_blocked_sensitive"] =
                serde_json::json!(plan.blocked_sensitive.len());
        }
        self.append_identity_audit("srx-id", audit_payload.to_string(), now_ns);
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

    /// Evaluates egress tier, `TvKiosk` surface rules, Cedar `SyncVault*` policies,
    /// `ConfigSyncScope` partitioning, and secret scanning over `raw_toml`.
    ///
    /// Blocked keys (`LocalOnly` and `SensitiveVault`) never retain values, and audit receipts
    /// record key counts only. Malformed, oversized, or secret-bearing inputs fail closed with
    /// [`IdentityFailureCode::SecretLeakBlocked`].
    pub fn route_config_toml_for_vault_sync(
        &self,
        vault_id: Option<VaultId>,
        actor_surface: SurfaceKind,
        write_intent: bool,
        raw_toml: &str,
    ) -> Result<srx_kernel::RoutedConfigSyncPlan, IdentityFailureCode> {
        let now_ns = OsClock::now_ns(&SystemClock);
        if self.axes.egress == EgressTier::AirgapLocal {
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({
                    "op": "config_vault_route",
                    "ok": false,
                    "code": IdentityFailureCode::AirgapBlocked.as_code(),
                })
                .to_string(),
                now_ns,
            );
            return Err(IdentityFailureCode::AirgapBlocked);
        }
        if matches!(
            vault_id,
            Some(VaultId::SecurityPolicy | VaultId::Secrets | VaultId::HistoryMemory)
        ) {
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({
                    "op": "config_vault_route",
                    "ok": false,
                    "code": IdentityFailureCode::SecretLeakBlocked.as_code(),
                })
                .to_string(),
                now_ns,
            );
            return Err(IdentityFailureCode::SecretLeakBlocked);
        }
        if actor_surface == SurfaceKind::TvKiosk
            && (write_intent || vault_id == Some(VaultId::Workspace))
        {
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({
                    "op": "config_vault_route",
                    "ok": false,
                    "code": IdentityFailureCode::TvWriteRejected.as_code(),
                })
                .to_string(),
                now_ns,
            );
            return Err(IdentityFailureCode::TvWriteRejected);
        }
        let vaults: Vec<VaultId> = match vault_id {
            Some(v) => vec![v],
            None if actor_surface == SurfaceKind::TvKiosk => vec![VaultId::AppearanceWallboard],
            None => vec![VaultId::AppearanceWallboard, VaultId::Workspace],
        };
        let action = if write_intent {
            "SyncVaultWrite"
        } else {
            "SyncVaultRead"
        };
        for target in &vaults {
            let allowed = self
                .eval_identity_cedar(
                    "Peer",
                    "actor-peer",
                    action,
                    "SyncVault",
                    target.doc_id(),
                    actor_surface,
                    TrustRank::OperatorSigned,
                    &IdentityPolicyContext {
                        sync_vault_id: Some(target.doc_id().to_owned()),
                        sync_vault_kind: Some(target.as_cedar_kind().to_owned()),
                        target_peer_verified: true,
                        target_peer_revoked: false,
                        ..IdentityPolicyContext::default()
                    },
                    now_ns,
                )
                .map_err(|_| IdentityFailureCode::AirgapBlocked)?;
            if !allowed {
                let code = if actor_surface == SurfaceKind::TvKiosk {
                    IdentityFailureCode::TvWriteRejected
                } else {
                    IdentityFailureCode::AirgapBlocked
                };
                return Err(code);
            }
        }
        let mut plan = srx_kernel::partition_config_toml_for_vault_sync(raw_toml)
            .map_err(|_| IdentityFailureCode::SecretLeakBlocked)?;
        srx_kernel::collab::validate_config_sync_entries_for_vault(
            VaultId::AppearanceWallboard,
            &plan.appearance_wallboard,
        )
        .map_err(|e| {
            e.failure_code()
                .unwrap_or(IdentityFailureCode::SecretLeakBlocked)
        })?;
        srx_kernel::collab::validate_config_sync_entries_for_vault(
            VaultId::Workspace,
            &plan.workspace,
        )
        .map_err(|e| {
            e.failure_code()
                .unwrap_or(IdentityFailureCode::SecretLeakBlocked)
        })?;
        if actor_surface == SurfaceKind::TvKiosk || vault_id == Some(VaultId::AppearanceWallboard) {
            plan.workspace.clear();
        }
        if vault_id == Some(VaultId::Workspace) {
            plan.appearance_wallboard.clear();
        }
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "config_vault_route",
                "ok": true,
                "routed_appearance": plan.appearance_wallboard.len(),
                "routed_workspace": plan.workspace.len(),
                "blocked_local": plan.blocked_local.len(),
                "blocked_sensitive": plan.blocked_sensitive.len(),
            })
            .to_string(),
            now_ns,
        );
        Ok(plan)
    }

    /// Handles `CMD_ID_RECOVERY_ROTATE` (`0x0D79`) with monotonic `min_envelope_ver` (`ADR-0027`).
    ///
    /// Does not require the offline root seed inside `srxd`; updates the local recovery key
    /// checkpoint and returns a sorted BYOK rotation checklist without logging raw key bytes.
    pub fn handle_id_recovery_rotate(
        &self,
        req: IdRecoveryRotateReq,
    ) -> Result<IdRecoveryRotateResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let new_pk = decode_hex_32(&req.new_pk_rec_x25519_hex)?;
        if new_pk == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "new_pk_rec_x25519_hex must not be all-zero".to_owned(),
            ));
        }
        if req.active_secret_providers.len() > 256 {
            return Err(DaemonError::BadRequest(
                "active_secret_providers exceeds 256 entries".to_owned(),
            ));
        }
        if !(IDENTITY_ENVELOPE_VER_V1..=IDENTITY_ENVELOPE_VER_V2_XWING)
            .contains(&req.min_envelope_ver)
        {
            return Err(DaemonError::BadRequest(format!(
                "min_envelope_ver {} must be between {} and {}",
                req.min_envelope_ver, IDENTITY_ENVELOPE_VER_V1, IDENTITY_ENVELOPE_VER_V2_XWING
            )));
        }
        for raw in &req.active_secret_providers {
            if contains_recovery_kit_prefix(raw) {
                return Err(DaemonError::BadRequest(
                    "active_secret_providers must not contain recovery or PQC key material"
                        .to_owned(),
                ));
            }
            if raw.chars().any(is_unsafe_identity_char) {
                return Err(DaemonError::BadRequest(
                    "active_secret_providers contains unsafe control characters".to_owned(),
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains('`') {
                return Err(DaemonError::BadRequest(
                    "active_secret_providers entry must be 1..=64 safe characters without backticks"
                        .to_owned(),
                ));
            }
        }
        let (store, root) = open_initialized_identity_store(&self.config.state_dir)?;
        store
            .update_recovery_key(new_pk, req.min_envelope_ver)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        let rotation_checklist = build_recovery_rotation_checklist(&req.active_secret_providers);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"srx:id:recovery-rotate:v1\0");
        hasher.update(&root.srx_id);
        hasher.update(&new_pk);
        hasher.update(&req.min_envelope_ver.to_le_bytes());
        hasher.update(&now_ns.to_le_bytes());
        let entry_hash_hex = encode_hex(hasher.finalize().as_bytes());
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "recovery_rotate",
                "min_envelope_ver": req.min_envelope_ver,
                "checklist_len": rotation_checklist.len(),
            })
            .to_string(),
            now_ns,
        );
        Ok(IdRecoveryRotateResp {
            entry_hash_hex,
            new_pk_rec_x25519_hex: encode_hex(&new_pk),
            min_envelope_ver: req.min_envelope_ver,
            rotation_checklist,
        })
    }

    /// Handles `CMD_ID_VAULT_PURGE_CHUNK` (`0x0D7A`) for immutable Vault `4` tombstones (`ADR-0027`).
    pub fn handle_id_vault_purge_chunk(
        &self,
        req: IdVaultPurgeChunkReq,
    ) -> Result<IdVaultPurgeChunkResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        if req.vault_epoch == 0 {
            return Err(DaemonError::BadRequest(
                "vault_epoch must be non-zero".to_owned(),
            ));
        }
        let chunk_hash = decode_hex_32(&req.chunk_hash_hex)?;
        if chunk_hash == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "chunk_hash_hex must not be all-zero".to_owned(),
            ));
        }
        let (store, _root) = open_initialized_identity_store(&self.config.state_dir)?;
        store
            .record_purge_tombstone(chunk_hash, req.vault_epoch, now_ns)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let chunk_hash_hex = encode_hex(&chunk_hash);
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "vault_purge_chunk",
                "vault_epoch": req.vault_epoch,
                "chunk_prefix": &chunk_hash_hex[..12],
            })
            .to_string(),
            now_ns,
        );
        Ok(IdVaultPurgeChunkResp {
            purged: true,
            chunk_hash_hex,
            vault_epoch: req.vault_epoch,
            purged_ns: now_ns,
        })
    }

    /// Handles `CMD_ID_POLICY_APPLY` (`0x0D7B`) under Cedar `inv-16e` (`ADR-0027`).
    pub fn handle_id_policy_apply(
        &self,
        req: PolicyVaultApplyReq,
    ) -> Result<PolicyVaultApplyResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        if req.vault_epoch == 0 {
            return Err(DaemonError::BadRequest(
                "vault_epoch must be non-zero".to_owned(),
            ));
        }
        let expected_digest = decode_hex_32(&req.policy_digest_hex)?;
        if expected_digest == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "policy_digest_hex must not be all-zero".to_owned(),
            ));
        }
        let (_store, _root) = open_initialized_identity_store(&self.config.state_dir)?;
        let allowed = self.eval_identity_cedar(
            "Peer",
            "actor-peer",
            "SyncVaultWrite",
            "SyncVault",
            VaultId::SecurityPolicy.doc_id(),
            SurfaceKind::DesktopGui,
            TrustRank::OperatorSigned,
            &IdentityPolicyContext {
                sync_vault_id: Some(VaultId::SecurityPolicy.doc_id().to_owned()),
                sync_vault_kind: Some(VaultId::SecurityPolicy.as_cedar_kind().to_owned()),
                target_peer_verified: true,
                target_peer_revoked: false,
                has_approval_receipt: req.approval_receipt.is_some(),
                ..IdentityPolicyContext::default()
            },
            now_ns,
        )?;
        if !allowed {
            let code = if req.approval_receipt.is_none() {
                IdentityFailureCode::ApprovalReceiptRequired
            } else if self.axes.egress == EgressTier::AirgapLocal {
                IdentityFailureCode::AirgapBlocked
            } else {
                IdentityFailureCode::ApprovalReceiptRequired
            };
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({
                    "op": "policy_apply",
                    "ok": false,
                    "code": code.as_code(),
                    "vault_epoch": req.vault_epoch,
                })
                .to_string(),
                now_ns,
            );
            return Ok(PolicyVaultApplyResp {
                applied: false,
                vault_epoch: req.vault_epoch,
                failure_code: Some(code),
            });
        }
        let approver_pk = host_admin_key(&self.config.state_dir)?
            .verifying_key()
            .to_bytes();
        if verify_policy_vault_apply(&req, &expected_digest, &approver_pk, now_ns).is_err() {
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({
                    "op": "policy_apply",
                    "ok": false,
                    "code": IdentityFailureCode::ApprovalReceiptRequired.as_code(),
                    "vault_epoch": req.vault_epoch,
                })
                .to_string(),
                now_ns,
            );
            return Ok(PolicyVaultApplyResp {
                applied: false,
                vault_epoch: req.vault_epoch,
                failure_code: Some(IdentityFailureCode::ApprovalReceiptRequired),
            });
        }
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "policy_apply",
                "ok": true,
                "vault_epoch": req.vault_epoch,
            })
            .to_string(),
            now_ns,
        );
        Ok(PolicyVaultApplyResp {
            applied: true,
            vault_epoch: req.vault_epoch,
            failure_code: None,
        })
    }

    /// Handles `CMD_ID_FEDERATION_BIND` (`0x0D7C`) under Cedar `inv-16g` (`ADR-0031`).
    pub fn handle_id_federation_bind(
        &self,
        req: IdFederationBindReq,
    ) -> Result<IdFederationBindResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let (store, _root) = open_initialized_identity_store(&self.config.state_dir)?;
        let actor_surface = req.actor_surface.unwrap_or(SurfaceKind::DesktopGui);
        let trust_rank = trust_rank_from_u8(req.source_trust_rank);
        let allowed = self.eval_identity_cedar(
            "Peer",
            "actor-peer",
            "BindFederation",
            "Peer",
            "federation-issuer",
            actor_surface,
            trust_rank,
            &IdentityPolicyContext::default(),
            now_ns,
        )?;
        if !allowed {
            let code = if self.axes.egress == EgressTier::AirgapLocal {
                IdentityFailureCode::AirgapBlocked
            } else if actor_surface == SurfaceKind::TvKiosk {
                IdentityFailureCode::TvWriteRejected
            } else {
                IdentityFailureCode::FederationTokenInvalid
            };
            self.append_identity_audit(
                "srx-id",
                serde_json::json!({
                    "op": "federation_bind",
                    "ok": false,
                    "code": code.as_code(),
                })
                .to_string(),
                now_ns,
            );
            return Ok(IdFederationBindResp {
                bound: false,
                record: None,
                failure_code: Some(code),
            });
        }
        let now_secs = now_ns / 1_000_000_000;
        let record = match verify_oidc_jwt_with_jwks(
            &req.jwt,
            &req.jwks_json,
            &req.expected_issuer,
            &req.expected_audience,
            req.expected_did_web.as_deref(),
            now_secs,
        ) {
            Ok(rec) => rec,
            Err(_) => {
                self.append_identity_audit(
                    "srx-id",
                    serde_json::json!({
                        "op": "federation_bind",
                        "ok": false,
                        "code": IdentityFailureCode::FederationTokenInvalid.as_code(),
                    })
                    .to_string(),
                    now_ns,
                );
                return Ok(IdFederationBindResp {
                    bound: false,
                    record: None,
                    failure_code: Some(IdentityFailureCode::FederationTokenInvalid),
                });
            }
        };
        let attestation_id = decode_hex_32(&record.attestation_id_hex)?;
        store
            .record_federated_binding(&FederatedBindingRow {
                attestation_id,
                kind: record.kind,
                issuer: record.issuer.clone(),
                subject: record.subject.clone(),
                audience: record.audience.clone(),
                jwks_kid: record.jwks_kid.clone(),
                did_web: record.did_web.clone(),
                issued_ns: record.issued_ns,
                expires_ns: record.expires_ns,
                revoked: false,
            })
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "federation_bind",
                "ok": true,
                "kind": record.kind as u8,
                "attestation_prefix": &record.attestation_id_hex[..12],
            })
            .to_string(),
            now_ns,
        );
        Ok(IdFederationBindResp {
            bound: true,
            record: Some(record),
            failure_code: None,
        })
    }

    /// Handles `CMD_ID_FEDERATION_LIST` (`0x0D7D`).
    pub fn handle_id_federation_list(&self) -> Result<IdFederationListResp, DaemonError> {
        reject_dir_symlink(&self.config.state_dir)?;
        let db_path = identity_db_path(&self.config.state_dir);
        if !reject_symlink_if_exists(&db_path, IDENTITY_DB_FILENAME)? {
            return Ok(IdFederationListResp {
                bindings: Vec::new(),
            });
        }
        let store = IdentityStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let rows = store
            .list_federated_bindings()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let bindings = rows
            .into_iter()
            .map(|r| FederatedAttestationRecord {
                attestation_id_hex: encode_hex(&r.attestation_id),
                kind: r.kind,
                issuer: r.issuer,
                subject: r.subject,
                audience: r.audience,
                jwks_kid: r.jwks_kid,
                did_web: r.did_web,
                issued_ns: r.issued_ns,
                expires_ns: r.expires_ns,
                revoked: r.revoked,
            })
            .collect();
        Ok(IdFederationListResp { bindings })
    }

    /// Handles `CMD_ID_FEDERATION_REVOKE` (`0x0D7E`).
    pub fn handle_id_federation_revoke(
        &self,
        req: IdFederationRevokeReq,
    ) -> Result<IdFederationRevokeResp, DaemonError> {
        let now_ns = OsClock::now_ns(&SystemClock);
        let id = decode_hex_32(&req.attestation_id_hex)?;
        if id == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "attestation_id_hex must not be all-zero".to_owned(),
            ));
        }
        let (store, _root) = open_initialized_identity_store(&self.config.state_dir)?;
        let revoked = store
            .revoke_federated_binding(id)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let attestation_id_hex = encode_hex(&id);
        self.append_identity_audit(
            "srx-id",
            serde_json::json!({
                "op": "federation_revoke",
                "revoked": revoked,
                "attestation_prefix": &attestation_id_hex[..12],
            })
            .to_string(),
            now_ns,
        );
        Ok(IdFederationRevokeResp {
            revoked,
            attestation_id_hex,
        })
    }

    /// Handles `CMD_ID_PROFILE_LIST` (`0x0D7F`) without opening or leaking profile keys.
    pub fn handle_id_profile_list(&self) -> Result<IdProfileListResp, DaemonError> {
        reject_dir_symlink(&self.config.state_dir)?;
        let mut profiles = vec![IdentityProfileSummary {
            slug: "default".to_owned(),
            active: identity_is_active(&self.config.state_dir),
            is_default: true,
        }];
        let profiles_root = self.config.state_dir.join("profiles");
        match std::fs::symlink_metadata(&profiles_root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(DaemonError::Io(
                        "ID_PROFILE_ISOLATION_VIOLATION: profiles root must be a real directory"
                            .to_owned(),
                    ));
                }
                let mut named = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&profiles_root) {
                    for entry in entries.take(4_096).flatten() {
                        let Ok(file_name) = entry.file_name().into_string() else {
                            continue;
                        };
                        let Ok(clean) = validate_profile_slug(&file_name) else {
                            continue;
                        };
                        let path = entry.path();
                        let Ok(emeta) = std::fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if emeta.file_type().is_symlink() || !emeta.is_dir() {
                            continue;
                        }
                        named.push(IdentityProfileSummary {
                            active: identity_is_active(&path),
                            slug: clean,
                            is_default: false,
                        });
                    }
                }
                named.sort_by(|a, b| a.slug.cmp(&b.slug));
                named.truncate(255);
                profiles.extend(named);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DaemonError::Io(format!("stat profiles root: {e}")));
            }
        }
        Ok(IdProfileListResp { profiles })
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn trust_rank_from_u8_fails_closed_for_out_of_range_values() {
        assert_eq!(trust_rank_from_u8(0), TrustRank::UntrustedExternal);
        assert_eq!(trust_rank_from_u8(3), TrustRank::VerifiedArtifact);
        assert_eq!(trust_rank_from_u8(4), TrustRank::OperatorSigned);
        assert_eq!(trust_rank_from_u8(5), TrustRank::UntrustedExternal);
        assert_eq!(trust_rank_from_u8(u8::MAX), TrustRank::UntrustedExternal);
    }

    #[test]
    fn unsafe_identity_char_blocks_unicode_tags_and_variation_selectors() {
        assert!(validate_device_label("Laptop\u{E0041}", None).is_err());
        assert!(validate_device_label("Laptop\u{2060}", None).is_err());
        assert!(validate_revoke_reason(Some("lost\u{FE0F}".to_owned())).is_err());
    }

    #[test]
    fn peer_revoked_check_fails_closed_on_corrupt_existing_db()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srxd-id-rev-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let peer = [0x42u8; 32];
        // Non-existent DB means identity is inactive -> not revoked.
        assert!(!is_identity_peer_revoked(&dir, &peer));
        // Corrupt existing DB must fail closed (treated as revoked).
        std::fs::write(identity_db_path(&dir), b"not-a-valid-sqlite-db")?;
        assert!(is_identity_peer_revoked(&dir, &peer));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
