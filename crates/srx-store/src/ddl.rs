//! Normative SQLite pragmas and `user_version = 1` `STRICT` DDL (`specs/kernel.md` Sections 3.2 & 6.1).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::KernelError;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sidecar_file(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_sidecars(base: &Path) -> Result<(), KernelError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_file(base, suffix);
        if let Ok(meta) = std::fs::symlink_metadata(&sidecar)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(KernelError::Storage(format!(
                "sqlite sidecar '{}' must be a regular non-symlink file",
                sidecar.display()
            )));
        }
    }
    Ok(())
}

fn resolve_and_check_db_path(path: &Path) -> Result<PathBuf, KernelError> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(KernelError::Storage(
            "db path must be non-empty without traversal, control, or BiDi characters".to_owned(),
        ));
    }
    reject_sidecars(path)?;
    let resolved = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                canon_parent.join(name)
            } else {
                path.to_path_buf()
            }
        }
        _ => path.to_path_buf(),
    };
    reject_sidecars(&resolved)?;
    Ok(resolved)
}

/// Restricts existing SQLite sidecars (`-wal`, `-shm`, `-journal`) to mode `0600` via open FD.
#[cfg(unix)]
pub(crate) fn chmod_sidecars_0600_nofollow(path: &Path) -> Result<(), KernelError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let resolved = resolve_and_check_db_path(path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_file(&resolved, suffix);
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&sidecar)
        {
            Ok(file) => {
                let meta = file.metadata().map_err(|e| {
                    KernelError::Storage(format!("stat sidecar '{}': {e}", sidecar.display()))
                })?;
                if !meta.file_type().is_file() {
                    return Err(KernelError::Storage(format!(
                        "sqlite sidecar '{}' is not a regular file",
                        sidecar.display()
                    )));
                }
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        KernelError::Storage(format!(
                            "set_permissions 0600 on sidecar '{}' failed: {e}",
                            sidecar.display()
                        ))
                    })?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "open sidecar '{}' nofollow failed: {e}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn chmod_sidecars_0600_nofollow(_path: &Path) -> Result<(), KernelError> {
    Ok(())
}

/// Opens a SQLite database file while rejecting a symlinked leaf file (`SQLITE_OPEN_NOFOLLOW`),
/// symlinked `-wal`/`-shm` sidecars, and enforcing mode `0600` on Unix.
/// Canonicalizes the parent directory first so OS symlinks such as macOS `/var -> /private/var` succeed.
pub(crate) fn open_db_nofollow(path: &Path) -> Result<Connection, KernelError> {
    let resolved = resolve_and_check_db_path(path)?;
    let mut pre_meta: Option<std::fs::Metadata> = None;
    match std::fs::symlink_metadata(&resolved) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(KernelError::Storage(format!(
                    "db path '{}' must be a regular non-symlink file",
                    resolved.display()
                )));
            }
            pre_meta = Some(meta);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(KernelError::Storage(format!(
                "stat db path '{}' failed: {e}",
                resolved.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let open_existing_regular = |path: &Path| -> Result<std::fs::File, KernelError> {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|e| {
                    KernelError::Storage(format!(
                        "open db nofollow '{}' failed: {e}",
                        path.display()
                    ))
                })?;
            let meta = file.metadata().map_err(|e| {
                KernelError::Storage(format!("stat open db '{}' failed: {e}", path.display()))
            })?;
            if !meta.file_type().is_file() {
                return Err(KernelError::Storage(format!(
                    "db path '{}' must be a regular non-symlink file",
                    path.display()
                )));
            }
            if let Some(prev) = &pre_meta
                && (meta.dev() != prev.dev() || meta.ino() != prev.ino())
            {
                return Err(KernelError::Storage(format!(
                    "db path '{}' changed during open (TOCTOU detected)",
                    path.display()
                )));
            }
            Ok(file)
        };
        let file = if pre_meta.is_none() {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&resolved)
            {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => open_existing_regular(&resolved)?,
                Err(e) => {
                    return Err(KernelError::Storage(format!(
                        "create db '{}' failed: {e}",
                        resolved.display()
                    )));
                }
            }
        } else {
            open_existing_regular(&resolved)?
        };
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                KernelError::Storage(format!(
                    "set_permissions 0600 on '{}' failed: {e}",
                    resolved.display()
                ))
            })?;
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    reject_sidecars(&resolved)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Connection::open_with_flags(&resolved, flags)
        .map_err(|e| KernelError::Storage(format!("open db failed: {e}")))
}

/// Opens an existing SQLite database strictly read-only while rejecting symlinked leaf files
/// and symlinked `-wal`/`-shm`/`-journal` sidecars.
/// Canonicalizes the parent directory first so OS symlinks such as macOS `/var -> /private/var` succeed.
pub(crate) fn open_db_read_only_nofollow(path: &Path) -> Result<Connection, KernelError> {
    let resolved = resolve_and_check_db_path(path)?;
    let meta = std::fs::symlink_metadata(&resolved)
        .map_err(|e| KernelError::Storage(format!("stat db path failed: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KernelError::Storage(format!(
            "db path '{}' must be a regular non-symlink file",
            resolved.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&resolved)
            .map_err(|e| {
                KernelError::Storage(format!(
                    "open read-only db nofollow '{}' failed: {e}",
                    resolved.display()
                ))
            })?;
        let open_meta = file.metadata().map_err(|e| {
            KernelError::Storage(format!(
                "stat read-only db '{}' failed: {e}",
                resolved.display()
            ))
        })?;
        if !open_meta.file_type().is_file()
            || open_meta.dev() != meta.dev()
            || open_meta.ino() != meta.ino()
        {
            return Err(KernelError::Storage(format!(
                "db path '{}' changed or is non-regular during read-only open",
                resolved.display()
            )));
        }
    }
    reject_sidecars(&resolved)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Connection::open_with_flags(&resolved, flags)
        .map_err(|e| KernelError::Storage(format!("open db read-only failed: {e}")))
}

/// Active `srx-kernel.db` schema version for `v0.1.0`.
pub const KERNEL_V1_USER_VERSION: u32 = 1;

/// `srx-kernel.db` schema version for `v0.2.0` (LLM lease, account, bot, and loop tables).
pub const KERNEL_V2_USER_VERSION: u32 = 2;

/// `srx-kernel.db` schema version for `v0.3.0` (`sync_queue` offline mutation table).
pub const KERNEL_V3_USER_VERSION: u32 = 3;

/// `srx-kernel.db` schema version for `v0.4.0` (`cache_ledger`, `cloud_leases`, `debug_hypotheses`, `debug_probes`).
pub const KERNEL_V4_USER_VERSION: u32 = 4;

/// `srx-kernel.db` schema version for `ADR-0015` unified plugin trust tables (`FF-168`).
pub const KERNEL_V5_USER_VERSION: u32 = 5;

/// `srx-kernel.db` schema version for `ADR-0017` air-gap replay and quarantine tables.
pub const KERNEL_V6_USER_VERSION: u32 = 6;

/// `srx-kernel.db` schema version for compute- and inference-mesh trust and lease origin (`design/mesh.md`).
pub const KERNEL_V7_USER_VERSION: u32 = 7;

/// `srx-kernel.db` schema version for non-rewindable `org_policy_state` (`SEAM-03`).
pub const KERNEL_V8_USER_VERSION: u32 = 8;

/// `srx-kernel.db` schema version for `llm_account_quota_state` (`QUOTA_POOL_V1`).
pub const KERNEL_V9_USER_VERSION: u32 = 9;

/// `srx-kernel.db` schema version for OpenCode session tool bindings and diff-comment scoping (`OPENCODE_SYNC_V1`).
pub const KERNEL_V10_USER_VERSION: u32 = 10;

/// `srx-kernel.db` schema version for `v0.2.0` PTC suspend/resume checkpoints (`CapFlags::PTC_V2`).
pub const KERNEL_V11_USER_VERSION: u32 = 11;

/// Active `srx-kernel.db` schema version (`user_version = 11`).
pub const KERNEL_SCHEMA_VERSION: u32 = KERNEL_V11_USER_VERSION;

/// Expected total user table count in `srx-kernel.db` at `user_version = 2` (`46 + 6`).
pub const KERNEL_V2_TABLE_COUNT: usize = 52;

/// Expected total user table count in `srx-kernel.db` at `user_version = 3` (`52 + 1`).
pub const KERNEL_V3_TABLE_COUNT: usize = 53;

/// Expected total user table count in `srx-kernel.db` at `user_version = 4` (`53 + 4`).
pub const KERNEL_V4_TABLE_COUNT: usize = 57;

/// Expected total user table count in `srx-kernel.db` at `user_version = 5` (`57 + 5`).
pub const KERNEL_V5_TABLE_COUNT: usize = 62;

/// Expected total user table count in `srx-kernel.db` at `user_version = 6` (`62 + 2`).
pub const KERNEL_V6_TABLE_COUNT: usize = 64;

/// Expected total user table count in `srx-kernel.db` at `user_version = 7` (`64 + 1`).
pub const KERNEL_V7_TABLE_COUNT: usize = 65;

/// Expected total user table count in `srx-kernel.db` at `user_version = 8` (`65 + 1`).
pub const KERNEL_V8_TABLE_COUNT: usize = 66;

/// Expected total user table count in `srx-kernel.db` at `user_version = 9` (`66 + 1`).
pub const KERNEL_V9_TABLE_COUNT: usize = 67;

/// Expected total user table count in `srx-kernel.db` at `user_version = 10` (`67`, additive columns + index).
pub const KERNEL_V10_TABLE_COUNT: usize = 67;

/// Expected total user table count in `srx-kernel.db` at `user_version = 11` (`67 + 1`).
pub const KERNEL_V11_TABLE_COUNT: usize = 68;

/// `v1 -> v2` `ALTER TABLE` statements and additive `v0.2.0` `STRICT` tables.
pub const KERNEL_V2_DDL: &str = r#"
ALTER TABLE resource_grants ADD COLUMN granted_ns INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resource_grants ADD COLUMN pid INTEGER NULL CHECK (pid IS NULL OR pid > 0);
ALTER TABLE resource_grants ADD COLUMN state TEXT NOT NULL DEFAULT 'Active' CHECK (state IN ('Active','Revoking','Released'));
ALTER TABLE resource_grants ADD COLUMN single_gpu_cap INTEGER NOT NULL DEFAULT 1 CHECK (single_gpu_cap IN (0, 1));
ALTER TABLE llm_accounts ADD COLUMN reason_code TEXT NULL;
ALTER TABLE llm_accounts ADD COLUMN consecutive_faults INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_faults >= 0);
ALTER TABLE llm_accounts ADD COLUMN retry_wall_ms INTEGER NOT NULL DEFAULT 0 CHECK (retry_wall_ms >= 0);
ALTER TABLE llm_accounts ADD COLUMN weight INTEGER NOT NULL DEFAULT 1 CHECK (weight >= 1);

CREATE TABLE IF NOT EXISTS taste_diff_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    diff_digest BLOB NOT NULL CHECK (length(diff_digest) = 32),
    outcome TEXT NOT NULL CHECK (outcome IN ('Accepted','Edited','Rejected')),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bot_triggers (
    trigger_id BLOB PRIMARY KEY CHECK (length(trigger_id) = 16),
    bot_id TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('webhook','schedule','slack','linear','github')),
    filter_expr TEXT NOT NULL,
    autonomy_mode INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bot_memory_index (
    entry_id BLOB PRIMARY KEY CHECK (length(entry_id) = 16),
    bot_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    content_sha256 BLOB NOT NULL CHECK (length(content_sha256) = 32),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS file_edit_intents (
    intent_id BLOB PRIMARY KEY CHECK (length(intent_id) = 16),
    worktree_id BLOB NOT NULL CHECK (length(worktree_id) = 16),
    rel_path TEXT NOT NULL,
    holder_session_id BLOB NOT NULL CHECK (length(holder_session_id) = 16),
    intent_kind TEXT NOT NULL CHECK (intent_kind IN ('Read','Edit','Refactor')),
    expires_ns INTEGER NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_file_edit_intents_wt_exp
ON file_edit_intents (worktree_id, expires_ns);

CREATE TABLE IF NOT EXISTS unified_loop_runs (
    task_key TEXT PRIMARY KEY,
    snapshot_json TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation BETWEEN 1 AND 50),
    terminal INTEGER NOT NULL DEFAULT 0 CHECK (terminal IN (0, 1)),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS local_usage_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    source_tool TEXT NOT NULL CHECK (source_tool IN ('claude','codex','opencode','muse')),
    session_key TEXT NOT NULL,
    model_id TEXT NOT NULL,
    input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
    output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
    cache_read_tokens INTEGER NOT NULL CHECK (cache_read_tokens >= 0),
    estimated_usd_micros INTEGER NOT NULL CHECK (estimated_usd_micros >= 0),
    redacted_summary TEXT NOT NULL,
    recorded_ns INTEGER NOT NULL,
    UNIQUE (source_tool, session_key, recorded_ns)
) STRICT;
"#;

/// Partial unique index enforcing at most one heavy GPU lease (`> 512 MiB`) on capped hosts.
pub const KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL: &str = r#"
CREATE UNIQUE INDEX idx_resource_grants_single_heavy_gpu
ON resource_grants(single_gpu_cap)
WHERE single_gpu_cap = 1 AND gpu_vram_bytes > 536870912 AND state IN ('Active','Revoking');
"#;

/// `v2 -> v3` additive `STRICT` `sync_queue` table (`specs/kernel.md` Section 3.11, `W-13`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the `VACUUM INTO` backup intact.
pub const KERNEL_V3_DDL: &str = r#"
CREATE TABLE sync_queue (
    queue_id BLOB PRIMARY KEY CHECK (length(queue_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    target_kind TEXT NOT NULL CHECK (length(target_kind) > 0 AND length(target_kind) <= 64),
    payload_digest BLOB NOT NULL CHECK (length(payload_digest) = 32),
    payload_json TEXT NOT NULL DEFAULT '{}' CHECK (length(payload_json) <= 65536),
    conflict_policy TEXT NOT NULL CHECK (conflict_policy IN ('Ours','Theirs','BranchIsolate','PromptHuman')),
    state TEXT NOT NULL CHECK (state IN ('Pending','Synced','Conflict','Quarantined')),
    created_ns INTEGER NOT NULL,
    synced_ns INTEGER NULL
) STRICT;

CREATE INDEX idx_sync_queue_state ON sync_queue (state, created_ns);
"#;

/// `v3 -> v4` additive `STRICT` tables (`specs/kernel.md`, `FF-120`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the `VACUUM INTO` backup intact.
pub const KERNEL_V4_DDL: &str = r#"
CREATE TABLE cache_ledger (
    target_id TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    owner_marker TEXT NOT NULL CHECK (owner_marker = 'srx-compute-v1'),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    last_used_ns INTEGER NOT NULL,
    PRIMARY KEY (target_id, cache_key)
) STRICT;

CREATE INDEX idx_cache_ledger_last_used ON cache_ledger (last_used_ns);

CREATE TABLE cloud_leases (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    client_token TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    instance_id TEXT NULL,
    region TEXT NOT NULL,
    spend_cap_micro_usd INTEGER NOT NULL CHECK (spend_cap_micro_usd >= 0),
    state TEXT NOT NULL CHECK (state IN ('provisioning','active','reaping','terminated')),
    reap_attempts INTEGER NOT NULL DEFAULT 0 CHECK (reap_attempts >= 0),
    started_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_cloud_leases_state_expires ON cloud_leases (state, expires_ns);

CREATE TABLE debug_hypotheses (
    hypothesis_id BLOB PRIMARY KEY CHECK (length(hypothesis_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    statement TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open','confirmed','refuted')),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_debug_hypotheses_session ON debug_hypotheses (session_id, updated_ns);

CREATE TABLE debug_probes (
    probe_id BLOB PRIMARY KEY CHECK (length(probe_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    file_id TEXT NOT NULL,
    line_no INTEGER NOT NULL CHECK (line_no >= 1),
    is_source_marker INTEGER NOT NULL CHECK (is_source_marker IN (0, 1)),
    marker_digest BLOB NULL CHECK (marker_digest IS NULL OR length(marker_digest) = 32),
    removed INTEGER NOT NULL DEFAULT 0 CHECK (removed IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_debug_probes_session ON debug_probes (session_id, removed);
"#;

/// `v4 -> v5` additive `STRICT` plugin trust tables (`ADR-0015`, `FF-168`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the `VACUUM INTO` backup intact.
pub const KERNEL_V5_DDL: &str = r#"
CREATE TABLE plugins_installed (
    plugin_id TEXT PRIMARY KEY CHECK (length(plugin_id) > 0 AND length(plugin_id) <= 128),
    bundle_cas_digest TEXT NOT NULL CHECK (length(bundle_cas_digest) > 0),
    manifest_jcs_sha256 TEXT NOT NULL CHECK (length(manifest_jcs_sha256) > 0),
    scope TEXT NOT NULL CHECK (scope IN ('BuiltIn','UserGlobal','TrustedRepoHead','OrgMdm')),
    state TEXT NOT NULL CHECK (state IN ('Staged','Verified','Dormant','PendingApproval','Active','Draining','Disabled','Quarantined','Revoked','Uninstalling','Purged')),
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    license_spdx TEXT NOT NULL CHECK (length(license_spdx) > 0),
    source_uri TEXT NOT NULL,
    tap_id TEXT NULL,
    signer_key_pin TEXT NULL,
    transpiler_meta_jcs TEXT NULL,
    installed_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_plugins_installed_state ON plugins_installed (state);
CREATE INDEX idx_plugins_installed_digest ON plugins_installed (bundle_cas_digest);

CREATE TABLE plugin_repo_approvals (
    repo_root_hash BLOB NOT NULL CHECK (length(repo_root_hash) = 32),
    plugin_id TEXT NOT NULL CHECK (length(plugin_id) > 0 AND length(plugin_id) <= 128),
    bundle_cas_digest TEXT NOT NULL CHECK (length(bundle_cas_digest) > 0),
    capability_set_sha256 TEXT NOT NULL CHECK (length(capability_set_sha256) > 0),
    signer_key_pin TEXT NULL,
    approval_surface TEXT NOT NULL CHECK (length(approval_surface) > 0),
    approved_by TEXT NOT NULL CHECK (length(approved_by) > 0),
    approved_ns INTEGER NOT NULL,
    PRIMARY KEY (repo_root_hash, plugin_id)
) STRICT;

CREATE TABLE plugin_revocations (
    target_kind TEXT NOT NULL CHECK (target_kind IN ('PluginId','BundleDigest','SignerKeyPin')),
    target_value TEXT NOT NULL CHECK (length(target_value) > 0),
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    reason TEXT NOT NULL,
    tap_id TEXT NOT NULL,
    revoked_at_ns INTEGER NOT NULL,
    expires_ns INTEGER NULL,
    CHECK (target_kind <> 'BundleDigest' OR expires_ns IS NULL),
    PRIMARY KEY (target_kind, target_value)
) STRICT;

CREATE INDEX idx_plugin_revocations_epoch ON plugin_revocations (epoch);

CREATE TABLE plugin_health (
    plugin_id TEXT NOT NULL CHECK (length(plugin_id) > 0 AND length(plugin_id) <= 128),
    bundle_cas_digest TEXT NOT NULL CHECK (length(bundle_cas_digest) > 0),
    crash_count INTEGER NOT NULL DEFAULT 0 CHECK (crash_count >= 0),
    window_start_ns INTEGER NOT NULL,
    last_fault_ns INTEGER NOT NULL,
    quarantined_ns INTEGER NULL,
    last_reason TEXT NULL,
    PRIMARY KEY (plugin_id, bundle_cas_digest)
) STRICT;

CREATE TABLE plugin_taps (
    tap_id TEXT PRIMARY KEY CHECK (length(tap_id) > 0 AND length(tap_id) <= 128),
    root_version INTEGER NOT NULL CHECK (root_version >= 1),
    snapshot_version INTEGER NOT NULL CHECK (snapshot_version >= 1),
    timestamp_version INTEGER NOT NULL CHECK (timestamp_version >= 1),
    crl_epoch INTEGER NOT NULL CHECK (crl_epoch >= 0),
    last_verified_ns INTEGER NOT NULL,
    crl_expires_ns INTEGER NOT NULL,
    trust_root_sha256 TEXT NOT NULL CHECK (length(trust_root_sha256) > 0)
) STRICT;
"#;

/// Additive `v5 -> v6` non-rewindable air-gap replay and quarantine tables (`ADR-0017`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the `VACUUM INTO` backup intact.
pub const KERNEL_V6_DDL: &str = r#"
CREATE TABLE consumed_receipts (
    receipt_id TEXT PRIMARY KEY CHECK (length(receipt_id) > 0 AND length(receipt_id) <= 128),
    manifest_commitment_hex TEXT NOT NULL CHECK (length(manifest_commitment_hex) = 96),
    issuer_key_id TEXT NOT NULL CHECK (length(issuer_key_id) > 0 AND length(issuer_key_id) <= 128),
    consumed_unix_ns INTEGER NOT NULL CHECK (consumed_unix_ns > 0)
) STRICT;

CREATE TRIGGER trg_consumed_receipts_no_update BEFORE UPDATE ON consumed_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db consumed_receipts is append-only');
END;

CREATE TRIGGER trg_consumed_receipts_no_delete BEFORE DELETE ON consumed_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db consumed_receipts is append-only');
END;

CREATE TABLE quarantine_imports (
    import_id TEXT PRIMARY KEY CHECK (length(import_id) > 0 AND length(import_id) <= 128),
    bundle_id TEXT NOT NULL CHECK (length(bundle_id) > 0 AND length(bundle_id) <= 128),
    lane INTEGER NOT NULL CHECK (lane IN (1, 2, 3)),
    state TEXT NOT NULL CHECK (state IN ('Staged','Verified','Promoted','Discarded','Failed')),
    crl_epoch INTEGER NOT NULL CHECK (crl_epoch >= 0),
    byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
    created_unix_ns INTEGER NOT NULL CHECK (created_unix_ns > 0),
    updated_unix_ns INTEGER NOT NULL CHECK (updated_unix_ns > 0)
) STRICT;

CREATE INDEX idx_quarantine_imports_state ON quarantine_imports (state);
"#;

/// Additive `v6 -> v7` compute- and inference-mesh lease provenance and peer trust table (`design/mesh.md`).
pub const KERNEL_V7_DDL: &str = r#"
ALTER TABLE resource_grants
    ADD COLUMN lease_origin INTEGER NOT NULL DEFAULT 0 CHECK (lease_origin IN (0, 1, 2));

CREATE TABLE mesh_peer_trust (
    device_id BLOB PRIMARY KEY
        CHECK (length(device_id) = 16)
        REFERENCES paired_devices(device_id) ON DELETE RESTRICT,
    trust_tier INTEGER NOT NULL CHECK (trust_tier IN (1, 2)),
    allow_compute INTEGER NOT NULL DEFAULT 0 CHECK (allow_compute IN (0, 1)),
    allow_infer INTEGER NOT NULL DEFAULT 0 CHECK (allow_infer IN (0, 1)),
    max_cache_mib INTEGER NOT NULL DEFAULT 16384 CHECK (max_cache_mib >= 0),
    updated_ns INTEGER NOT NULL
) STRICT;
"#;

/// Additive `v7 -> v8` non-rewindable `org_policy_state` table (`SEAM-03`, `specs/kernel.md` §3.2.5).
pub const KERNEL_V8_DDL: &str = r#"
CREATE TABLE org_policy_state (
    org_scope TEXT PRIMARY KEY CHECK (length(org_scope) > 0 AND length(org_scope) <= 128),
    signer_set_epoch INTEGER NOT NULL CHECK (signer_set_epoch >= 0),
    policy_epoch INTEGER NOT NULL CHECK (policy_epoch >= 0),
    not_after_ns INTEGER NOT NULL,
    max_wall_ns INTEGER NOT NULL CHECK (max_wall_ns >= 0),
    elapsed_wall_ns INTEGER NOT NULL DEFAULT 0 CHECK (elapsed_wall_ns >= 0),
    freeze_active INTEGER NOT NULL DEFAULT 0 CHECK (freeze_active IN (0, 1)),
    freeze_epoch INTEGER NOT NULL DEFAULT 0 CHECK (freeze_epoch >= 0),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_org_policy_state_no_delete BEFORE DELETE ON org_policy_state
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state is non-rewindable');
END;
"#;

/// Additive `v8 -> v9` `llm_account_quota_state` table and unique `(provider, handle_label)` index.
pub const KERNEL_V9_DDL: &str = r#"
DELETE FROM llm_prefix_pins
WHERE account_id IN (
    SELECT account_id FROM llm_accounts
    WHERE rowid NOT IN (
        SELECT MAX(rowid) FROM llm_accounts GROUP BY provider, handle_label
    )
);
DELETE FROM llm_accounts
WHERE rowid NOT IN (
    SELECT MAX(rowid) FROM llm_accounts GROUP BY provider, handle_label
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_llm_accounts_provider_label
    ON llm_accounts(provider, handle_label);

CREATE TABLE llm_account_quota_state (
    account_id BLOB NOT NULL CHECK (length(account_id) = 16) REFERENCES llm_accounts(account_id) ON DELETE CASCADE,
    window_kind TEXT NOT NULL CHECK (window_kind IN ('burst','rolling_5h','rolling_7d','rolling_30d')),
    billing_class TEXT NOT NULL DEFAULT 'quota_pack' CHECK (billing_class IN ('local_free','quota_pack','metered_payg','enterprise_zdr')),
    trust_ring TEXT NOT NULL DEFAULT 'personal' CHECK (trust_ring IN ('local','org_zdr','personal','mesh')),
    source TEXT NOT NULL DEFAULT 'official_header' CHECK (source IN ('official_header','local_ledger','reconciled')),
    draining INTEGER NOT NULL DEFAULT 0 CHECK (draining IN (0, 1)),
    limit_requests INTEGER NULL CHECK (limit_requests IS NULL OR limit_requests >= 0),
    remaining_requests INTEGER NULL CHECK (remaining_requests IS NULL OR remaining_requests >= 0),
    limit_tokens INTEGER NULL CHECK (limit_tokens IS NULL OR limit_tokens >= 0),
    remaining_tokens INTEGER NULL CHECK (remaining_tokens IS NULL OR remaining_tokens >= 0),
    reset_at_ns INTEGER NULL,
    reason_code TEXT NULL,
    consecutive_faults INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_faults >= 0),
    weight INTEGER NOT NULL DEFAULT 1 CHECK (weight >= 1),
    pool_epoch INTEGER NOT NULL DEFAULT 0 CHECK (pool_epoch >= 0),
    header_parse_fallbacks INTEGER NOT NULL DEFAULT 0 CHECK (header_parse_fallbacks >= 0),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (account_id, window_kind)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_llm_account_quota_updated
    ON llm_account_quota_state(updated_ns DESC);
"#;

/// `v9 -> v10` additive columns on `sessions` and `diff_annotations` (`OPENCODE_SYNC_V1`).
pub const KERNEL_V10_DDL: &str = r#"
ALTER TABLE sessions ADD COLUMN worktree_id TEXT NULL;
ALTER TABLE sessions ADD COLUMN terminal_session_id TEXT NULL;
ALTER TABLE sessions ADD COLUMN browser_profile_id TEXT NULL;
ALTER TABLE diff_annotations ADD COLUMN session_id BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16);
ALTER TABLE diff_annotations ADD COLUMN worktree_id TEXT NULL;

CREATE INDEX IF NOT EXISTS idx_diff_annotations_session_worktree
    ON diff_annotations (session_id, worktree_id);
"#;

/// `v10 -> v11` encrypted `CAS` checkpoint ledger for `v0.2.0` PTC suspend/resume (`CapFlags::PTC_V2`).
pub const KERNEL_V11_DDL: &str = r#"
CREATE TABLE ptc_checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    exec_id INTEGER NOT NULL,
    resume_seq INTEGER NOT NULL CHECK (resume_seq >= 0),
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    aead_nonce BLOB NOT NULL CHECK (length(aead_nonce) = 12),
    approval_nonce BLOB NOT NULL CHECK (length(approval_nonce) = 32),
    head_oid TEXT NOT NULL,
    touched_digests_json TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    consumed_ns INTEGER NULL
) STRICT;

CREATE INDEX idx_ptc_checkpoints_session_active
    ON ptc_checkpoints (session_id, consumed_ns);

CREATE INDEX idx_ptc_checkpoints_expires
    ON ptc_checkpoints (expires_ns);
"#;

/// Opens connection pragmas mandated by `specs/kernel.md` Section 3.1.
pub fn apply_pragmas(
    conn: &Connection,
    cache_kib: u32,
    is_memory: bool,
) -> Result<(), KernelError> {
    conn.execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(|e| KernelError::Storage(format!("pragma setup failed: {e}")))?;
    if !is_memory {
        // SQLite can return SQLITE_BUSY during the initial DELETE -> WAL header transition
        // across concurrent first-open connections regardless of busy_timeout.
        let mut last_err = None;
        for attempt in 0..100u32 {
            match conn.execute_batch("PRAGMA journal_mode = WAL;") {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    let is_busy = matches!(
                        e,
                        rusqlite::Error::SqliteFailure(ref err, _)
                            if err.code == rusqlite::ErrorCode::DatabaseBusy
                                || err.code == rusqlite::ErrorCode::DatabaseLocked
                    );
                    if is_busy && attempt < 99 {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        last_err = Some(e);
                        continue;
                    }
                    last_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = last_err {
            return Err(KernelError::Storage(format!("pragma setup failed: {e}")));
        }
    }
    let sql = format!(
        "PRAGMA foreign_keys = ON;\n\
         PRAGMA temp_store = MEMORY;\n\
         PRAGMA cache_size = -{cache_kib};\n\
         PRAGMA mmap_size = 0;\n\
         PRAGMA trusted_schema = OFF;\n\
         PRAGMA synchronous = FULL;\n"
    );
    conn.execute_batch(&sql)
        .map_err(|e| KernelError::Storage(format!("pragma setup failed: {e}")))
}

/// Exact 46 `user_version = 1` `STRICT` tables for `srx-kernel.db`.
pub const KERNEL_V1_DDL: &str = r#"
CREATE TABLE schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE dag_nodes (
    task_id BLOB PRIMARY KEY CHECK (length(task_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'Pending','Ready','Leased','Succeeded','Failed','Quarantined','Cancelled','Skipped'
    )),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    rework_of BLOB NULL REFERENCES dag_nodes(task_id),
    max_generations INTEGER NOT NULL CHECK (max_generations >= 1),
    max_attempts_per_generation INTEGER NOT NULL CHECK (max_attempts_per_generation >= 1),
    priority INTEGER NOT NULL CHECK (priority IN (1, 2, 3)),
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_dag_nodes_campaign_state ON dag_nodes (campaign_id, state, priority DESC, created_ns ASC);

CREATE TABLE dag_edges (
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    from_task BLOB NOT NULL REFERENCES dag_nodes(task_id),
    to_task BLOB NOT NULL REFERENCES dag_nodes(task_id),
    kind TEXT NOT NULL CHECK (kind IN ('DependsOn','BlocksMerge','ReworkOf','TriggeredBy')),
    created_ns INTEGER NOT NULL,
    PRIMARY KEY (from_task, to_task, kind),
    CHECK (from_task <> to_task)
) STRICT;

CREATE TABLE idempotency_keys (
    idempotency_key BLOB PRIMARY KEY CHECK (length(idempotency_key) = 16),
    request_sha256 BLOB NOT NULL CHECK (length(request_sha256) = 32),
    task_id BLOB NOT NULL REFERENCES dag_nodes(task_id),
    generation INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_idempotency_expires ON idempotency_keys (expires_ns);

CREATE TABLE task_leases (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    task_id BLOB NOT NULL REFERENCES dag_nodes(task_id),
    worker_id BLOB NOT NULL CHECK (length(worker_id) = 16),
    parent_dispatch_id BLOB NULL CHECK (parent_dispatch_id IS NULL OR length(parent_dispatch_id) = 16),
    nesting_depth INTEGER NOT NULL DEFAULT 0 CHECK (nesting_depth BETWEEN 0 AND 4),
    worker_lifecycle TEXT NOT NULL DEFAULT 'Active' CHECK (worker_lifecycle IN ('Active','EndedResumable','DestroyedConfirmed')),
    target_host_id TEXT NULL,
    generation INTEGER NOT NULL,
    fencing_token INTEGER NOT NULL UNIQUE,
    acquired_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    heartbeat_ns INTEGER NOT NULL,
    released_ns INTEGER NULL
) STRICT;

CREATE UNIQUE INDEX uq_task_leases_active
    ON task_leases (task_id)
    WHERE released_ns IS NULL;

CREATE TABLE worker_health (
    worker_id BLOB PRIMARY KEY CHECK (length(worker_id) = 16),
    role TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('Idle','Active','Backoff','Quarantined','Evicted')),
    crash_timestamps_json TEXT NOT NULL,
    backoff_step INTEGER NOT NULL DEFAULT 0 CHECK (backoff_step BETWEEN 0 AND 3),
    next_eligible_ns INTEGER NOT NULL DEFAULT 0,
    quarantine_reason TEXT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE holistic_checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    parent_checkpoint_id BLOB NULL REFERENCES holistic_checkpoints(checkpoint_id),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    worktree_oid BLOB NOT NULL CHECK (length(worktree_oid) = 32),
    session_log_offset INTEGER NOT NULL CHECK (session_log_offset >= 0),
    sqlite_snapshot_id TEXT NOT NULL,
    db_branch_json TEXT NULL,
    effect_class TEXT NOT NULL CHECK (effect_class IN ('Reversible','NonReversible')),
    phase TEXT NOT NULL CHECK (phase IN ('Preparing','Committed','RollingBack','Reverted','Degraded')),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_checkpoints_phase ON holistic_checkpoints (phase, updated_ns);

CREATE TABLE audit_outbox (
    outbox_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    category TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_jcs TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    mirrored_ns INTEGER NULL
) STRICT;

CREATE INDEX idx_outbox_unmirrored ON audit_outbox (mirrored_ns, outbox_seq) WHERE mirrored_ns IS NULL;

CREATE TABLE inbox_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    source TEXT NOT NULL CHECK (source IN ('ScheduledBrief','Webhook','McpPush','VcsEvent','LocalTimer')),
    sender_id TEXT NOT NULL,
    tainted_external INTEGER NOT NULL CHECK (tainted_external IN (0, 1)),
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    payload_ref TEXT NOT NULL,
    incident_alert_json TEXT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN ('Accepted','AwaitingApproval','Denied','Deduplicated','Expired')),
    expires_ns INTEGER NOT NULL,
    received_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE resource_grants (
    grant_id BLOB PRIMARY KEY CHECK (length(grant_id) = 16),
    holder_id BLOB NOT NULL CHECK (length(holder_id) = 16),
    effective_priority INTEGER NOT NULL CHECK (effective_priority IN (0, 1, 2, 3)),
    cpu_rss_bytes INTEGER NOT NULL CHECK (cpu_rss_bytes >= 0),
    gpu_vram_bytes INTEGER NOT NULL CHECK (gpu_vram_bytes >= 0),
    codec_slots INTEGER NOT NULL CHECK (codec_slots >= 0),
    parent_grant_id BLOB NULL REFERENCES resource_grants(grant_id),
    expires_ns INTEGER NOT NULL,
    soft_unload_sent_ns INTEGER NULL
) STRICT;

CREATE TABLE rule_rejection_counts (
    signature_sha256 BLOB PRIMARY KEY CHECK (length(signature_sha256) = 32),
    rule_hint TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL CHECK (occurrence_count >= 1),
    promoted_rule_id TEXT NULL,
    last_seen_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE rolling_clean_window (
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    task_id BLOB NOT NULL CHECK (length(task_id) = 16),
    clean INTEGER NOT NULL CHECK (clean IN (0, 1)),
    completed_ns INTEGER NOT NULL,
    PRIMARY KEY (campaign_id, task_id)
) STRICT;

CREATE TABLE sessions (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    parent_session_id BLOB NULL CHECK (parent_session_id IS NULL OR length(parent_session_id) = 16),
    project_id BLOB NULL CHECK (project_id IS NULL OR length(project_id) = 16),
    repo_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    autonomy_mode TEXT NOT NULL,
    agent_mode TEXT NOT NULL DEFAULT 'Build' CHECK (agent_mode IN ('Build','Plan','General','Explore')),
    sandbox_tier TEXT NOT NULL,
    egress_tier TEXT NOT NULL,
    tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
    archived_ns INTEGER NULL,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE session_nodes (
    node_id BLOB PRIMARY KEY CHECK (length(node_id) = 16),
    session_id BLOB NOT NULL REFERENCES sessions(session_id),
    parent_node_id BLOB NULL REFERENCES session_nodes(node_id),
    turn_index INTEGER NOT NULL CHECK (turn_index >= 0),
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
    payload_cas BLOB NOT NULL CHECK (length(payload_cas) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE file_turn_checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    turn_index INTEGER NOT NULL CHECK (turn_index >= 0),
    file_path TEXT NOT NULL,
    pre_image_cas BLOB NOT NULL CHECK (length(pre_image_cas) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE cas_pins (
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    owner_kind TEXT NOT NULL,
    owner_id BLOB NOT NULL CHECK (length(owner_id) = 16),
    pinned_ns INTEGER NOT NULL,
    PRIMARY KEY (digest, owner_kind, owner_id)
) STRICT;

CREATE TABLE pre_compress_snapshots (
    snapshot_id BLOB PRIMARY KEY CHECK (length(snapshot_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    invariants_json TEXT NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE llm_accounts (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    provider TEXT NOT NULL,
    handle_label TEXT NOT NULL,
    auth_kind TEXT NOT NULL,
    token_epoch INTEGER NOT NULL DEFAULT 0 CHECK (token_epoch >= 0),
    status TEXT NOT NULL CHECK (status IN ('healthy','cooldown','auth_expired','quarantined')),
    cooldown_until_ns INTEGER NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE llm_prefix_pins (
    prefix_hash BLOB PRIMARY KEY CHECK (length(prefix_hash) = 32),
    account_id BLOB NOT NULL REFERENCES llm_accounts(account_id),
    pinned_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE tool_exec_journal (
    exec_id BLOB PRIMARY KEY CHECK (length(exec_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    tool_name TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('dispatched','completed','aborted','unknown')),
    cas_result BLOB NULL CHECK (cas_result IS NULL OR length(cas_result) = 32),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE imported_transcript_manifests (
    manifest_id BLOB PRIMARY KEY CHECK (length(manifest_id) = 16),
    source_tool TEXT NOT NULL,
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    trust_rank INTEGER NOT NULL CHECK (trust_rank = 0),
    imported_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE memory_facts (
    fact_id BLOB PRIMARY KEY CHECK (length(fact_id) = 16),
    repo_id TEXT NOT NULL,
    fact_text TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    valid_from_ns INTEGER NOT NULL,
    valid_to_ns INTEGER NULL,
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE worktree_ops (
    op_id BLOB PRIMARY KEY CHECK (length(op_id) = 16),
    worktree_path TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('staging','bootstrapping','committing','active','aborted')),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE paired_devices (
    device_id BLOB PRIMARY KEY CHECK (length(device_id) = 16),
    node_id BLOB NOT NULL UNIQUE CHECK (length(node_id) = 32),
    bio_p256_spki BLOB NULL,
    surface_kind INTEGER NOT NULL,
    role INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    revoked_ns INTEGER NULL,
    paired_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE pairing_nonces (
    nonce BLOB PRIMARY KEY CHECK (length(nonce) = 32),
    expires_ns INTEGER NOT NULL,
    consumed_ns INTEGER NULL
) STRICT;

CREATE TABLE approval_nonces (
    nonce BLOB PRIMARY KEY CHECK (length(nonce) = 32),
    request_id BLOB NOT NULL CHECK (length(request_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    expires_ns INTEGER NOT NULL,
    consumed_ns INTEGER NULL
) STRICT;

CREATE TABLE session_inbox (
    inbox_id INTEGER PRIMARY KEY,
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    mode TEXT NOT NULL CHECK (mode IN ('steer','queue')),
    payload_json TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    enqueued_ns INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1))
) STRICT;

CREATE TABLE instruction_blob (
    sha256 BLOB PRIMARY KEY CHECK (length(sha256) = 32),
    byte_len INTEGER NOT NULL CHECK (byte_len >= 0),
    body_zstd BLOB NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE instruction_state (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    slot_key TEXT NOT NULL,
    sha256 BLOB NOT NULL REFERENCES instruction_blob(sha256),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, slot_key)
) STRICT;

CREATE TABLE ai_blame_spans (
    span_id BLOB PRIMARY KEY CHECK (length(span_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    oid_bytes BLOB NOT NULL CHECK (length(oid_bytes) = 32),
    file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL CHECK (line_start >= 1),
    line_end INTEGER NOT NULL CHECK (line_end >= line_start),
    patch_hash BLOB NOT NULL CHECK (length(patch_hash) = 32),
    author_kind TEXT NOT NULL CHECK (author_kind IN ('Human','Agent','Mixed')),
    model_id TEXT NULL,
    session_id BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16),
    turn_seq INTEGER NULL CHECK (turn_seq IS NULL OR turn_seq >= 0),
    prompt_digest BLOB NULL CHECK (prompt_digest IS NULL OR length(prompt_digest) = 32),
    verification_tier TEXT NULL,
    recorded_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_ai_blame_file_oid ON ai_blame_spans (file_path, oid_algo, oid_bytes);
CREATE INDEX idx_ai_blame_change ON ai_blame_spans (change_id);

CREATE TABLE orchestration_runs (
    run_id BLOB PRIMARY KEY CHECK (length(run_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    workspace_kind TEXT NOT NULL CHECK (workspace_kind IN ('GitWorktree','PlainFolder')),
    card_status TEXT NOT NULL DEFAULT 'todo' CHECK (card_status IN ('todo','in_progress','in_review','completed')),
    coordinator_session_id BLOB NOT NULL REFERENCES sessions(session_id),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE run_mailbox (
    msg_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id BLOB NOT NULL REFERENCES orchestration_runs(run_id),
    recipient_selector TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    envelope_bytes BLOB NOT NULL,
    delivered_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE decision_gates (
    gate_id BLOB PRIMARY KEY CHECK (length(gate_id) = 16),
    run_id BLOB NOT NULL REFERENCES orchestration_runs(run_id),
    task_id BLOB NOT NULL REFERENCES dag_nodes(task_id),
    prompt_text TEXT NOT NULL,
    resolution_json TEXT NULL,
    resolved_by TEXT NULL,
    resolved_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE diff_annotations (
    annotation_id BLOB PRIMARY KEY CHECK (length(annotation_id) = 16),
    file_path TEXT NOT NULL,
    base_oid BLOB NOT NULL CHECK (length(base_oid) = 32),
    line_start INTEGER NOT NULL CHECK (line_start >= 1),
    line_end INTEGER NOT NULL CHECK (line_end >= line_start),
    line_blake3_prefix BLOB NOT NULL CHECK (length(line_blake3_prefix) = 8),
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    body TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE local_automations (
    automation_id BLOB PRIMARY KEY CHECK (length(automation_id) = 16),
    repo_root TEXT NOT NULL,
    cron_expr TEXT NOT NULL,
    prompt_text TEXT NOT NULL,
    autonomy_mode INTEGER NOT NULL DEFAULT 1,
    egress_tier INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    last_run_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE workspace_threads (
    thread_id BLOB PRIMARY KEY CHECK (length(thread_id) = 16),
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    worktree_path TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE thread_pins (
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    thread_id BLOB NOT NULL CHECK (length(thread_id) = 16),
    pin_rank TEXT NOT NULL,
    pinned_rev INTEGER NOT NULL CHECK (pinned_rev >= 0),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, thread_id)
) STRICT;

CREATE TABLE ghost_commits (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    tree_oid BLOB NOT NULL CHECK (length(tree_oid) = 32),
    shadow_ref TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('Preparing','Committed','RollingBack','Reverted','Degraded')),
    updated_ns INTEGER NOT NULL,
    CHECK (oid_algo = 2 OR substr(tree_oid, 21, 12) = zeroblob(12))
) STRICT;

CREATE TABLE refinery_queue (
    queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    head_oid BLOB NOT NULL CHECK (length(head_oid) = 32),
    worktree_slug TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    required_lanes TEXT NOT NULL DEFAULT '[]',
    batch_id INTEGER,
    bisect_depth INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('Queued','Batched','Rebasing','Verifying','Bisecting','ConflictWaiting','ReadyToLand','Landed','Rejected')),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    enqueued_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    CHECK (oid_algo = 2 OR substr(head_oid, 21, 12) = zeroblob(12))
) STRICT;

CREATE TABLE worktree_ports (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    worktree_id TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1024 AND 65535),
    env_var TEXT NOT NULL,
    allocated_ns INTEGER NOT NULL,
    released_ns INTEGER NULL
) STRICT;

CREATE UNIQUE INDEX uq_worktree_ports_active
    ON worktree_ports (port)
    WHERE released_ns IS NULL;

CREATE UNIQUE INDEX uq_worktree_ports_worktree_env_active
    ON worktree_ports (worktree_id, env_var)
    WHERE released_ns IS NULL;

CREATE TABLE spend_reservations (
    leg_id TEXT PRIMARY KEY,
    reservation_kind TEXT NOT NULL CHECK (reservation_kind IN ('llm','compute')),
    campaign_id BLOB NULL CHECK (campaign_id IS NULL OR length(campaign_id) = 16),
    task_id BLOB NULL CHECK (task_id IS NULL OR length(task_id) = 16),
    session_id BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16),
    request_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    settled_micro_usd INTEGER NULL,
    settled_estimated INTEGER NOT NULL DEFAULT 0 CHECK (settled_estimated IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN ('reserved', 'settled', 'released')),
    expires_ns INTEGER NOT NULL,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE project_groups (
    group_id BLOB PRIMARY KEY CHECK (length(group_id) = 16),
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE multi_repo_projects (
    project_id BLOB PRIMARY KEY CHECK (length(project_id) = 16),
    group_id BLOB NULL CHECK (group_id IS NULL OR length(group_id) = 16)
        REFERENCES project_groups(group_id) ON DELETE SET NULL,
    root_path TEXT NOT NULL,
    repo_rel_paths_json TEXT NOT NULL,
    icon_digest BLOB NULL CHECK (icon_digest IS NULL OR length(icon_digest) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE workspace_env_refs (
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    env_name TEXT NOT NULL,
    secret_backend TEXT NOT NULL CHECK (secret_backend IN ('keychain','dpapi','oo7')),
    secret_ref TEXT NOT NULL,
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, env_name)
) STRICT;

CREATE TABLE activity_events (
    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id BLOB NULL CHECK (workspace_id IS NULL OR length(workspace_id) = 16),
    origin_node_id BLOB NOT NULL CHECK (length(origin_node_id) = 32),
    causal_seq INTEGER NOT NULL CHECK (causal_seq >= 0),
    kind TEXT NOT NULL,
    summary_text TEXT NOT NULL,
    read_state INTEGER NOT NULL DEFAULT 0 CHECK (read_state IN (0, 1)),
    cleared_state INTEGER NOT NULL DEFAULT 0 CHECK (cleared_state IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_activity_workspace_seq ON activity_events (workspace_id, event_seq);

CREATE TABLE plan_exec_links (
    plan_item_id BLOB NOT NULL CHECK (length(plan_item_id) = 16),
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    task_id BLOB NOT NULL CHECK (length(task_id) = 16) REFERENCES dag_nodes(task_id),
    run_id BLOB NOT NULL CHECK (length(run_id) = 16) REFERENCES orchestration_runs(run_id),
    frontmatter_sha256 BLOB NOT NULL CHECK (length(frontmatter_sha256) = 32),
    content_blake3 BLOB NOT NULL CHECK (length(content_blake3) = 32),
    link_state TEXT NOT NULL CHECK (link_state IN ('Active','Settled','Reverted')),
    linked_ns INTEGER NOT NULL,
    PRIMARY KEY (plan_item_id, task_id)
) STRICT;

CREATE INDEX idx_plan_exec_links_task ON plan_exec_links (task_id);
CREATE INDEX idx_plan_exec_links_run ON plan_exec_links (run_id);
CREATE UNIQUE INDEX uq_plan_exec_active ON plan_exec_links (plan_item_id) WHERE link_state = 'Active';
"#;

/// Exact 7 append-only hash-chained `STRICT` tables and 14 `ABORT` triggers for `srx-audit.db`.
pub const AUDIT_V1_DDL: &str = r#"
CREATE TABLE audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    category TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_audit_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db audit_events is append-only');
END;

CREATE TRIGGER trg_audit_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db audit_events is append-only');
END;

CREATE TABLE breaker_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    scope_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN (
        'AttemptCap','TaskUsdCap','CampaignUsdCap','SystemicFaultStreak','RollingCleanRate'
    )),
    status TEXT NOT NULL CHECK (status IN ('Closed','Open','HalfOpen')),
    current_value REAL NOT NULL,
    threshold_value REAL NOT NULL,
    sample_count INTEGER NOT NULL CHECK (sample_count >= 0),
    delta_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_breaker_no_update BEFORE UPDATE ON breaker_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db breaker_events is append-only');
END;

CREATE TRIGGER trg_breaker_no_delete BEFORE DELETE ON breaker_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db breaker_events is append-only');
END;

CREATE TABLE oracle_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    receipt_id BLOB NOT NULL UNIQUE CHECK (length(receipt_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    suite_id TEXT NOT NULL,
    verdict_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_oracle_receipt_no_update BEFORE UPDATE ON oracle_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db oracle_receipts is append-only');
END;

CREATE TRIGGER trg_oracle_receipt_no_delete BEFORE DELETE ON oracle_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db oracle_receipts is append-only');
END;

CREATE TABLE attestations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    attestation_id BLOB NOT NULL UNIQUE CHECK (length(attestation_id) = 16),
    subject_digest BLOB NOT NULL CHECK (length(subject_digest) = 32),
    dsse_envelope_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_attest_no_update BEFORE UPDATE ON attestations
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db attestations is append-only');
END;

CREATE TRIGGER trg_attest_no_delete BEFORE DELETE ON attestations
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db attestations is append-only');
END;

CREATE TABLE tombstones (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    tombstone_id BLOB NOT NULL UNIQUE CHECK (length(tombstone_id) = 16),
    target_table TEXT NOT NULL,
    target_event_id BLOB NOT NULL CHECK (length(target_event_id) = 16),
    reason TEXT NOT NULL,
    actor TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_tombstone_no_update BEFORE UPDATE ON tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db tombstones is append-only');
END;

CREATE TRIGGER trg_tombstone_no_delete BEFORE DELETE ON tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db tombstones is append-only');
END;

CREATE TABLE compute_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    receipt_id BLOB NOT NULL UNIQUE CHECK (length(receipt_id) = 16),
    idempotency_key BLOB NOT NULL CHECK (length(idempotency_key) = 16),
    leg_id TEXT NOT NULL DEFAULT 'primary',
    request_digest BLOB NOT NULL CHECK (length(request_digest) = 32),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    class TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    platform_os TEXT NOT NULL,
    platform_arch TEXT NOT NULL,
    input_digest BLOB NOT NULL CHECK (length(input_digest) = 32),
    output_digest BLOB NULL CHECK (output_digest IS NULL OR length(output_digest) = 32),
    exit_code INTEGER NULL,
    availability_hold INTEGER NOT NULL DEFAULT 0 CHECK (availability_hold IN (0, 1)),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    llm_ms INTEGER NOT NULL CHECK (llm_ms >= 0),
    remote_compute_ms INTEGER NOT NULL CHECK (remote_compute_ms >= 0),
    queue_ms INTEGER NOT NULL CHECK (queue_ms >= 0),
    human_wait_ms INTEGER NOT NULL CHECK (human_wait_ms >= 0),
    local_tool_ms INTEGER NOT NULL CHECK (local_tool_ms >= 0),
    cost_micro_usd INTEGER NOT NULL CHECK (cost_micro_usd >= 0),
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL,
    UNIQUE (idempotency_key, leg_id)
) STRICT;

CREATE TRIGGER trg_compute_receipt_no_update BEFORE UPDATE ON compute_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db compute_receipts is append-only');
END;

CREATE TRIGGER trg_compute_receipt_no_delete BEFORE DELETE ON compute_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db compute_receipts is append-only');
END;

CREATE INDEX idx_compute_receipts_change_id ON compute_receipts (change_id);

CREATE TABLE verify_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    envelope_id BLOB NOT NULL UNIQUE CHECK (length(envelope_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    lane TEXT NOT NULL,
    bucket TEXT NOT NULL,
    evidence_tier INTEGER NOT NULL,
    assurance_rank INTEGER NOT NULL,
    disposition INTEGER NOT NULL,
    status_tag TEXT NOT NULL,
    verdict TEXT NOT NULL,
    attribution TEXT NOT NULL,
    read_only_ok INTEGER NOT NULL CHECK (read_only_ok IN (0, 1)),
    pre_tree_sha384 BLOB NOT NULL CHECK (length(pre_tree_sha384) = 48),
    post_tree_sha384 BLOB NOT NULL CHECK (length(post_tree_sha384) = 48),
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_verify_receipt_no_update BEFORE UPDATE ON verify_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db verify_receipts is append-only');
END;

CREATE TRIGGER trg_verify_receipt_no_delete BEFORE DELETE ON verify_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db verify_receipts is append-only');
END;

CREATE INDEX idx_verify_receipts_change_id ON verify_receipts (change_id);
"#;

#[cfg(test)]
mod ddl_hardening_tests {
    use super::*;

    #[test]
    fn is_invisible_format_and_db_path_reject_unicode_tags_and_fillers() {
        assert!(is_invisible_format('\u{E0001}'));
        assert!(is_invisible_format('\u{E007F}'));
        assert!(is_invisible_format('\u{034F}'));
        assert!(is_invisible_format('\u{180E}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(!is_invisible_format('a'));
        assert!(resolve_and_check_db_path(Path::new("/tmp/srx\u{E0020}.db")).is_err());
        assert!(resolve_and_check_db_path(Path::new("/tmp/srx\u{034F}.db")).is_err());
    }
}
