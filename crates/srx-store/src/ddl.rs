//! Normative SQLite pragmas and `user_version = 1` `STRICT` DDL (`specs/kernel.md` Sections 3.2 & 6.1).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::KernelError;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STORE_CUSTODY_FENCE_CONTENTION_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Returns total per-database custody lock contention events recorded in this process (`K-INV-22`).
pub fn store_custody_fence_contention_total() -> u64 {
    STORE_CUSTODY_FENCE_CONTENTION_TOTAL.load(Ordering::Relaxed)
}

/// Exclusive per-database advisory writer lock backed by `<db_path>.lock` (`K-INV-22`).
///
/// The lock file is never unlinked on drop so peer processes contend on the same inode.
#[derive(Debug)]
pub struct DbCustodyLock {
    _file: std::fs::File,
}

impl DbCustodyLock {
    /// Acquires an exclusive non-blocking advisory lock on `<db_path>.lock`.
    pub fn acquire(db_path: &Path) -> Result<Self, KernelError> {
        let resolved = resolve_and_check_db_path(db_path)?;
        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(KernelError::Storage(format!(
                        "db path '{}' must be a regular non-symlink file",
                        resolved.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "stat db path '{}' failed: {e}",
                    resolved.display()
                )));
            }
        }
        let lock_path = sidecar_file(&resolved, ".lock");
        if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(KernelError::Storage(format!(
                "database custody lock '{}' must be a regular non-symlink file",
                lock_path.display()
            )));
        }
        let file = {
            #[cfg(unix)]
            {
                use std::fs::OpenOptions;
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                    .open(&lock_path)
                    .map_err(|e| {
                        KernelError::Storage(format!(
                            "open custody lock '{}' failed: {e}",
                            lock_path.display()
                        ))
                    })?;
                let meta = f.metadata().map_err(|e| {
                    KernelError::Storage(format!(
                        "stat custody lock '{}': {e}",
                        lock_path.display()
                    ))
                })?;
                if !meta.file_type().is_file() {
                    return Err(KernelError::Storage(format!(
                        "database custody lock '{}' is not a regular file",
                        lock_path.display()
                    )));
                }
                if (meta.mode() & 0o777) != 0o600 {
                    srx_sys::harden_regular_file_mode_0600(&lock_path, "custody lock").map_err(
                        |e| {
                            KernelError::Storage(format!(
                                "set_permissions 0600 on custody lock '{}' failed: {e}",
                                lock_path.display()
                            ))
                        },
                    )?;
                }
                f
            }
            #[cfg(not(unix))]
            {
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .open(&lock_path)
                    .map_err(|e| {
                        KernelError::Storage(format!(
                            "open custody lock '{}' failed: {e}",
                            lock_path.display()
                        ))
                    })?;
                let meta = f.metadata().map_err(|e| {
                    KernelError::Storage(format!(
                        "stat custody lock '{}': {e}",
                        lock_path.display()
                    ))
                })?;
                if !meta.file_type().is_file() {
                    return Err(KernelError::Storage(format!(
                        "database custody lock '{}' is not a regular file",
                        lock_path.display()
                    )));
                }
                f
            }
        };
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                STORE_CUSTODY_FENCE_CONTENTION_TOTAL.fetch_add(1, Ordering::Relaxed);
                Err(KernelError::Storage(format!(
                    "database custody lock '{}' is held by another writer",
                    lock_path.display()
                )))
            }
            Err(std::fs::TryLockError::Error(e)) => Err(KernelError::Storage(format!(
                "lock custody file '{}' failed: {e}",
                lock_path.display()
            ))),
        }
    }
}

impl Drop for DbCustodyLock {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

pub(crate) use srx_proto::is_invisible_format;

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

pub(crate) fn validate_no_symlink_ancestors(dir: &Path, label: &str) -> Result<(), KernelError> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty()
            || ancestor == Path::new("/")
            || ancestor == Path::new(".")
        {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(KernelError::Storage(format!(
                "{label} '{}' must be a real non-symlink directory",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn resolve_and_check_db_path(path: &Path) -> Result<PathBuf, KernelError> {
    let raw = path.to_string_lossy();
    let untrimmed_leaf = path.file_name().is_some_and(|n| {
        let s = n.to_string_lossy();
        s.trim() != s
    });
    if path.as_os_str().is_empty()
        || raw.trim() != raw
        || untrimmed_leaf
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(KernelError::Storage(
            "db path must be non-empty, trimmed, and free of traversal, control, or BiDi characters"
                .to_owned(),
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        validate_no_symlink_ancestors(parent, "db parent")?;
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

/// Ensures the database file and present sidecars (`-wal`, `-shm`, `-journal`) carry mode `0600`
/// before `Connection::open` acquires SQLite `fcntl` locks (`K-INV-22`).
#[cfg(unix)]
pub fn prepare_db_and_sidecars_0600(path: &Path) -> Result<(), KernelError> {
    use std::os::unix::fs::MetadataExt;
    let resolved = resolve_and_check_db_path(path)?;

    let repair_if_needed =
        |target: &Path, prev: &std::fs::Metadata, label: &str| -> Result<(), KernelError> {
            if prev.file_type().is_symlink() || !prev.file_type().is_file() {
                return Err(KernelError::Storage(format!(
                    "{label} '{}' must be a regular non-symlink file",
                    target.display()
                )));
            }
            if (prev.mode() & 0o777) == 0o600 {
                return Ok(());
            }
            srx_sys::harden_regular_file_mode_0600(target, label).map_err(|e| {
                KernelError::Storage(format!(
                    "harden 0600 on {label} '{}' failed: {e}",
                    target.display()
                ))
            })
        };

    match std::fs::symlink_metadata(&resolved) {
        Ok(meta) => repair_if_needed(&resolved, &meta, "db path")?,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Err(create_err) = srx_sys::open_new_private_file(&resolved, "db path") {
                match std::fs::symlink_metadata(&resolved) {
                    Ok(meta) => repair_if_needed(&resolved, &meta, "db path")?,
                    Err(_) => {
                        return Err(KernelError::Storage(format!(
                            "create db '{}' failed: {create_err}",
                            resolved.display()
                        )));
                    }
                }
            }
        }
        Err(e) => {
            return Err(KernelError::Storage(format!(
                "stat db path '{}' failed: {e}",
                resolved.display()
            )));
        }
    }

    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_file(&resolved, suffix);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(meta) => repair_if_needed(&sidecar, &meta, "sqlite sidecar")?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "stat sidecar '{}' failed: {e}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

/// Validates path safety without file-mode changes on non-Unix targets.
#[cfg(not(unix))]
pub fn prepare_db_and_sidecars_0600(path: &Path) -> Result<(), KernelError> {
    let _ = resolve_and_check_db_path(path)?;
    Ok(())
}

/// Verifies `.db` and any present sidecars (`-wal`, `-shm`, `-journal`) are regular non-symlinks
/// at mode `0600` using descriptor-free `symlink_metadata()` (`K-INV-22`).
#[cfg(unix)]
pub fn verify_sidecars_0600_lstat(path: &Path) -> Result<(), KernelError> {
    use std::os::unix::fs::PermissionsExt;
    let resolved = resolve_and_check_db_path(path)?;
    let check_meta =
        |target: &Path, meta: &std::fs::Metadata, label: &str| -> Result<(), KernelError> {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(KernelError::Storage(format!(
                    "{label} '{}' must be a regular non-symlink file",
                    target.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(KernelError::Storage(format!(
                    "{label} '{}' mode {mode:o} exceeds required 0600",
                    target.display()
                )));
            }
            Ok(())
        };
    let db_meta = std::fs::symlink_metadata(&resolved).map_err(|e| {
        KernelError::Storage(format!("stat db path '{}' failed: {e}", resolved.display()))
    })?;
    check_meta(&resolved, &db_meta, "db path")?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_file(&resolved, suffix);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(meta) => check_meta(&sidecar, &meta, "sqlite sidecar")?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "stat sidecar '{}' failed: {e}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

/// No-op on non-Unix targets where POSIX file mode bits do not apply.
#[cfg(not(unix))]
pub fn verify_sidecars_0600_lstat(_path: &Path) -> Result<(), KernelError> {
    Ok(())
}

/// Opens a SQLite database file while rejecting a symlinked leaf file (`SQLITE_OPEN_NOFOLLOW`),
/// symlinked `-wal`/`-shm` sidecars, and without opening temporary descriptors on present `.db` files.
/// Call [`prepare_db_and_sidecars_0600`] first when opening under [`DbCustodyLock`].
pub fn open_db_nofollow(path: &Path) -> Result<Connection, KernelError> {
    let resolved = resolve_and_check_db_path(path)?;
    let mut exists = false;
    match std::fs::symlink_metadata(&resolved) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(KernelError::Storage(format!(
                    "db path '{}' must be a regular non-symlink file",
                    resolved.display()
                )));
            }
            exists = true;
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
    if !exists
        && let Err(create_err) = srx_sys::open_new_private_file(&resolved, "db path")
        && !std::fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_file())
    {
        return Err(KernelError::Storage(format!(
            "create db '{}' failed: {create_err}",
            resolved.display()
        )));
    }
    #[cfg(not(unix))]
    let _ = exists;
    reject_sidecars(&resolved)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Connection::open_with_flags(&resolved, flags)
        .map_err(|e| KernelError::Storage(format!("open db failed: {e}")))
}

/// Opens an existing SQLite database strictly read-only while rejecting symlinked leaf files
/// and symlinked `-wal`/`-shm`/`-journal` sidecars without temporary descriptor opens.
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

/// `srx-kernel.db` schema version for Pi Roam parity tables (`CapFlags::ROAM_PARITY_V1`).
pub const KERNEL_V12_USER_VERSION: u32 = 12;

/// `srx-kernel.db` schema version for `worktree_leases` crash-recovery reaper (`Phase 1A`).
pub const KERNEL_V13_USER_VERSION: u32 = 13;

/// `srx-kernel.db` schema version for `replay_turns_v2` and `shadow_outbox` (`ADR-0038`).
pub const KERNEL_V14_USER_VERSION: u32 = 14;

/// `srx-kernel.db` schema version for review units, dismissed feedback, semantic conflicts, and eval runs (`ADR-0040`).
pub const KERNEL_V15_USER_VERSION: u32 = 15;

/// `srx-kernel.db` schema version for proof-carrying review units (`RFC-A`, `design/review.md`).
pub const KERNEL_V16_USER_VERSION: u32 = 16;

/// `srx-kernel.db` schema version for cross-repo contracts (`RFC-B`, `design/contracts.md`).
pub const KERNEL_V17_USER_VERSION: u32 = 17;

/// `srx-kernel.db` schema version for one-time `UserGlobal` `BestEffort` confinement acknowledgments (`S-05`, `Q3`).
pub const KERNEL_V18_USER_VERSION: u32 = 18;

/// `srx-kernel.db` schema version for causal incident reproducers (`RFC-C1`, `design/repro.md`).
pub const KERNEL_V19_USER_VERSION: u32 = 19;

/// `srx-kernel.db` schema version for Multica v0.19.0 solo workflow parity (`ADR-0044`, `design/multica.md`).
pub const KERNEL_V20_USER_VERSION: u32 = 20;

/// `srx-kernel.db` schema version for lexicographic HAVO and taste priors (`RFC-H1`, `design/attention.md`).
pub const KERNEL_V21_USER_VERSION: u32 = 21;

/// `srx-kernel.db` schema version for edge ingress scheduled grants (`ADR-0046`, `design/ingress.md`).
pub const KERNEL_V22_USER_VERSION: u32 = 22;

/// `srx-kernel.db` schema version for converged scheduled grant ledger (`ADR-0046`, `design/ingress.md`).
pub const KERNEL_V23_USER_VERSION: u32 = 23;

/// `srx-kernel.db` schema version for speculative pre-build drafts (`RFC-H1B`, `design/speculate.md`).
pub const KERNEL_V24_USER_VERSION: u32 = 24;

/// `srx-kernel.db` schema version for `Lane 1` checker lifecycle and symbol OCC (`RFC-H1C`, `design/checkers.md`).
pub const KERNEL_V25_USER_VERSION: u32 = 25;

/// `srx-kernel.db` schema version for delegated policy envelopes and A2A contracts (`RFC-H2`, `design/envelopes.md`).
pub const KERNEL_V26_USER_VERSION: u32 = 26;

/// `srx-kernel.db` schema version for off-box GPU LoRA and non-widening evolution (`RFC-H3`, `design/evolution.md`).
pub const KERNEL_V27_USER_VERSION: u32 = 27;

/// Active `srx-kernel.db` schema version (`user_version = 27`).
pub const KERNEL_SCHEMA_VERSION: u32 = KERNEL_V27_USER_VERSION;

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

/// Expected total user table count in `srx-kernel.db` at `user_version = 12` (`68 + 9`).
pub const KERNEL_V12_TABLE_COUNT: usize = 77;

/// Expected total user table count in `srx-kernel.db` at `user_version = 13` (`77 + 1`).
pub const KERNEL_V13_TABLE_COUNT: usize = 78;

/// Expected total user table count in `srx-kernel.db` at `user_version = 14` (`78 + 2`).
pub const KERNEL_V14_TABLE_COUNT: usize = 80;

/// Expected total user table count in `srx-kernel.db` at `user_version = 15` (`80 + 4`).
pub const KERNEL_V15_TABLE_COUNT: usize = 84;

/// Expected total user table count in `srx-kernel.db` at `user_version = 16` (`84 + 1`).
pub const KERNEL_V16_TABLE_COUNT: usize = 85;

/// Expected total user table count in `srx-kernel.db` at `user_version = 17` (`85 + 2`).
pub const KERNEL_V17_TABLE_COUNT: usize = 87;

/// Expected total user table count in `srx-kernel.db` at `user_version = 18` (`87 + 1`).
pub const KERNEL_V18_TABLE_COUNT: usize = 88;

/// Expected total user table count in `srx-kernel.db` at `user_version = 19` (`88 + 1`).
pub const KERNEL_V19_TABLE_COUNT: usize = 89;

/// Expected total user table count in `srx-kernel.db` at `user_version = 20` (`89 + 2`).
pub const KERNEL_V20_TABLE_COUNT: usize = 91;

/// Expected total user table count in `srx-kernel.db` at `user_version = 21` (`91 + 3`).
pub const KERNEL_V21_TABLE_COUNT: usize = 94;

/// Expected total user table count in `srx-kernel.db` at `user_version = 22` (`94 + 1`).
pub const KERNEL_V22_TABLE_COUNT: usize = 95;

/// Expected total user table count in `srx-kernel.db` at `user_version = 23` (`95 + 1`).
pub const KERNEL_V23_TABLE_COUNT: usize = 96;

/// Expected total user table count in `srx-kernel.db` at `user_version = 24` (`96 + 1`).
pub const KERNEL_V24_TABLE_COUNT: usize = 97;

/// Expected total user table count in `srx-kernel.db` at `user_version = 25` (`97 + 2`).
pub const KERNEL_V25_TABLE_COUNT: usize = 99;

/// Expected total user table count in `srx-kernel.db` at `user_version = 26` (`99 + 3`).
pub const KERNEL_V26_TABLE_COUNT: usize = 102;

/// Expected total user table count in `srx-kernel.db` at `user_version = 27` (`102 + 3`).
pub const KERNEL_V27_TABLE_COUNT: usize = 105;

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

/// `v11 -> v12` Pi Roam multiplayer workspace `STRICT` tables (`CapFlags::ROAM_PARITY_V1`).
pub const KERNEL_V12_DDL: &str = r#"
CREATE TABLE roam_places (
    place_id TEXT PRIMARY KEY,
    parent_id TEXT NULL,
    kind_u8 INTEGER NOT NULL CHECK (kind_u8 BETWEEN 0 AND 3),
    title TEXT NOT NULL,
    private_flag INTEGER NOT NULL DEFAULT 0 CHECK (private_flag IN (0, 1)),
    inherit_things INTEGER NOT NULL DEFAULT 1 CHECK (inherit_things IN (0, 1)),
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE roam_things (
    thing_id TEXT PRIMARY KEY,
    place_id TEXT NOT NULL,
    kind_u8 INTEGER NOT NULL CHECK (kind_u8 BETWEEN 0 AND 9),
    is_config INTEGER NOT NULL DEFAULT 0 CHECK (is_config IN (0, 1)),
    inherit_mode_u8 INTEGER NOT NULL DEFAULT 0 CHECK (inherit_mode_u8 BETWEEN 0 AND 2),
    title TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_roam_things_place ON roam_things (place_id, is_config);

CREATE TABLE roam_place_roles (
    place_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    principal_kind TEXT NOT NULL DEFAULT 'person',
    role_u8 INTEGER NOT NULL CHECK (role_u8 BETWEEN 0 AND 4),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (place_id, principal_id)
) STRICT;

CREATE TABLE roam_invites (
    invite_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    scope_place_id TEXT NOT NULL,
    scope_thing_id TEXT NULL,
    role_u8 INTEGER NOT NULL CHECK (role_u8 BETWEEN 0 AND 4),
    max_uses INTEGER NOT NULL DEFAULT 0 CHECK (max_uses >= 0),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    expires_ns INTEGER NOT NULL,
    revoked_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE roam_read_marks (
    session_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    last_answered_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, principal_id)
) STRICT;

CREATE TABLE roam_inbox_requests (
    request_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    place_id TEXT NOT NULL,
    kind_u8 INTEGER NOT NULL CHECK (kind_u8 BETWEEN 0 AND 3),
    title TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    created_ns INTEGER NOT NULL,
    resolved_ns INTEGER NULL
) STRICT;

CREATE TABLE roam_canvas_ops (
    op_id TEXT PRIMARY KEY,
    place_id TEXT NOT NULL,
    author_id TEXT NOT NULL,
    tool_u8 INTEGER NOT NULL CHECK (tool_u8 BETWEEN 0 AND 6),
    payload_json TEXT NOT NULL DEFAULT '{}',
    undone INTEGER NOT NULL DEFAULT 0 CHECK (undone IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_roam_canvas_ops_place ON roam_canvas_ops (place_id, created_ns);

CREATE TABLE roam_message_search (
    msg_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    place_id TEXT NOT NULL,
    sender_label TEXT NOT NULL,
    body_scrubbed TEXT NOT NULL,
    committed_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_roam_message_search_place ON roam_message_search (place_id, committed_ns);

CREATE TABLE roam_onboarding_state (
    profile_id TEXT PRIMARY KEY,
    completed_mask INTEGER NOT NULL DEFAULT 0,
    current_step INTEGER NOT NULL DEFAULT 0 CHECK (current_step BETWEEN 0 AND 11),
    dismissed INTEGER NOT NULL DEFAULT 0 CHECK (dismissed IN (0, 1)),
    updated_ns INTEGER NOT NULL
) STRICT;
"#;

/// `v12 -> v13` active CoW worktree lease table for startup orphan reaping after `SIGKILL`.
pub const KERNEL_V13_DDL: &str = r#"
CREATE TABLE worktree_leases (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    pid INTEGER NOT NULL CHECK (pid > 0),
    start_time_ns INTEGER NOT NULL CHECK (start_time_ns >= 0),
    worktree_path TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    released_ns INTEGER NULL
) STRICT;

CREATE INDEX idx_worktree_leases_active
    ON worktree_leases (released_ns, pid);

CREATE UNIQUE INDEX idx_worktree_leases_active_path
    ON worktree_leases (worktree_path)
    WHERE released_ns IS NULL;
"#;

/// `v13 -> v14` boundary replay turns and pre-injection shadow outbox (`ADR-0038`).
pub const KERNEL_V14_DDL: &str = r#"
CREATE TABLE replay_turns_v2 (
    turn_id BLOB PRIMARY KEY CHECK (length(turn_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    parent_turn_id BLOB CHECK (parent_turn_id IS NULL OR length(parent_turn_id) = 16),
    turn_seq INTEGER NOT NULL CHECK (turn_seq >= 0),
    exec_mode TEXT NOT NULL CHECK (exec_mode IN ('stub_replayed', 're_executed_live')),
    worktree_oid BLOB NOT NULL CHECK (length(worktree_oid) = 32),
    tape_cas_digest BLOB NOT NULL CHECK (length(tape_cas_digest) = 32),
    env_canon_sha256 BLOB NOT NULL CHECK (length(env_canon_sha256) = 32),
    created_ns INTEGER NOT NULL,
    UNIQUE (session_id, turn_seq)
) STRICT;

CREATE INDEX idx_replay_turns_v2_parent
    ON replay_turns_v2 (session_id, parent_turn_id);

CREATE TABLE shadow_outbox (
    outbox_id BLOB PRIMARY KEY CHECK (length(outbox_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    branch_id BLOB NOT NULL CHECK (length(branch_id) = 16),
    idempotency_key BLOB NOT NULL CHECK (length(idempotency_key) = 32),
    tool_name TEXT NOT NULL,
    mcp_read_only_hint_ignored INTEGER NOT NULL DEFAULT 1 CHECK (mcp_read_only_hint_ignored = 1),
    payload_cas_digest BLOB NOT NULL CHECK (length(payload_cas_digest) = 32),
    payload_blake3 BLOB NOT NULL CHECK (length(payload_blake3) = 32),
    state TEXT NOT NULL CHECK (state IN ('trapped', 'promoting', 'promoted', 'ambiguous', 'discarded')),
    approval_receipt_id BLOB CHECK (approval_receipt_id IS NULL OR length(approval_receipt_id) = 16),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    UNIQUE (session_id, idempotency_key)
) STRICT;

CREATE INDEX idx_shadow_outbox_branch_state
    ON shadow_outbox (branch_id, state);
"#;

/// `v14 -> v15` review units, dismissed feedback, semantic conflict snapshots, and eval runs (`ADR-0040`).
pub const KERNEL_V15_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS review_units (
    review_id BLOB PRIMARY KEY CHECK (length(review_id) = 16),
    task_id BLOB NOT NULL CHECK (length(task_id) = 16),
    change_id TEXT NOT NULL,
    base_commit BLOB NOT NULL CHECK (length(base_commit) = 32),
    intent_groups_cas_blake3 BLOB NOT NULL CHECK (length(intent_groups_cas_blake3) = 32),
    latest_receipt_blake3 BLOB NULL CHECK (latest_receipt_blake3 IS NULL OR length(latest_receipt_blake3) = 32),
    conflict_state TEXT NOT NULL CHECK (conflict_state IN ('Clean','Warn','Blocked','Unknown')),
    graph_completeness TEXT NOT NULL CHECK (graph_completeness IN ('Exact','Partial','Truncated','UnsupportedLang')),
    updated_ns INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_review_units_task ON review_units(task_id);

CREATE TABLE IF NOT EXISTS review_dismissed_feedback (
    dismissal_id BLOB PRIMARY KEY CHECK (length(dismissal_id) = 16),
    repo_id TEXT NOT NULL,
    rule_or_finding_id TEXT NOT NULL,
    symbol_fingerprint BLOB NOT NULL CHECK (length(symbol_fingerprint) = 32),
    reason TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    UNIQUE(repo_id, rule_or_finding_id, symbol_fingerprint)
) STRICT;

CREATE TABLE IF NOT EXISTS semantic_conflict_snapshots (
    conflict_id BLOB PRIMARY KEY CHECK (length(conflict_id) = 16),
    worktree_a TEXT NOT NULL,
    worktree_b TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('tier0_merge','tier1_scip','tier2_refinery')),
    symbol_key TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Info','Warn','Block')),
    completeness TEXT NOT NULL CHECK (completeness IN ('Exact','Partial','Truncated','UnsupportedLang')),
    resolved_ns INTEGER NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_conflicts_unresolved ON semantic_conflict_snapshots(resolved_ns);

CREATE TABLE IF NOT EXISTS eval_runs (
    eval_run_id BLOB PRIMARY KEY CHECK (length(eval_run_id) = 16),
    suite_name TEXT NOT NULL,
    candidate_model TEXT NOT NULL,
    rules_sha256 BLOB NOT NULL CHECK (length(rules_sha256) = 32),
    cap_usd_micros INTEGER NOT NULL CHECK (cap_usd_micros > 0),
    spent_usd_micros INTEGER NOT NULL DEFAULT 0 CHECK (spent_usd_micros >= 0),
    tasks_total INTEGER NOT NULL CHECK (tasks_total >= 0),
    tasks_passed INTEGER NOT NULL DEFAULT 0 CHECK (tasks_passed >= 0 AND tasks_passed <= tasks_total),
    conflicts_count INTEGER NOT NULL DEFAULT 0 CHECK (conflicts_count >= 0),
    resume_cursor INTEGER NOT NULL DEFAULT 0 CHECK (resume_cursor >= 0 AND resume_cursor <= tasks_total),
    report_cas_blake3 BLOB NULL CHECK (report_cas_blake3 IS NULL OR length(report_cas_blake3) = 32),
    status TEXT NOT NULL CHECK (status IN ('Queued','Running','PausedCap','Completed','Failed')),
    created_ns INTEGER NOT NULL
) STRICT;
"#;

/// `v15 -> v16` proof-carrying `ReviewUnit` companion table and autoclear epoch trigger (`RFC-A`).
///
/// Reuses `org_policy_state` (`KERNEL_V8_DDL`) under `org_scope = 'autoclear:global'` or
/// `'autoclear:<repo_id>'`. Does not modify `review_units` so `N-1` readers remain intact.
pub const KERNEL_V16_DDL: &str = r#"
CREATE TABLE review_unit_proofs (
    review_id BLOB PRIMARY KEY CHECK (length(review_id) = 16) REFERENCES review_units(review_id) ON DELETE CASCADE,
    repo_id TEXT NOT NULL,
    obligation_kind TEXT NOT NULL CHECK (obligation_kind IN ('FormatOnly','DocsOnly','ScipExactRename','DeterministicCheck','FormalProof')),
    tier TEXT NOT NULL CHECK (tier IN ('AutoVerified','StandardReview','WalkthroughRequired')),
    trigger_sentence TEXT NOT NULL CHECK (length(trigger_sentence) <= 256),
    touches_protected_root INTEGER NOT NULL DEFAULT 0 CHECK (touches_protected_root IN (0, 1)),
    graph_completeness TEXT NOT NULL CHECK (graph_completeness IN ('Exact','Partial','Truncated','UnsupportedLang')),
    assertions_dropped INTEGER NOT NULL DEFAULT 0 CHECK (assertions_dropped IN (0, 1)),
    proof_bundle_cas_blake3 BLOB NOT NULL CHECK (length(proof_bundle_cas_blake3) = 32),
    walkthrough_cas_blake3 BLOB NULL CHECK (walkthrough_cas_blake3 IS NULL OR length(walkthrough_cas_blake3) = 32),
    policy_epoch INTEGER NOT NULL CHECK (policy_epoch >= 1),
    disposition TEXT NULL CHECK (disposition IS NULL OR disposition IN ('FixCode','AcceptRisk','BatchApprove','BreakGlass')),
    disposition_reason TEXT NULL CHECK (disposition_reason IS NULL OR length(disposition_reason) <= 1024),
    expires_ns INTEGER NULL,
    actor_id TEXT NULL,
    audit_event_id BLOB NULL CHECK (audit_event_id IS NULL OR length(audit_event_id) = 16),
    updated_ns INTEGER NOT NULL,
    CHECK (
        disposition NOT IN ('AcceptRisk','BreakGlass')
        OR (disposition_reason IS NOT NULL AND length(trim(disposition_reason)) > 0)
    ),
    CHECK (
        disposition <> 'AcceptRisk'
        OR (expires_ns IS NOT NULL AND expires_ns > updated_ns AND expires_ns <= updated_ns + 2592000000000000)
    )
) STRICT;

CREATE INDEX idx_review_unit_proofs_open
    ON review_unit_proofs(repo_id, tier, updated_ns)
    WHERE disposition IS NULL;

CREATE INDEX idx_review_unit_proofs_recent
    ON review_unit_proofs(repo_id, updated_ns);

CREATE TRIGGER trg_org_policy_state_autoclear_monotonic
BEFORE UPDATE ON org_policy_state
WHEN OLD.org_scope LIKE 'autoclear:%'
 AND (NEW.policy_epoch < OLD.policy_epoch OR NEW.freeze_epoch < OLD.freeze_epoch)
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state autoclear epochs are monotonic');
END;
"#;

/// Additive `v16 -> v17` `STRICT` tables (`contract_batches`, `contract_batch_repos`) and
/// `review_unit_proofs` `CHECK` swap adding `'NarrowPrecondition'` (`RFC-B`).
///
/// Caller MUST execute `PRAGMA foreign_keys = OFF;` **outside** `BEGIN IMMEDIATE` before
/// running this DDL, run `PRAGMA foreign_key_check;`, and restore `PRAGMA foreign_keys = ON;`.
pub const KERNEL_V17_DDL: &str = r#"
CREATE TABLE contract_batches (
    batch_id BLOB PRIMARY KEY CHECK (length(batch_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    project_id BLOB NOT NULL CHECK (length(project_id) = 16) REFERENCES multi_repo_projects(project_id) ON DELETE RESTRICT,
    contract_tx_id BLOB NOT NULL UNIQUE CHECK (length(contract_tx_id) = 16),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('OpenApi','Protobuf','CargoPatchOverlay','GenericCommand')),
    stage TEXT NOT NULL CHECK (stage IN ('Expand','Migrate','Contract')),
    state TEXT NOT NULL CHECK (state IN ('Draft','Verifying','Verified','Expanding','Migrating','Contracting','Landed','Blocked','Reverting','Reverted','Compensated')),
    summary TEXT NOT NULL CHECK (length(summary) <= 512),
    skew_ok INTEGER NOT NULL DEFAULT 0 CHECK (skew_ok IN (0, 1)),
    revert_verified INTEGER NOT NULL DEFAULT 0 CHECK (revert_verified IN (0, 1)),
    manifest_cas_blake3 BLOB NOT NULL CHECK (length(manifest_cas_blake3) = 32),
    traceparent TEXT NOT NULL CHECK (length(traceparent) = 55),
    audit_event_id BLOB NULL CHECK (audit_event_id IS NULL OR length(audit_event_id) = 16),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_contract_batches_project_stage
    ON contract_batches(project_id, stage, updated_ns);

CREATE TABLE contract_batch_repos (
    batch_id BLOB NOT NULL CHECK (length(batch_id) = 16) REFERENCES contract_batches(batch_id) ON DELETE CASCADE,
    repo_id TEXT NOT NULL CHECK (length(repo_id) BETWEEN 1 AND 128),
    repo_rel_path TEXT NOT NULL CHECK (length(repo_rel_path) BETWEEN 1 AND 256),
    target_branch TEXT NOT NULL CHECK (length(target_branch) BETWEEN 1 AND 256),
    stage TEXT NOT NULL CHECK (stage IN ('Expand','Migrate','Contract')),
    state TEXT NOT NULL CHECK (state IN ('Pending','OverlayPassed','OverlayFailed','StagingReady','Landed','ConflictWaiting','RevertReady','Reverted','Compensated')),
    staging_ref TEXT NOT NULL CHECK (staging_ref LIKE 'refs/heads/srx-contract/%'),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    expected_tip_oid BLOB NULL CHECK (expected_tip_oid IS NULL OR length(expected_tip_oid) = 32),
    revert_commit_oid BLOB NULL CHECK (revert_commit_oid IS NULL OR length(revert_commit_oid) = 32),
    verifier_digest BLOB NULL CHECK (verifier_digest IS NULL OR length(verifier_digest) = 32),
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (batch_id, repo_id),
    CHECK (oid_algo = 2 OR expected_tip_oid IS NULL OR substr(expected_tip_oid, 21, 12) = zeroblob(12)),
    CHECK (oid_algo = 2 OR revert_commit_oid IS NULL OR substr(revert_commit_oid, 21, 12) = zeroblob(12))
) STRICT;

CREATE INDEX idx_contract_batch_repos_branch
    ON contract_batch_repos(repo_id, target_branch, state);

CREATE TABLE review_unit_proofs_v17 (
    review_id BLOB PRIMARY KEY CHECK (length(review_id) = 16) REFERENCES review_units(review_id) ON DELETE CASCADE,
    repo_id TEXT NOT NULL,
    obligation_kind TEXT NOT NULL CHECK (obligation_kind IN ('FormatOnly','DocsOnly','ScipExactRename','DeterministicCheck','FormalProof')),
    tier TEXT NOT NULL CHECK (tier IN ('AutoVerified','StandardReview','WalkthroughRequired')),
    trigger_sentence TEXT NOT NULL CHECK (length(trigger_sentence) <= 256),
    touches_protected_root INTEGER NOT NULL DEFAULT 0 CHECK (touches_protected_root IN (0, 1)),
    graph_completeness TEXT NOT NULL CHECK (graph_completeness IN ('Exact','Partial','Truncated','UnsupportedLang')),
    assertions_dropped INTEGER NOT NULL DEFAULT 0 CHECK (assertions_dropped IN (0, 1)),
    proof_bundle_cas_blake3 BLOB NOT NULL CHECK (length(proof_bundle_cas_blake3) = 32),
    walkthrough_cas_blake3 BLOB NULL CHECK (walkthrough_cas_blake3 IS NULL OR length(walkthrough_cas_blake3) = 32),
    policy_epoch INTEGER NOT NULL CHECK (policy_epoch >= 1),
    disposition TEXT NULL CHECK (disposition IS NULL OR disposition IN ('FixCode','AcceptRisk','BatchApprove','BreakGlass','NarrowPrecondition')),
    disposition_reason TEXT NULL CHECK (disposition_reason IS NULL OR length(disposition_reason) <= 1024),
    expires_ns INTEGER NULL,
    actor_id TEXT NULL,
    audit_event_id BLOB NULL CHECK (audit_event_id IS NULL OR length(audit_event_id) = 16),
    updated_ns INTEGER NOT NULL,
    CHECK (
        disposition NOT IN ('AcceptRisk','BreakGlass','NarrowPrecondition')
        OR (disposition_reason IS NOT NULL AND length(trim(disposition_reason)) > 0)
    ),
    CHECK (
        disposition <> 'AcceptRisk'
        OR (expires_ns IS NOT NULL AND expires_ns > updated_ns AND expires_ns <= updated_ns + 2592000000000000)
    )
) STRICT;

INSERT INTO review_unit_proofs_v17 (
    review_id, repo_id, obligation_kind, tier, trigger_sentence, touches_protected_root,
    graph_completeness, assertions_dropped, proof_bundle_cas_blake3, walkthrough_cas_blake3,
    policy_epoch, disposition, disposition_reason, expires_ns, actor_id, audit_event_id, updated_ns
)
SELECT
    review_id, repo_id, obligation_kind, tier, trigger_sentence, touches_protected_root,
    graph_completeness, assertions_dropped, proof_bundle_cas_blake3, walkthrough_cas_blake3,
    policy_epoch, disposition, disposition_reason, expires_ns, actor_id, audit_event_id, updated_ns
FROM review_unit_proofs;

DROP TABLE review_unit_proofs;
ALTER TABLE review_unit_proofs_v17 RENAME TO review_unit_proofs;

CREATE INDEX idx_review_unit_proofs_open
    ON review_unit_proofs(repo_id, tier, updated_ns)
    WHERE disposition IS NULL;

CREATE INDEX idx_review_unit_proofs_recent
    ON review_unit_proofs(repo_id, updated_ns);
"#;

/// Additive `v17 -> v18` table storing one-time `UserGlobal` acknowledgments for `BestEffort` OS confinement (`S-05`, `Q3`).
pub const KERNEL_V18_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS best_effort_acknowledgments (
    host_id TEXT NOT NULL CHECK (length(host_id) > 0 AND length(host_id) <= 255),
    os TEXT NOT NULL CHECK (length(os) > 0 AND length(os) <= 64),
    egress_tier TEXT NOT NULL CHECK (egress_tier IN ('BestEffort')),
    backend_id TEXT NOT NULL CHECK (length(backend_id) > 0 AND length(backend_id) <= 128),
    acknowledged_ns INTEGER NOT NULL CHECK (acknowledged_ns > 0),
    scope TEXT NOT NULL DEFAULT 'UserGlobal' CHECK (scope = 'UserGlobal'),
    PRIMARY KEY (host_id, os, egress_tier)
) STRICT;
"#;

/// Additive `v18 -> v19` table for causal incident reproducers (`RFC-C1`, `design/repro.md`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the `VACUUM INTO` backup intact.
pub const KERNEL_V19_DDL: &str = r#"
CREATE TABLE incident_reproducers (
    repro_id BLOB PRIMARY KEY CHECK (length(repro_id) = 16),
    repo_id TEXT NOT NULL,
    trace_id TEXT NOT NULL CHECK (length(trace_id) > 0 AND length(trace_id) <= 128),
    linked_turn_id BLOB NOT NULL CHECK (length(linked_turn_id) = 16)
        REFERENCES replay_turns_v2(turn_id) ON DELETE RESTRICT,
    review_id BLOB NULL CHECK (review_id IS NULL OR length(review_id) = 16)
        REFERENCES review_units(review_id) ON DELETE SET NULL,
    bundle_cas_blake3 BLOB NOT NULL CHECK (length(bundle_cas_blake3) = 32),
    tape_cas_blake3 BLOB NOT NULL CHECK (length(tape_cas_blake3) = 32),
    env_canon_sha256 BLOB NOT NULL CHECK (length(env_canon_sha256) = 32),
    counterfactual_diff_digest BLOB NULL
        CHECK (counterfactual_diff_digest IS NULL OR length(counterfactual_diff_digest) = 32),
    scrub_mode TEXT NOT NULL CHECK (scrub_mode IN ('PseudonymizedEphemeral','DeclassifiedPinned')),
    declassification_receipt_id BLOB NULL
        CHECK (declassification_receipt_id IS NULL OR length(declassification_receipt_id) = 16),
    trust_rank INTEGER NOT NULL DEFAULT 0 CHECK (trust_rank = 0),
    outcome TEXT NOT NULL CHECK (outcome IN (
        'Pending','ReproducedRed','FixedGreen','TapeDiverged',
        'TwinInfraDiverged','NonDeterministicFlaky'
    )),
    divergence_span_key TEXT NULL CHECK (divergence_span_key IS NULL OR length(divergence_span_key) <= 256),
    proof_decayed INTEGER NOT NULL DEFAULT 0 CHECK (proof_decayed IN (0, 1)),
    audit_event_id BLOB NULL CHECK (audit_event_id IS NULL OR length(audit_event_id) = 16),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    CHECK (
        scrub_mode <> 'DeclassifiedPinned'
        OR declassification_receipt_id IS NOT NULL
    )
) STRICT;

CREATE INDEX idx_incident_reproducers_repo_outcome
    ON incident_reproducers(repo_id, outcome, updated_ns);

CREATE INDEX idx_incident_reproducers_trace
    ON incident_reproducers(trace_id);

CREATE INDEX idx_incident_reproducers_turn
    ON incident_reproducers(linked_turn_id);
"#;

/// Additive `v19 -> v20` schema for Multica v0.19.0 solo workflow parity (`ADR-0044`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the backup intact.
pub const KERNEL_V20_DDL: &str = r#"
ALTER TABLE plan_exec_links ADD COLUMN step_seq INTEGER NOT NULL DEFAULT 0 CHECK (step_seq >= 0);
ALTER TABLE plan_exec_links ADD COLUMN expected_step TEXT NULL;
ALTER TABLE plan_exec_links ADD COLUMN state_blake3 BLOB NULL CHECK (state_blake3 IS NULL OR length(state_blake3) = 32);
CREATE UNIQUE INDEX uq_plan_exec_active_task ON plan_exec_links (task_id) WHERE link_state = 'Active';

ALTER TABLE local_automations ADD COLUMN timezone TEXT NULL;
ALTER TABLE local_automations ADD COLUMN last_scheduled_utc_ns INTEGER NULL;
ALTER TABLE local_automations ADD COLUMN max_usd_per_day_micro_usd INTEGER NULL
    CHECK (max_usd_per_day_micro_usd IS NULL OR max_usd_per_day_micro_usd >= 0);

ALTER TABLE worktree_ports ADD COLUMN owner_pid INTEGER NULL CHECK (owner_pid IS NULL OR owner_pid > 0);
ALTER TABLE worktree_ports ADD COLUMN ttl_secs INTEGER NULL CHECK (ttl_secs IS NULL OR ttl_secs > 0);

CREATE TABLE wakeup_rules (
    wakeup_id          BLOB PRIMARY KEY CHECK (length(wakeup_id) = 16),
    workspace_id       BLOB NOT NULL CHECK (length(workspace_id) = 16),
    task_id            BLOB NOT NULL CHECK (length(task_id) = 16) REFERENCES dag_nodes(task_id) ON DELETE CASCADE,
    trigger_kind       TEXT NOT NULL CHECK (trigger_kind IN ('file_digest','task_state')),
    predicate_jcs      TEXT NOT NULL,
    max_fires          INTEGER NOT NULL CHECK (max_fires >= 0),
    cooldown_secs      INTEGER NOT NULL CHECK (cooldown_secs >= 15),
    deadline_ns        INTEGER NULL,
    enabled            INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    breaker_paused     INTEGER NOT NULL DEFAULT 0 CHECK (breaker_paused IN (0, 1)),
    last_eval_ns       INTEGER NOT NULL DEFAULT 0,
    last_decision_code TEXT NOT NULL DEFAULT 'NeverRun'
        CHECK (last_decision_code IN ('NeverRun','Disabled','Cooldown','NoMatch','Fired','CapExceeded','BreakerPaused','DeadlinePassed')),
    consecutive_skips  INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_skips >= 0),
    pass_count         INTEGER NOT NULL DEFAULT 0 CHECK (pass_count >= 0),
    next_fire_ns       INTEGER NULL,
    created_ns         INTEGER NOT NULL
) STRICT;

CREATE TABLE wakeup_windows (
    workspace_id    BLOB NOT NULL CHECK (length(workspace_id) = 16),
    hour_bucket_utc INTEGER NOT NULL CHECK (hour_bucket_utc >= 0),
    fire_count      INTEGER NOT NULL CHECK (fire_count BETWEEN 0 AND 20),
    updated_ns      INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, hour_bucket_utc)
) STRICT;

CREATE INDEX idx_wakeup_rules_task_enabled ON wakeup_rules (task_id, enabled);
CREATE INDEX idx_wakeup_rules_next_fire ON wakeup_rules (next_fire_ns) WHERE enabled = 1;
"#;

/// Additive `v20 -> v21` tables and monotonic trigger for lexicographic HAVO and taste priors (`RFC-H1`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the backup intact.
pub const KERNEL_V21_DDL: &str = r#"
CREATE TABLE havo_attention_rollups (
    source_event_id BLOB PRIMARY KEY CHECK (length(source_event_id) = 16),
    task_id BLOB NOT NULL CHECK (length(task_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    review_id BLOB NULL CHECK (review_id IS NULL OR length(review_id) = 16),
    repo_id TEXT NOT NULL CHECK (length(repo_id) > 0 AND length(repo_id) <= 256),
    surface TEXT NOT NULL CHECK (surface IN ('Cli','Tui','Desktop','WebZeroJs')),
    surface_measured INTEGER NOT NULL CHECK (surface_measured IN (0, 1)),
    obligation_kind TEXT NOT NULL CHECK (obligation_kind IN ('FormatOnly','DocsOnly','ScipExactRename','DeterministicCheck','FormalProof')),
    tier TEXT NOT NULL CHECK (tier IN ('AutoVerified','StandardReview','WalkthroughRequired')),
    active_review_ms INTEGER NOT NULL CHECK (active_review_ms >= 0 AND active_review_ms <= 86400000),
    human_wait_ms INTEGER NOT NULL CHECK (human_wait_ms >= 0),
    prompt_interrupts INTEGER NOT NULL CHECK (prompt_interrupts >= 0 AND prompt_interrupts <= 100),
    policy_approvals_shown INTEGER NOT NULL CHECK (policy_approvals_shown >= 0 AND policy_approvals_shown <= 100),
    assumptions_overridden INTEGER NOT NULL CHECK (assumptions_overridden >= 0 AND assumptions_overridden <= 100),
    override_kind TEXT NOT NULL CHECK (override_kind IN ('None','AcceptRisk','BreakGlass','Unfreeze')),
    cost_micro_usd INTEGER NOT NULL CHECK (cost_micro_usd >= 0),
    verified_outcome_digest BLOB NULL CHECK (verified_outcome_digest IS NULL OR length(verified_outcome_digest) = 32),
    p0_p1_escape INTEGER NOT NULL DEFAULT 0 CHECK (p0_p1_escape IN (0, 1)),
    escape_incident_id TEXT NULL CHECK (escape_incident_id IS NULL OR (length(escape_incident_id) > 0 AND length(escape_incident_id) <= 128)),
    created_ns INTEGER NOT NULL CHECK (created_ns > 0),
    CHECK (p0_p1_escape = 0 OR escape_incident_id IS NOT NULL)
) STRICT;
CREATE INDEX idx_havo_rollups_repo_time ON havo_attention_rollups (repo_id, created_ns);
CREATE INDEX idx_havo_rollups_task_change ON havo_attention_rollups (task_id, change_id);
CREATE INDEX idx_havo_rollups_review ON havo_attention_rollups (review_id) WHERE review_id IS NOT NULL;
CREATE INDEX idx_havo_rollups_escapes ON havo_attention_rollups (repo_id, created_ns) WHERE p0_p1_escape = 1;

CREATE TABLE taste_priors (
    repo_root_hash BLOB NOT NULL CHECK (length(repo_root_hash) = 32),
    decision_key TEXT NOT NULL CHECK (length(decision_key) > 0 AND length(decision_key) <= 128),
    default_value TEXT NOT NULL CHECK (length(default_value) > 0 AND length(default_value) <= 128),
    reversibility TEXT NOT NULL CHECK (reversibility IN ('Reversible','HardToReverse')),
    accept_count INTEGER NOT NULL DEFAULT 0 CHECK (accept_count >= 0),
    reject_count INTEGER NOT NULL DEFAULT 0 CHECK (reject_count >= 0),
    pinned_rule_id TEXT NULL CHECK (pinned_rule_id IS NULL OR length(pinned_rule_id) <= 128),
    forgotten_ns INTEGER NULL CHECK (forgotten_ns IS NULL OR forgotten_ns > 0),
    reset_epoch INTEGER NOT NULL DEFAULT 0 CHECK (reset_epoch >= 0),
    updated_ns INTEGER NOT NULL CHECK (updated_ns > 0),
    PRIMARY KEY (repo_root_hash, decision_key)
) STRICT;

CREATE TABLE taste_event_dedup (
    repo_root_hash BLOB NOT NULL CHECK (length(repo_root_hash) = 32),
    source_event_id BLOB NOT NULL CHECK (length(source_event_id) = 16),
    created_ns INTEGER NOT NULL CHECK (created_ns > 0),
    PRIMARY KEY (repo_root_hash, source_event_id)
) STRICT;
CREATE INDEX idx_taste_dedup_created ON taste_event_dedup (created_ns);

CREATE TRIGGER trg_org_policy_state_taste_monotonic
BEFORE UPDATE ON org_policy_state
WHEN OLD.org_scope LIKE 'taste:%'
 AND NEW.policy_epoch < OLD.policy_epoch
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state taste reset_epoch is monotonic');
END;
"#;

/// Additive `v21 -> v22` `NonRewindable` table for Ed25519-signed scheduled grants (`ADR-0046`).
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the backup intact.
pub const KERNEL_V22_DDL: &str = r#"
CREATE TABLE scheduled_grants (
    grant_id                BLOB PRIMARY KEY CHECK (length(grant_id) = 16),
    automation_id           BLOB NOT NULL CHECK (length(automation_id) = 16),
    workspace_id            BLOB NOT NULL CHECK (length(workspace_id) = 16),
    dep_class               TEXT NOT NULL CHECK (dep_class IN ('ExternalOnly','RepoScoped')),
    repo_head_oid           BLOB NOT NULL CHECK (length(repo_head_oid) = 20 OR length(repo_head_oid) = 32),
    allow_head_drift        INTEGER NOT NULL DEFAULT 0 CHECK (allow_head_drift IN (0, 1)),
    prompt_blake3           BLOB NOT NULL CHECK (length(prompt_blake3) = 32),
    allowed_tools_blake3    BLOB NOT NULL CHECK (length(allowed_tools_blake3) = 32),
    issuer_pubkey           BLOB NOT NULL CHECK (length(issuer_pubkey) = 32),
    signature               BLOB NOT NULL CHECK (length(signature) = 64),
    revocation_epoch        INTEGER NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
    revoked_ns              INTEGER NULL,
    max_runs                INTEGER NOT NULL CHECK (max_runs >= 1),
    runs_used               INTEGER NOT NULL DEFAULT 0 CHECK (runs_used >= 0),
    max_usd_per_day_micro   INTEGER NOT NULL CHECK (max_usd_per_day_micro >= 0),
    max_usd_total_micro     INTEGER NOT NULL CHECK (max_usd_total_micro >= 0),
    spent_micro_usd         INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    sandbox_tier            TEXT NOT NULL,
    egress_tier             TEXT NOT NULL,
    not_before_ns           INTEGER NOT NULL,
    expires_ns              INTEGER NOT NULL CHECK (expires_ns > not_before_ns),
    created_ns              INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_scheduled_grants_auto ON scheduled_grants (automation_id, revoked_ns);
"#;

/// Converged `v22 -> v23` DDL (`ADR-0046`): daily spend table, scope columns, monotonic trigger,
/// and `spend_reservations` table-swap adding `'grant'` kind and `grant_id`.
/// Callers must execute `PRAGMA foreign_keys = OFF` outside `BEGIN IMMEDIATE` before applying.
pub const KERNEL_V23_DDL: &str = r#"
ALTER TABLE scheduled_grants ADD COLUMN grant_kind TEXT NOT NULL DEFAULT 'Timer' CHECK (grant_kind IN ('Timer','Webhook'));
ALTER TABLE scheduled_grants ADD COLUMN repo_root_blake3 BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000';
ALTER TABLE scheduled_grants ADD COLUMN scoped_paths_blake3 BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000';
ALTER TABLE scheduled_grants ADD COLUMN allowed_endpoint_ids_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scheduled_grants ADD COLUMN model_allowlist_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scheduled_grants ADD COLUMN max_action_risk INTEGER NOT NULL DEFAULT 0 CHECK (max_action_risk BETWEEN 0 AND 4);
ALTER TABLE scheduled_grants ADD COLUMN grant_bytes BLOB NOT NULL DEFAULT X'00';

CREATE TABLE scheduled_grant_daily_spend (
    grant_id           BLOB NOT NULL CHECK (length(grant_id) = 16) REFERENCES scheduled_grants(grant_id),
    day_utc            INTEGER NOT NULL CHECK (day_utc >= 0),
    spent_micro_usd    INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    reserved_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
    PRIMARY KEY (grant_id, day_utc)
) STRICT;

CREATE TABLE spend_reservations_v23 (
    leg_id             TEXT PRIMARY KEY,
    reservation_kind   TEXT NOT NULL CHECK (reservation_kind IN ('llm','compute','grant')),
    grant_id           BLOB NULL CHECK (grant_id IS NULL OR length(grant_id) = 16),
    campaign_id        BLOB NULL CHECK (campaign_id IS NULL OR length(campaign_id) = 16),
    task_id            BLOB NULL CHECK (task_id IS NULL OR length(task_id) = 16),
    session_id         BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16),
    request_id         TEXT NOT NULL,
    target_id          TEXT NOT NULL,
    reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    settled_micro_usd  INTEGER NULL,
    settled_estimated  INTEGER NOT NULL DEFAULT 0 CHECK (settled_estimated IN (0, 1)),
    state              TEXT NOT NULL CHECK (state IN ('reserved', 'settled', 'released')),
    expires_ns         INTEGER NOT NULL,
    created_ns         INTEGER NOT NULL,
    updated_ns         INTEGER NOT NULL,
    CHECK (reservation_kind != 'grant' OR grant_id IS NOT NULL)
) STRICT;

INSERT INTO spend_reservations_v23 (
    leg_id, reservation_kind, grant_id, campaign_id, task_id, session_id,
    request_id, target_id, reserved_micro_usd, settled_micro_usd, settled_estimated,
    state, expires_ns, created_ns, updated_ns
)
SELECT
    leg_id, reservation_kind, NULL, campaign_id, task_id, session_id,
    request_id, target_id, reserved_micro_usd, settled_micro_usd, settled_estimated,
    state, expires_ns, created_ns, updated_ns
FROM spend_reservations;

DROP TABLE spend_reservations;
ALTER TABLE spend_reservations_v23 RENAME TO spend_reservations;

CREATE UNIQUE INDEX uq_spend_res_grant_req
    ON spend_reservations (grant_id, request_id)
    WHERE grant_id IS NOT NULL;

CREATE TRIGGER trg_scheduled_grants_monotonic
BEFORE UPDATE ON scheduled_grants
BEGIN
    SELECT RAISE(ABORT, 'scheduled_grants revoked_ns cannot clear')
    WHERE OLD.revoked_ns IS NOT NULL AND NEW.revoked_ns IS NULL;
    SELECT RAISE(ABORT, 'scheduled_grants runs_used cannot decrease')
    WHERE NEW.runs_used < OLD.runs_used;
    SELECT RAISE(ABORT, 'scheduled_grants spent_micro_usd cannot decrease')
    WHERE NEW.spent_micro_usd < OLD.spent_micro_usd;
    SELECT RAISE(ABORT, 'scheduled_grants revocation_epoch cannot decrease')
    WHERE NEW.revocation_epoch < OLD.revocation_epoch;
END;
"#;

/// Additive `v23 -> v24` DDL (`RFC-H1B`, `design/speculate.md`): speculative pre-build drafts.
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the `VACUUM INTO` backup intact.
pub const KERNEL_V24_DDL: &str = r#"
CREATE TABLE speculative_prebuilds (
    draft_id BLOB PRIMARY KEY CHECK (length(draft_id) = 16),
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    plan_item_id TEXT NOT NULL CHECK (length(plan_item_id) BETWEEN 1 AND 128),
    plan_digest_blake3 BLOB NOT NULL CHECK (length(plan_digest_blake3) = 32),
    base_head_oid BLOB NOT NULL CHECK (length(base_head_oid) IN (20, 32)),
    worktree_lease_id BLOB NULL CHECK (worktree_lease_id IS NULL OR length(worktree_lease_id) = 16),
    ghost_commit_oid BLOB NULL CHECK (ghost_commit_oid IS NULL OR length(ghost_commit_oid) IN (20, 32)),
    state TEXT NOT NULL CHECK (state IN ('Queued','Building','Ready','Opened','Evicted','Failed')),
    evidence_cas_blake3 BLOB NULL CHECK (evidence_cas_blake3 IS NULL OR length(evidence_cas_blake3) = 32),
    cloud_spend_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (cloud_spend_micro_usd >= 0),
    created_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL CHECK (expires_ns > created_ns),
    evicted_reason TEXT NULL CHECK (evicted_reason IS NULL OR length(evicted_reason) <= 256)
) STRICT;

CREATE INDEX idx_speculative_prebuilds_workspace_state
    ON speculative_prebuilds (workspace_id, state, created_ns);
"#;

/// Additive `v24 -> v25` DDL (`RFC-H1C`, `design/checkers.md`): `Lane 1` checker stats and symbol OCC leases.
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the backup intact.
pub const KERNEL_V25_DDL: &str = r#"
CREATE TABLE checker_library_stats (
    checker_id              TEXT PRIMARY KEY,
    wasm_blake3             BLOB NOT NULL CHECK (length(wasm_blake3) = 32),
    liveness_receipt_blake3 BLOB NOT NULL CHECK (length(liveness_receipt_blake3) = 32),
    retired_approval_blake3 BLOB NULL CHECK (retired_approval_blake3 IS NULL OR length(retired_approval_blake3) = 32),
    state                   TEXT NOT NULL CHECK (state IN ('Draft','Active','Quarantined','Retired')),
    runs_total              INTEGER NOT NULL DEFAULT 0 CHECK (runs_total >= 0),
    catches_total           INTEGER NOT NULL DEFAULT 0 CHECK (catches_total >= 0),
    false_positives_total   INTEGER NOT NULL DEFAULT 0 CHECK (false_positives_total >= 0),
    p95_ms                  INTEGER NOT NULL DEFAULT 0 CHECK (p95_ms >= 0),
    updated_ns              INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_checker_library_stats_state
    ON checker_library_stats (state, updated_ns);

CREATE TABLE symbol_edit_leases (
    lease_id           BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    workspace_id       BLOB NOT NULL CHECK (length(workspace_id) = 16),
    symbol_id          TEXT NOT NULL,
    file_path          TEXT NOT NULL,
    owner_session_id   BLOB NOT NULL CHECK (length(owner_session_id) = 16),
    graph_completeness TEXT NOT NULL CHECK (graph_completeness = 'Exact'),
    retry_count        INTEGER NOT NULL DEFAULT 0 CHECK (retry_count BETWEEN 0 AND 2),
    expires_ns         INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_symbol_edit_leases_workspace_symbol
    ON symbol_edit_leases (workspace_id, symbol_id, expires_ns);
"#;

/// Additive `v25 -> v26` DDL (`RFC-H2`, `design/envelopes.md`): delegated envelopes,
/// ratification proposals, A2A contract negotiations, and monotonic trigger.
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the backup intact.
pub const KERNEL_V26_DDL: &str = r#"
CREATE TABLE delegated_envelopes (
    envelope_id          BLOB PRIMARY KEY CHECK (length(envelope_id) = 16),
    workspace_id         BLOB NOT NULL CHECK (length(workspace_id) = 16),
    template_id          TEXT NOT NULL CHECK (template_id IN ('read_only_triage','twin_repro_patch','canary_rollback_only','a2a_draft_negotiator','custom')),
    tighten_cedar_blake3 BLOB NOT NULL CHECK (length(tighten_cedar_blake3) = 32),
    issuer_pubkey        BLOB NOT NULL CHECK (length(issuer_pubkey) = 32),
    signature            BLOB NOT NULL CHECK (length(signature) = 64),
    revocation_epoch     INTEGER NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
    revoked_ns           INTEGER NULL,
    max_usd_total_micro  INTEGER NOT NULL CHECK (max_usd_total_micro >= 0),
    spent_micro_usd      INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    not_before_ns        INTEGER NOT NULL,
    expires_ns           INTEGER NOT NULL CHECK (expires_ns > not_before_ns),
    created_ns           INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_delegated_envelopes_workspace_revoked
    ON delegated_envelopes (workspace_id, revoked_ns, expires_ns);

CREATE TABLE ratification_proposals (
    proposal_id             BLOB PRIMARY KEY CHECK (length(proposal_id) = 16),
    envelope_id             BLOB NOT NULL CHECK (length(envelope_id) = 16),
    loop_kind               TEXT NOT NULL CHECK (loop_kind IN ('DevProd','Compiler','A2aContract')),
    proof_bundle_blake3     BLOB NOT NULL CHECK (length(proof_bundle_blake3) = 32),
    status                  TEXT NOT NULL CHECK (status IN ('Pending','Ratified','Rejected','Expired')),
    decision_receipt_blake3 BLOB NULL CHECK (decision_receipt_blake3 IS NULL OR length(decision_receipt_blake3) = 32),
    created_ns              INTEGER NOT NULL,
    decided_ns              INTEGER NULL
) STRICT;

CREATE INDEX idx_ratification_proposals_status_created
    ON ratification_proposals (status, created_ns);

CREATE TABLE a2a_contract_negotiations (
    negotiation_id     BLOB PRIMARY KEY CHECK (length(negotiation_id) = 16),
    peer_card_blake3   BLOB NOT NULL CHECK (length(peer_card_blake3) = 32),
    peer_trust_rank    INTEGER NOT NULL CHECK (peer_trust_rank = 0),
    state              TEXT NOT NULL CHECK (state IN ('Proposed','Counteroffered','VerifiedDraft','Ratified','Rejected','Expired')),
    contract_batch_id  BLOB NULL CHECK (contract_batch_id IS NULL OR length(contract_batch_id) = 16),
    payload_cas_blake3 BLOB NOT NULL CHECK (length(payload_cas_blake3) = 32),
    updated_ns         INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_org_policy_state_delegated_monotonic
BEFORE UPDATE ON org_policy_state
WHEN OLD.org_scope LIKE 'delegated:%'
 AND (NEW.policy_epoch < OLD.policy_epoch OR NEW.freeze_epoch < OLD.freeze_epoch)
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state delegated epochs are monotonic');
END;
"#;

/// Additive `v26 -> v27` DDL (`RFC-H3`, `design/evolution.md`): off-box GPU LoRA adapters,
/// evolution candidates, search value budgets, and monotonic trigger.
/// Intentionally omits `IF NOT EXISTS` so a corrupt pre-existing table fails the migration
/// transaction and restores the backup intact.
pub const KERNEL_V27_DDL: &str = r#"
CREATE TABLE lora_adapters (
    adapter_id                      BLOB PRIMARY KEY CHECK (length(adapter_id) = 16),
    workspace_id                    BLOB NOT NULL CHECK (length(workspace_id) = 16),
    base_model_sha256               BLOB NOT NULL CHECK (length(base_model_sha256) = 32),
    weights_blake3                  BLOB NOT NULL CHECK (length(weights_blake3) = 32),
    training_manifest_blake3        BLOB NOT NULL CHECK (length(training_manifest_blake3) = 32),
    declassification_receipt_blake3 BLOB NULL CHECK (declassification_receipt_blake3 IS NULL OR length(declassification_receipt_blake3) = 32),
    min_host_vram_gib               INTEGER NOT NULL CHECK (min_host_vram_gib >= 64),
    canary_pass                     INTEGER NOT NULL DEFAULT 0 CHECK (canary_pass IN (0, 1)),
    eval_pass3_delta_bp             INTEGER NOT NULL DEFAULT 0,
    state                           TEXT NOT NULL CHECK (state IN ('Queued','Trained','EvalPassed','Promoted','Frozen','Retired')),
    created_ns                      INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_lora_adapters_workspace_state
    ON lora_adapters (workspace_id, state, created_ns);

CREATE TABLE evolution_candidates (
    candidate_id                    BLOB PRIMARY KEY CHECK (length(candidate_id) = 16),
    workspace_id                    BLOB NOT NULL CHECK (length(workspace_id) = 16),
    cedar_non_widening_proof_blake3 BLOB NOT NULL CHECK (length(cedar_non_widening_proof_blake3) = 32),
    source_min_trust_rank           INTEGER NOT NULL CHECK (source_min_trust_rank BETWEEN 0 AND 4),
    zone01_hash_sha256              BLOB NOT NULL CHECK (length(zone01_hash_sha256) = 32),
    eval_pass3_bp                   INTEGER NOT NULL CHECK (eval_pass3_bp BETWEEN 0 AND 10000),
    usd_per_outcome_micro           INTEGER NOT NULL CHECK (usd_per_outcome_micro >= 0),
    state                           TEXT NOT NULL CHECK (state IN ('Draft','Verified','Promoted','Frozen','Rejected')),
    created_ns                      INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_evolution_candidates_workspace_state
    ON evolution_candidates (workspace_id, state, created_ns);

CREATE TABLE search_value_budgets (
    budget_id                 BLOB PRIMARY KEY CHECK (length(budget_id) = 16),
    run_id                    BLOB NOT NULL CHECK (length(run_id) = 16),
    single_shot_cap_micro_usd INTEGER NOT NULL CHECK (single_shot_cap_micro_usd >= 0),
    search_cap_micro_usd      INTEGER NOT NULL CHECK (search_cap_micro_usd <= single_shot_cap_micro_usd * 2),
    spent_micro_usd           INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    created_ns                INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_search_value_budgets_run_id
    ON search_value_budgets (run_id, created_ns);

CREATE TRIGGER trg_org_policy_state_evolution_monotonic
BEFORE UPDATE ON org_policy_state
WHEN OLD.org_scope LIKE 'evolution:%'
 AND (NEW.policy_epoch < OLD.policy_epoch OR NEW.freeze_epoch < OLD.freeze_epoch)
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state evolution epochs are monotonic');
END;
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
        assert!(resolve_and_check_db_path(Path::new(" /tmp/srx.db")).is_err());
        assert!(resolve_and_check_db_path(Path::new("/tmp/srx.db ")).is_err());
        assert!(resolve_and_check_db_path(Path::new("/tmp/ srx.db")).is_err());

        #[cfg(unix)]
        {
            let dir = std::env::temp_dir()
                .join(format!("srx-ddl-symlink-ancestor-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let real_sub = dir.join("real").join("sub");
            let sym = dir.join("sym");
            std::fs::create_dir_all(&real_sub).unwrap_or_else(|e| panic!("mkdir real_sub: {e}"));
            std::os::unix::fs::symlink(dir.join("real"), &sym)
                .unwrap_or_else(|e| panic!("symlink real: {e}"));
            assert!(resolve_and_check_db_path(&sym.join("srx.db")).is_err());
            assert!(resolve_and_check_db_path(&sym.join("sub").join("srx.db")).is_err());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
