#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Root-confined OS primitives for `srxd`, `srx-kernel`, and CLI offline operations.

mod coalesce;
#[cfg(unix)]
pub mod confined_io;
pub mod daemon_boot;
#[cfg(feature = "depot")]
pub mod depot;
#[cfg(feature = "desktop")]
pub mod desktop;
mod fs;
pub mod hardware;
mod libexec;
mod lock;
pub mod memory;
mod parent;
mod platform;
mod tar;
pub mod timezone;
#[cfg(feature = "update-state")]
pub mod update_state;
pub mod workspace_ro;

pub(crate) const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub(crate) fn is_invisible_format(c: char) -> bool {
    c.is_control() || is_bidi_or_invisible(c)
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "conin$", "conout$", "prn", "aux", "nul", "com0", "com1", "com2", "com3", "com4",
    "com5", "com6", "com7", "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6",
    "lpt7", "lpt8", "lpt9",
];

pub(crate) fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim();
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}

pub use coalesce::{DEFAULT_COALESCE_WINDOW_NS, DefaultEventCoalescer, MAX_COALESCE_PENDING_PATHS};
#[cfg(unix)]
pub use confined_io::{
    CONFINED_PIPE_EXIT_GRACE, ConfinedPipeError, ConfinedPipeOutput, run_confined_pipes_unix,
};
pub use daemon_boot::{
    DaemonBootOptions, DaemonBootOutcome, MAX_DAEMON_LOG_BYTES, MAX_DAEMON_LOG_ROTATIONS,
    RotatingPrivateLog, ensure_daemon_ready, reap_stale_socket_if_refused, spawn_detached_daemon,
    windows_named_pipe_path_stub,
};
#[cfg(feature = "depot")]
pub use depot::{
    DEPOT_COMMITMENT_CONTEXT, DEPOT_COMPSIG_BYTES, DEPOT_MANIFEST_FILE, DEPOT_MAX_ENTRIES,
    DEPOT_MAX_MANIFEST_BYTES, DEPOT_MAX_REVOKED_KEYS, DEPOT_MAX_REVOKED_KEYS_BYTES,
    DEPOT_MAX_SLICE_BYTES, DEPOT_MAX_SLICES, DEPOT_SIG_FILE, DEPOT_STREAM_BUF_BYTES,
    DEPOT_SYNC_FRONTIER_FILE, DepotDigest, DepotEntry, DepotImportReport, DepotInputSpec,
    DepotManifest, DepotSigSigner, DepotSigVerifier, DepotSlice, FRONTIER_QR_MAX_BASE45_CHARS,
    FRONTIER_QR_MAX_BINARY_BYTES, FRONTIER_QR_MAX_FRAMES, FRONTIER_QR_PREFIX,
    SyncFrontierWaterline, cleanup_stale_staging_dirs, compute_manifest_commitment_xof48,
    compute_manifest_commitment_xof48_hex, copy_depot_dir, decode_base45,
    decode_frontier_optical_frames, encode_base45, encode_frontier_optical_frames,
    export_depot_local, export_depot_local_with_slice_cap, import_depot_manifest_first,
    parse_manifest_capped, parse_revoked_key_fingerprints, stream_digest_pair,
};
pub use fs::{
    ConfinedDir, NativeFs, enforce_sqlite_sidecar_custody_0600, ensure_clean_dir,
    ensure_private_dir, harden_file_mode_0400, harden_regular_file_mode_0600,
    open_new_file_nofollow, open_new_private_file, open_private_lock_file,
    open_private_truncate_nofollow, open_regular_read_nofollow,
    open_regular_read_nofollow_if_exists, open_regular_rw_nofollow, read_regular_file_capped,
    remove_dir_all_nofollow, remove_regular_file_nofollow, rename_nofollow, sync_dir_nofollow,
    validate_clean_dir_path, write_atomic_batch_under,
};
#[cfg(unix)]
pub use fs::{
    UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK, current_euid, current_uid, read_confined_private_file_unix,
};
pub use hardware::{
    NativePowerSourceProbe, PowerSourceProbe, RawGpuKind, RawHostProbes, RawPowerState,
    RawProbeStatus, RawRemoteState, RawThermalState, classify_gpu_probe, classify_remote_env,
    detect_host_probes, detect_host_probes_fast, detect_host_vram_fast, detect_pid_pss_kib,
    detect_pid_rss_bytes, detect_self_pss_kib, detect_self_rss_bytes, is_software_rasterizer_name,
    is_speculation_power_admitted, is_virtual_display_driver_name, parse_macos_defaults_bool,
    parse_proc_smaps_rollup_pss_kib, parse_proc_status_vm_rss_bytes, parse_ps_rss_kib_bytes,
    parse_windows_tasklist_rss_bytes,
};
pub use libexec::{
    is_safe_helper_file, is_safe_path_executable, platform_bin_name, resolve_helper_bin,
    resolve_helper_bin_from,
};
pub use lock::AdvisoryFileLock;
pub use memory::{
    MemoryPressureProbe, RawMemorySample, SystemMemoryProbe, exe_path_for_pid,
    listener_pid_for_port, total_memory_bytes,
};
pub use parent::{kill_process_group, parent_is_gone, parent_pid_args, watch_parent_from_args};
pub use platform::{
    LoopbackPortScanner, MAX_CLONE_DEPTH, MAX_CLONE_FILE_BYTES, MAX_CLONE_FILES,
    MAX_CLONE_TOTAL_BYTES, NativeCowClone, SystemClock, SystemEnv,
};
pub use tar::{
    DeterministicTarArchive, MAX_PAX_PATH_BYTES, MAX_PAX_PAYLOAD_BYTES, MAX_TAR_DECOMPRESS_RATIO,
    MAX_TAR_DEPTH, MAX_TAR_EXTRACT_BYTES, MAX_TAR_EXTRACT_ENTRIES, MAX_TAR_FILE_BYTES,
    MAX_TAR_FILES, MAX_TAR_TOTAL_BYTES, TarExtractReport,
};
#[cfg(feature = "update-state")]
pub use update_state::{
    BOOT_HEALTHY_UPTIME_SECS, BOOT_WATCHDOG_MAX_ATTEMPTS, BOOT_WATCHDOG_WINDOW_SECS,
    FAILED_ARTIFACT_PRUNE_AGE_SECS, MAX_UPDATE_STATE_BYTES, PendingAuditReceipt,
    TRIAL_LOCK_FILENAME, UPDATE_LOCK_FILENAME, UPDATE_STATE_FILENAME, UPDATE_STATE_SCHEMA_VERSION,
    UpdatePhase, UpdateState, acquire_update_lock, compare_update_semver, load_update_state,
    prune_stale_update_artifacts, rollback_standalone_slot, save_update_state, system_utc_secs,
    update_lock_path, update_state_path, validate_update_state,
};
pub use workspace_ro::{
    DEFAULT_RO_MAX_GLOB_RESULTS, DEFAULT_RO_MAX_GREP_MATCHES, DEFAULT_RO_MAX_LIST_ENTRIES,
    DEFAULT_RO_MAX_READ_BYTES, DEFAULT_RO_MAX_WALK_DEPTH, GrepMatchRo, GrepSearchRo,
    ReadFileRoOutput, glob_files_ro, grep_search_ro, is_denied_ro_path, list_dir_ro, read_file_ro,
};

/// Typed error returned by `srx-sys` OS adapters.
#[derive(Debug, thiserror::Error)]
pub enum SysError {
    #[error("path escaped allowed root: {0}")]
    PathTraversal(String),
    #[error("filesystem error: {0}")]
    Io(String),
    /// A confined path resolved inside the root but the file or directory does
    /// not exist. It is distinct from [`SysError::PathTraversal`], which marks a
    /// path that tried to leave the root. A caller never shows a missing file as
    /// an escape, and an escape never reveals whether an outside file exists.
    #[error("not found: {0}")]
    NotFound(String),
    #[error("platform capability unavailable: {0}")]
    Unsupported(String),
}

/// Monotonic/wall-clock timestamp provider.
pub trait OsClock: Send + Sync {
    fn now_ns(&self) -> i64;
}

/// Root-confined filesystem read/write provider.
pub trait OsFs: Send + Sync {
    /// Reads at most `max_bytes` from a regular file strictly beneath `root`.
    fn read_capped_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError>;

    /// Atomically writes `bytes` to a file strictly beneath `root`.
    fn write_atomic_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError>;

    /// Atomically writes `bytes` to a file strictly beneath `root`, keeping an existing
    /// regular target's Unix permission bits. A new file keeps the private `0600` creation
    /// mode. Non-Unix targets have no mode bits. The default forwards to `write_atomic_under`.
    fn write_atomic_preserving_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        self.write_atomic_under(root, rel_path, bytes)
    }
}

/// Process environment reader.
pub trait OsEnv: Send + Sync {
    fn get(&self, key: &str) -> Option<String>;
}

/// Non-blocking cross-process exclusive advisory file lock.
pub trait FileLock: Send + Sync {
    fn try_lock_exclusive(&self, path: &str) -> Result<bool, SysError>;
}

/// Copy-on-Write or symlink-rejecting recursive worktree cloner.
pub trait CowClone: Send + Sync {
    fn clone_tree(&self, src: &str, dst: &str) -> Result<(), SysError>;
}

/// Loopback port discovery adapter.
pub trait PortScanner: Send + Sync {
    fn list_loopback_ports(&self) -> Result<Vec<u16>, SysError>;
}

/// Deterministic USTAR archive writer.
pub trait TarArchive: Send + Sync {
    fn write_deterministic(&self, root: &str, dst: &str) -> Result<(), SysError>;
}

/// Time-windowed filesystem event coalescer.
pub trait EventCoalescer: Send + Sync {
    fn push_path(&mut self, rel_path: String, now_ns: i64) -> Vec<String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bidi_or_invisible_covers_deprecated_format_and_tag_chars() {
        for ch in [
            '\u{206A}',
            '\u{206B}',
            '\u{206C}',
            '\u{206D}',
            '\u{206E}',
            '\u{206F}',
            '\u{3164}',
            '\u{E0001}',
            '\u{E007F}',
        ] {
            assert!(
                is_bidi_or_invisible(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_bidi_or_invisible('a'));
    }

    #[test]
    fn windows_reserved_names_include_console_devices() {
        for seg in ["CONIN$", "conout$", "CONIN$.txt", "conout$.log", "NUL.txt"] {
            assert!(
                is_windows_reserved_name(seg),
                "expected reserved Windows device name: {seg}"
            );
        }
        assert!(!is_windows_reserved_name("console.txt"));
        assert!(!is_windows_reserved_name("config.toml"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_nofollow_and_nonblock_flags_are_nonzero() {
        assert_ne!(UNIX_O_NOFOLLOW, 0);
        assert_ne!(UNIX_O_NONBLOCK, 0);
    }
}
