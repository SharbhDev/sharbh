#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Root-confined OS primitives for `srxd`, `srx-kernel`, and CLI offline operations.

mod coalesce;
#[cfg(feature = "depot")]
pub mod depot;
#[cfg(feature = "desktop")]
pub mod desktop;
mod fs;
pub mod hardware;
mod libexec;
mod lock;
pub mod memory;
mod platform;
mod tar;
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
    "con", "conin$", "conout$", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5",
    "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8",
    "lpt9",
];

pub(crate) fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim();
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}

pub use coalesce::{DEFAULT_COALESCE_WINDOW_NS, DefaultEventCoalescer, MAX_COALESCE_PENDING_PATHS};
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
    ConfinedDir, NativeFs, ensure_clean_dir, open_new_private_file, open_regular_read_nofollow,
    read_regular_file_capped, remove_regular_file_nofollow, validate_clean_dir_path,
    write_atomic_batch_under,
};
pub use hardware::{
    RawGpuKind, RawHostProbes, RawPowerState, RawProbeStatus, RawRemoteState, RawThermalState,
    classify_gpu_probe, classify_remote_env, detect_host_probes, detect_host_probes_fast,
    detect_pid_pss_kib, detect_pid_rss_bytes, detect_self_pss_kib, detect_self_rss_bytes,
    is_software_rasterizer_name, is_virtual_display_driver_name, parse_macos_defaults_bool,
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
pub use platform::{
    LoopbackPortScanner, MAX_CLONE_DEPTH, MAX_CLONE_FILE_BYTES, MAX_CLONE_FILES,
    MAX_CLONE_TOTAL_BYTES, NativeCowClone, SystemClock, SystemEnv,
};
pub use tar::{
    DeterministicTarArchive, MAX_PAX_PATH_BYTES, MAX_PAX_PAYLOAD_BYTES, MAX_TAR_DECOMPRESS_RATIO,
    MAX_TAR_DEPTH, MAX_TAR_EXTRACT_BYTES, MAX_TAR_EXTRACT_ENTRIES, MAX_TAR_FILE_BYTES,
    MAX_TAR_FILES, MAX_TAR_TOTAL_BYTES, TarExtractReport,
};
pub use workspace_ro::{
    DEFAULT_RO_MAX_GLOB_RESULTS, DEFAULT_RO_MAX_GREP_MATCHES, DEFAULT_RO_MAX_LIST_ENTRIES,
    DEFAULT_RO_MAX_READ_BYTES, DEFAULT_RO_MAX_WALK_DEPTH, GrepMatchRo, ReadFileRoOutput,
    glob_files_ro, grep_search_ro, is_denied_ro_path, list_dir_ro, read_file_ro,
};

/// Typed error returned by `srx-sys` OS adapters.
#[derive(Debug, thiserror::Error)]
pub enum SysError {
    #[error("path escaped allowed root: {0}")]
    PathTraversal(String),
    #[error("filesystem error: {0}")]
    Io(String),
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
}
