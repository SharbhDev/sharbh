//! Optional `v0.4.0` `wasmtime` 52.0.1 AOT execution backend (`FF-172`, `ADR-0015`, `ADR-0007`).
//!
//! Uses strictly safe `wasmtime` APIs (`#![forbid(unsafe_code)]`) with fuel metering,
//! bounded `StoreLimits`, zero ambient host/WASI imports, portable-`.wasm`-only lockfile
//! enforcement, and bounded ephemeral `0600` local `.cwasm` caching.

use crate::error::WasmError;
use crate::module::{ParsedWasmModule, WasmExecResult};
use sha2::{Digest, Sha256};
use srx_wit::bindings::v2::{
    cas_store, event_stream, outliner_host, policy_gate, tool_host, ui_slot_host,
};
use srx_wit::{
    ExtensionLimits, MAX_PUT_BLOB_BYTES, WitCapability, WitCapabilitySet, WitInterfaceId,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use wasmtime::{
    Caller, Config, Engine, Extern, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
    Val, ValType,
};

/// Pinned `wasmtime` version matching `Cargo.toml` (`ADR-0007`, `ADR-0015`, `FF-172`).
pub const WASMTIME_LTS_BASELINE: &str = "52.0.1";
/// Hard ceiling for one ephemeral `.cwasm` cache entry (`100 MiB`).
pub const MAX_CWASM_ENTRY_BYTES: u64 = 100 * 1024 * 1024;
/// Hard ceiling for total `.cwasm` cache directory bytes (`1 GiB`).
pub const MAX_CWASM_CACHE_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

const MAX_CWASM_CACHE_ENTRIES: usize = 4_096;
const MAX_LOCKFILE_NAME_BYTES: usize = 512;
const MAX_EXPORT_NAME_BYTES: usize = 256;
const MAX_EXPORT_RESULTS: usize = 64;
const FORBIDDEN_LOCKFILE_EXTENSIONS: &[&str] = &[
    ".cwasm", ".so", ".dylib", ".dll", ".exe", ".node", ".pyd", ".bundle", ".a", ".o", ".obj",
    ".lib",
];
static CWASM_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

use srx_proto::is_invisible_or_control as is_unsafe_char;

/// Deterministic key for a machine-local ephemeral `.cwasm` cache entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CwasmCacheKey {
    pub portable_wasm_sha256: String,
    pub wasmtime_version: String,
    pub target_arch: String,
    pub target_os: String,
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_safe_key_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['.', '-'])
        && !s.ends_with(['.', '-'])
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl CwasmCacheKey {
    /// Derives a cache key from portable `.wasm` bytes for the current host and pinned `wasmtime`.
    pub fn for_current_host(portable_wasm_bytes: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(portable_wasm_bytes).into();
        Self {
            portable_wasm_sha256: hex_encode_32(&digest),
            wasmtime_version: WASMTIME_LTS_BASELINE.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            target_os: std::env::consts::OS.to_owned(),
        }
    }

    /// Validates all cache key fields against safe character and digest bounds.
    pub fn validate(&self) -> Result<(), WasmError> {
        let sha_ok = self.portable_wasm_sha256.len() == 64
            && self
                .portable_wasm_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !sha_ok {
            return Err(WasmError::InvalidModule(
                "cwasm cache key digest must be 64 lowercase hex characters".to_owned(),
            ));
        }
        if !is_safe_key_token(&self.wasmtime_version)
            || !is_safe_key_token(&self.target_arch)
            || !is_safe_key_token(&self.target_os)
        {
            return Err(WasmError::InvalidModule(
                "cwasm cache key metadata contains invalid characters".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the deterministic cache filename `<sha256>-<ver>-<arch>-<os>.cwasm`.
    pub fn cache_filename(&self) -> Result<String, WasmError> {
        self.validate()?;
        Ok(format!(
            "{}-{}-{}-{}.cwasm",
            self.portable_wasm_sha256, self.wasmtime_version, self.target_arch, self.target_os
        ))
    }
}

/// Rejects precompiled `.cwasm` or native binaries from entering portable lockfiles.
pub fn reject_precompiled_lockfile_artifact(
    path_or_name: &str,
    bytes: &[u8],
) -> Result<(), WasmError> {
    if path_or_name.trim().is_empty()
        || path_or_name != path_or_name.trim()
        || path_or_name.len() > MAX_LOCKFILE_NAME_BYTES
        || path_or_name.chars().any(is_unsafe_char)
        || Path::new(path_or_name)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(WasmError::InvalidModule(
            "lockfile artifact path is empty, oversized, traverses '..', or contains unsafe chars"
                .to_owned(),
        ));
    }
    let normalized = path_or_name
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    for ext in FORBIDDEN_LOCKFILE_EXTENSIONS {
        if normalized.ends_with(ext) {
            return Err(WasmError::InvalidModule(format!(
                "lockfiles must pin portable .wasm only; rejected '{path_or_name}'"
            )));
        }
    }
    let _ = ParsedWasmModule::parse(bytes)?;
    Ok(())
}

fn validate_cwasm_cache_ancestors(cache_dir: &Path) -> Result<(), WasmError> {
    for ancestor in cache_dir.ancestors() {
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
        let meta = fs::symlink_metadata(ancestor).map_err(|e| {
            WasmError::InvalidModule(format!("stat cwasm cache dir ancestor failed: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(WasmError::InvalidModule(
                "cwasm cache dir or ancestor must be a real non-symlink directory".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Writes machine-local `.cwasm` bytes atomically with `0600` mode and directory byte ceilings.
pub fn write_ephemeral_cwasm_cache(
    cache_dir: &Path,
    key: &CwasmCacheKey,
    cwasm_bytes: &[u8],
) -> Result<PathBuf, WasmError> {
    let entry_len = cwasm_bytes.len() as u64;
    if entry_len == 0 || entry_len > MAX_CWASM_ENTRY_BYTES {
        return Err(WasmError::InvalidModule(format!(
            "cwasm entry size {entry_len} outside 1..={MAX_CWASM_ENTRY_BYTES}"
        )));
    }
    let cache_dir_str = cache_dir.to_string_lossy();
    if cache_dir.as_os_str().is_empty()
        || cache_dir_str.trim().is_empty()
        || cache_dir_str != cache_dir_str.trim()
        || cache_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || cache_dir_str.chars().any(is_unsafe_char)
    {
        return Err(WasmError::InvalidModule(
            "cwasm cache dir is empty, traverses '..', or contains unsafe chars".to_owned(),
        ));
    }
    let filename = key.cache_filename()?;

    validate_cwasm_cache_ancestors(cache_dir)?;

    let dest = cache_dir.join(&filename);
    if let Ok(existing_meta) = fs::symlink_metadata(&dest)
        && (existing_meta.file_type().is_symlink() || !existing_meta.file_type().is_file())
    {
        return Err(WasmError::InvalidModule(
            "cwasm cache target must not be a symlink or special file".to_owned(),
        ));
    }

    let mut total_existing = 0u64;
    for (entry_count, entry_res) in fs::read_dir(cache_dir)
        .map_err(|e| WasmError::InvalidModule(format!("read cwasm cache dir failed: {e}")))?
        .enumerate()
    {
        if entry_count >= MAX_CWASM_CACHE_ENTRIES {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let entry = entry_res.map_err(|e| {
            WasmError::InvalidModule(format!("iterate cwasm cache dir failed: {e}"))
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == filename || !name_str.ends_with(".cwasm") {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| WasmError::InvalidModule(format!("stat cwasm entry failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(WasmError::InvalidModule(
                "cwasm cache directory must not contain symlink entries".to_owned(),
            ));
        }
        if meta.file_type().is_file() {
            total_existing = total_existing.saturating_add(meta.len());
        }
    }
    if total_existing.saturating_add(entry_len) > MAX_CWASM_CACHE_TOTAL_BYTES {
        return Err(WasmError::MemoryLimitExceeded);
    }

    let seq = CWASM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = cache_dir.join(format!(".{filename}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Platform-specific O_NOFOLLOW | O_NONBLOCK avoids unsafe libc dependency.
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
        #[cfg(all(
            unix,
            not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            )),
            any(target_arch = "aarch64", target_arch = "arm")
        ))]
        const O_NOFOLLOW_NONBLOCK: i32 = 0o100000 | 0o4000;
        #[cfg(all(
            unix,
            not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            )),
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW_NONBLOCK: i32 = 0o400000 | 0o4000;
        opts.custom_flags(O_NOFOLLOW_NONBLOCK).mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| WasmError::InvalidModule(format!("open cwasm temp file failed: {e}")))?;
    let mut guard = TempFileGuard::new(tmp_path.clone());
    let file_meta = file
        .metadata()
        .map_err(|e| WasmError::InvalidModule(format!("stat cwasm temp file failed: {e}")))?;
    if !file_meta.file_type().is_file() {
        return Err(WasmError::InvalidModule(
            "cwasm temp target must be a regular non-symlink file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| WasmError::InvalidModule(format!("chmod cwasm temp file failed: {e}")))?;
    }
    file.write_all(cwasm_bytes)
        .map_err(|e| WasmError::InvalidModule(format!("write cwasm temp file failed: {e}")))?;
    file.sync_all()
        .map_err(|e| WasmError::InvalidModule(format!("fsync cwasm temp file failed: {e}")))?;
    drop(file);
    validate_cwasm_cache_ancestors(cache_dir)?;
    if let Ok(existing_meta) = fs::symlink_metadata(&dest)
        && (existing_meta.file_type().is_symlink() || !existing_meta.file_type().is_file())
    {
        return Err(WasmError::InvalidModule(
            "cwasm cache target must not be a symlink or special file".to_owned(),
        ));
    }
    fs::rename(&tmp_path, &dest)
        .map_err(|e| WasmError::InvalidModule(format!("rename cwasm cache entry failed: {e}")))?;
    guard.disarm();
    Ok(dest)
}

/// Safe, fuel-metered `wasmtime` 48 LTS execution host for portable `.wasm` modules.
#[derive(Clone)]
pub struct WasmtimeAotHost {
    engine: Engine,
}

struct V2StoreState {
    limits: StoreLimits,
    ctx: crate::runtime::V2InvocationContext,
    caps: WitCapabilitySet,
    started_at: std::time::Instant,
}

fn has_policy_gate_cap(caps: &WitCapabilitySet) -> bool {
    WitInterfaceId::parse(policy_gate::INTERFACE_ID)
        .map(|id| caps.contains(&WitCapability::Custom(id)))
        .unwrap_or(false)
}

fn has_outliner_host_cap(caps: &WitCapabilitySet) -> bool {
    WitInterfaceId::parse(outliner_host::INTERFACE_ID)
        .map(|id| caps.contains(&WitCapability::Custom(id)))
        .unwrap_or(false)
}

fn has_ui_slot_host_cap(caps: &WitCapabilitySet) -> bool {
    WitInterfaceId::parse(ui_slot_host::INTERFACE_ID)
        .map(|id| caps.contains(&WitCapability::Custom(id)))
        .unwrap_or(false)
}

fn has_tool_host_cap(caps: &WitCapabilitySet) -> bool {
    let iface_ok = WitInterfaceId::parse(tool_host::INTERFACE_ID)
        .map(|id| caps.contains(&WitCapability::Custom(id)))
        .unwrap_or(false);
    iface_ok
        || caps
            .iter()
            .any(|c| matches!(c, WitCapability::ToolInvoke { .. }))
}

fn policy_gate_action_name(code: i32) -> &'static str {
    match code {
        0 => "read_cas",
        1 => "write_file",
        2 => "egress_net",
        3 => "exec_cmd",
        _ => "unknown",
    }
}

fn policy_gate_resource_name(code: i32) -> &'static str {
    match code {
        0 => "cas",
        1 => "workspace",
        2 => "network",
        3 => "process",
        _ => "unknown",
    }
}

impl WasmtimeAotHost {
    /// Constructs a fail-closed `wasmtime` engine with fuel consumption and epoch interruption
    /// enabled and threads/backtraces disabled.
    pub fn new() -> Result<Self, WasmError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        // `threads` feature is disabled at compile time in Cargo.toml.
        config.wasm_backtrace_max_frames(None);
        let engine = Engine::new(&config)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime engine init failed: {e}")))?;
        Ok(Self { engine })
    }

    /// Advances the engine epoch so running AOT guests halt promptly on CRL revoke or cancel.
    pub fn trigger_crl_revoke_interrupt(&self) {
        self.engine.increment_epoch();
    }

    /// Compiles a portable `.wasm` module and writes it to the ephemeral `0600` `.cwasm` cache.
    pub fn compile_and_cache_cwasm(
        &self,
        cache_dir: &Path,
        wasm_bytes: &[u8],
    ) -> Result<(CwasmCacheKey, PathBuf, Vec<u8>), WasmError> {
        let cwasm = self.compile_portable_wasm_to_cwasm_bytes(wasm_bytes)?;
        let key = CwasmCacheKey::for_current_host(wasm_bytes);
        let dest = write_ephemeral_cwasm_cache(cache_dir, &key, &cwasm)?;
        Ok((key, dest, cwasm))
    }

    /// Validates a portable `.wasm` module and compiles machine-local AOT `.cwasm` bytes.
    ///
    /// Lockfiles must pin portable `.wasm` digests only; serialized bytes belong strictly
    /// in ephemeral machine-local caches.
    pub fn compile_portable_wasm_to_cwasm_bytes(
        &self,
        wasm_bytes: &[u8],
    ) -> Result<Vec<u8>, WasmError> {
        let _ = ParsedWasmModule::parse(wasm_bytes)?;
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime compile failed: {e}")))?;
        let bytes = module
            .serialize()
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime serialize failed: {e}")))?;
        if (bytes.len() as u64) > MAX_CWASM_ENTRY_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "serialized cwasm size {} exceeds {MAX_CWASM_ENTRY_BYTES}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// Executes an exported `i32` function inside a fresh `Store` with fuel and memory caps
    /// and zero ambient host imports.
    pub fn execute_i32_export(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
    ) -> Result<WasmExecResult, WasmError> {
        if export_name.is_empty()
            || export_name.len() > MAX_EXPORT_NAME_BYTES
            || export_name.chars().any(is_unsafe_char)
        {
            return Err(WasmError::InvalidModule(
                "export name is empty, oversized, or contains unsafe characters".to_owned(),
            ));
        }
        limits
            .validate()
            .map_err(|e| WasmError::InvalidModule(format!("invalid extension limits: {e}")))?;
        let _ = ParsedWasmModule::parse(wasm_bytes)?;
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime compile failed: {e}")))?;

        let mem_limit = usize::try_from(limits.max_linear_memory_bytes).unwrap_or(usize::MAX);
        let store_limits: StoreLimits = StoreLimitsBuilder::new()
            .memory_size(mem_limit)
            .table_elements(limits.max_table_elements as usize)
            .instances(1)
            .memories(1)
            .tables(1)
            .build();
        let mut store = Store::new(&self.engine, store_limits);
        store.limiter(|s| s);
        store.set_epoch_deadline(1);
        store
            .set_fuel(limits.fuel_budget)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime set_fuel failed: {e}")))?;

        let linker = Linker::new(&self.engine);
        Self::call_i32_export_generic(module, &mut store, &linker, export_name, args, limits)
    }

    /// Executes an exported `i32` function with the four-state `sharbh:core/policy-gate@2.0.0`
    /// host import bound strictly via `i32` action/resource codes (zero guest memory access).
    pub fn execute_i32_export_with_policy_gate(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
        gate: Arc<dyn crate::runtime::WasiV2PolicyGate>,
    ) -> Result<WasmExecResult, WasmError> {
        let iface = WitInterfaceId::parse(policy_gate::INTERFACE_ID)
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let caps = WitCapabilitySet::from_declared(vec![WitCapability::Custom(iface)])
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let mut cas_table = crate::runtime::InvocationCasHandleTable::new();
        self.execute_i32_export_v2(
            wasm_bytes,
            export_name,
            args,
            limits,
            &caps,
            &mut cas_table,
            gate,
        )
    }

    /// Executes an exported `i32` function with capability-gated `sharbh:core/cas-store@2.0.0`
    /// and `sharbh:core/policy-gate@2.0.0` host imports (`#![forbid(unsafe_code)]`).
    ///
    /// Restores `cas_table` on both success and failure so host handle state stays consistent.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_i32_export_v2(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
        caps: &WitCapabilitySet,
        cas_table: &mut crate::runtime::InvocationCasHandleTable,
        gate: Arc<dyn crate::runtime::WasiV2PolicyGate>,
    ) -> Result<WasmExecResult, WasmError> {
        let mut events = crate::runtime::InvocationEventLog::new();
        self.execute_i32_export_v2_with_events(
            wasm_bytes,
            export_name,
            args,
            limits,
            caps,
            cas_table,
            &mut events,
            gate,
        )
    }

    /// Executes an exported `i32` function with capability-gated `sharbh:core/cas-store@2.0.0`,
    /// `event-stream@2.0.0`, `policy-gate@2.0.0`, and `wasi:clocks/monotonic-clock@0.3.0`.
    ///
    /// Restores both `cas_table` and `events` on success and failure.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_i32_export_v2_with_events(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
        caps: &WitCapabilitySet,
        cas_table: &mut crate::runtime::InvocationCasHandleTable,
        events: &mut crate::runtime::InvocationEventLog,
        gate: Arc<dyn crate::runtime::WasiV2PolicyGate>,
    ) -> Result<WasmExecResult, WasmError> {
        let mut outliner = crate::runtime::InvocationOutlinerHost::new();
        self.execute_i32_export_v2_full(
            wasm_bytes,
            export_name,
            args,
            limits,
            caps,
            cas_table,
            events,
            &mut outliner,
            gate,
        )
    }

    /// Executes an exported `i32` function with capability-gated `sharbh:core/cas-store@2.0.0`,
    /// `event-stream@2.0.0`, `outliner-host@2.0.0`, `policy-gate@2.0.0`, and
    /// `wasi:clocks/monotonic-clock@0.3.0`.
    ///
    /// Restores `cas_table`, `events`, and `outliner` on both success and failure.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_i32_export_v2_full(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
        caps: &WitCapabilitySet,
        cas_table: &mut crate::runtime::InvocationCasHandleTable,
        events: &mut crate::runtime::InvocationEventLog,
        outliner: &mut crate::runtime::InvocationOutlinerHost,
        gate: Arc<dyn crate::runtime::WasiV2PolicyGate>,
    ) -> Result<WasmExecResult, WasmError> {
        let mut ctx = crate::runtime::V2InvocationContext::new(gate);
        ctx.cas_table = std::mem::take(cas_table);
        ctx.events = std::mem::take(events);
        ctx.outliner = std::mem::take(outliner);
        let res =
            self.execute_i32_export_v2_ctx(wasm_bytes, export_name, args, limits, caps, &mut ctx);
        *cas_table = std::mem::take(&mut ctx.cas_table);
        *events = std::mem::take(&mut ctx.events);
        *outliner = std::mem::take(&mut ctx.outliner);
        res
    }

    /// Executes an exported `i32` function with all capability-gated `sharbh:core@2.0.0`
    /// host imports against a unified [`crate::runtime::V2InvocationContext`].
    ///
    /// Restores `ctx` unconditionally on both success and failure.
    pub fn execute_i32_export_v2_ctx(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
        caps: &WitCapabilitySet,
        ctx: &mut crate::runtime::V2InvocationContext,
    ) -> Result<WasmExecResult, WasmError> {
        if export_name.is_empty()
            || export_name.len() > MAX_EXPORT_NAME_BYTES
            || export_name.chars().any(is_unsafe_char)
        {
            return Err(WasmError::InvalidModule(
                "export name is empty, oversized, or contains unsafe characters".to_owned(),
            ));
        }
        limits
            .validate()
            .map_err(|e| WasmError::InvalidModule(format!("invalid extension limits: {e}")))?;
        let _ = ParsedWasmModule::parse(wasm_bytes)?;
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime compile failed: {e}")))?;

        let mem_limit = usize::try_from(limits.max_linear_memory_bytes).unwrap_or(usize::MAX);
        let store_limits: StoreLimits = StoreLimitsBuilder::new()
            .memory_size(mem_limit)
            .table_elements(limits.max_table_elements as usize)
            .instances(1)
            .memories(1)
            .tables(1)
            .build();
        let state = V2StoreState {
            limits: store_limits,
            ctx: std::mem::take(ctx),
            caps: caps.clone(),
            started_at: std::time::Instant::now(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store.set_epoch_deadline(1);
        store
            .set_fuel(limits.fuel_budget)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime set_fuel failed: {e}")))?;

        let bind_res = (|| -> Result<Linker<V2StoreState>, WasmError> {
            let mut linker = Linker::new(&self.engine);
            if has_policy_gate_cap(caps) {
                linker
                    .func_wrap(
                        policy_gate::INTERFACE_ID,
                        policy_gate::CHECK_ACTION,
                        |caller: Caller<'_, V2StoreState>,
                         action_code: i32,
                         resource_code: i32|
                         -> i32 {
                            let action = policy_gate_action_name(action_code);
                            let resource = policy_gate_resource_name(resource_code);
                            match caller.data().ctx.policy_gate.check_action(action, resource) {
                                Ok(verdict) => crate::runtime::verdict_to_i32(verdict),
                                Err(_) => crate::runtime::verdict_to_i32(
                                    srx_wit::WitPolicyGateVerdict::Forbid,
                                ),
                            }
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind policy-gate import failed: {e}"))
                    })?;
            }
            if caps.contains(&WitCapability::BlobRead) {
                linker
                    .func_wrap(
                        cas_store::INTERFACE_ID,
                        cas_store::CAS_HANDLE_BYTE_LEN,
                        |caller: Caller<'_, V2StoreState>, handle_id: i64| -> i64 {
                            let Ok(id) = u64::try_from(handle_id) else {
                                return -1;
                            };
                            if id == 0 {
                                return -1;
                            }
                            caller
                                .data()
                                .ctx
                                .cas_table
                                .byte_len(id)
                                .ok()
                                .and_then(|len| i64::try_from(len).ok())
                                .unwrap_or(-1)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind cas-store byte-len failed: {e}"))
                    })?;
                linker
                    .func_wrap(
                        cas_store::INTERFACE_ID,
                        cas_store::CAS_HANDLE_DIGEST,
                        |mut caller: Caller<'_, V2StoreState>,
                         handle_id: i64,
                         dst_ptr: i32|
                         -> i32 {
                            let (Ok(id), Ok(dst)) =
                                (u64::try_from(handle_id), usize::try_from(dst_ptr))
                            else {
                                return -1;
                            };
                            if id == 0 || dst.checked_add(32).is_none() {
                                return -1;
                            }
                            let Ok(digest) = caller.data().ctx.cas_table.digest(id) else {
                                return -1;
                            };
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            if mem.write(&mut caller, dst, &digest).is_err() {
                                return -1;
                            }
                            32
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind cas-store digest failed: {e}"))
                    })?;
                linker
                    .func_wrap(
                        cas_store::INTERFACE_ID,
                        cas_store::CAS_HANDLE_READ_CHUNK,
                        |mut caller: Caller<'_, V2StoreState>,
                         handle_id: i64,
                         offset: i64,
                         dst_ptr: i32,
                         max_bytes: i32|
                         -> i32 {
                            let (Ok(id), Ok(off), Ok(dst), Ok(max_len)) = (
                                u64::try_from(handle_id),
                                u64::try_from(offset),
                                usize::try_from(dst_ptr),
                                u32::try_from(max_bytes),
                            ) else {
                                return -1;
                            };
                            if id == 0 || max_len == 0 {
                                return -1;
                            }
                            let Ok(chunk) =
                                caller.data().ctx.cas_table.read_chunk(id, off, max_len)
                            else {
                                return -1;
                            };
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            if mem.write(&mut caller, dst, &chunk).is_err() {
                                return -1;
                            }
                            i32::try_from(chunk.len()).unwrap_or(-1)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind cas-store read-chunk failed: {e}"))
                    })?;
            }
            if caps.contains(&WitCapability::BlobWrite) {
                linker
                    .func_wrap(
                        cas_store::INTERFACE_ID,
                        cas_store::CREATE_HANDLE,
                        |mut caller: Caller<'_, V2StoreState>, src_ptr: i32, len: i32| -> i64 {
                            let (Ok(src), Ok(byte_len)) =
                                (usize::try_from(src_ptr), usize::try_from(len))
                            else {
                                return -1;
                            };
                            if byte_len > MAX_PUT_BLOB_BYTES {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut buf = vec![0u8; byte_len];
                            if mem.read(&caller, src, &mut buf).is_err() {
                                return -1;
                            }
                            caller
                                .data_mut()
                                .ctx
                                .cas_table
                                .create_handle(buf)
                                .ok()
                                .and_then(|h| i64::try_from(h.handle_id).ok())
                                .unwrap_or(-1)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!(
                            "bind cas-store create-handle failed: {e}"
                        ))
                    })?;
            }
            if caps.contains(&WitCapability::ClockRead) {
                linker
                    .func_wrap(
                        "wasi:clocks/monotonic-clock@0.3.0",
                        "now",
                        |caller: Caller<'_, V2StoreState>| -> i64 {
                            i64::try_from(caller.data().started_at.elapsed().as_nanos())
                                .unwrap_or(i64::MAX)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind monotonic-clock now failed: {e}"))
                    })?;
            }
            if caps.contains(&WitCapability::EventEmit) {
                linker
                    .func_wrap(
                        event_stream::INTERFACE_ID,
                        event_stream::EMIT_EVENT,
                        |mut caller: Caller<'_, V2StoreState>,
                         topic_ptr: i32,
                         topic_len: i32,
                         payload_ptr: i32,
                         payload_len: i32|
                         -> i32 {
                            let (Ok(tp), Ok(tl), Ok(pp), Ok(pl)) = (
                                usize::try_from(topic_ptr),
                                usize::try_from(topic_len),
                                usize::try_from(payload_ptr),
                                usize::try_from(payload_len),
                            ) else {
                                return -1;
                            };
                            if tl == 0
                                || pl == 0
                                || tl > crate::runtime::MAX_EVENT_TOPIC_BYTES
                                || pl > crate::runtime::MAX_EVENT_PAYLOAD_BYTES
                                || tp.checked_add(tl).is_none()
                                || pp.checked_add(pl).is_none()
                            {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut topic_buf = vec![0u8; tl];
                            if mem.read(&caller, tp, &mut topic_buf).is_err() {
                                return -1;
                            }
                            let mut payload_buf = vec![0u8; pl];
                            if mem.read(&caller, pp, &mut payload_buf).is_err() {
                                return -1;
                            }
                            let (Ok(topic), Ok(payload)) = (
                                core::str::from_utf8(&topic_buf),
                                core::str::from_utf8(&payload_buf),
                            ) else {
                                return -1;
                            };
                            match caller.data_mut().ctx.events.emit(topic, payload) {
                                Ok(()) => 0,
                                Err(_) => -1,
                            }
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!(
                            "bind event-stream emit-event failed: {e}"
                        ))
                    })?;
            }
            if has_outliner_host_cap(caps) {
                linker
                    .func_wrap(
                        outliner_host::INTERFACE_ID,
                        outliner_host::PROPOSE_PATCH,
                        |mut caller: Caller<'_, V2StoreState>,
                         path_ptr: i32,
                         path_len: i32,
                         blake3_ptr: i32,
                         patch_ptr: i32,
                         patch_len: i32|
                         -> i32 {
                            let (Ok(pp), Ok(pl), Ok(bp), Ok(dp), Ok(dl)) = (
                                usize::try_from(path_ptr),
                                usize::try_from(path_len),
                                usize::try_from(blake3_ptr),
                                usize::try_from(patch_ptr),
                                usize::try_from(patch_len),
                            ) else {
                                return -1;
                            };
                            if pl == 0
                                || pl > crate::runtime::MAX_OUTLINER_PATH_BYTES
                                || dl > crate::module::MAX_OUTLINER_PATCH_BYTES
                            {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut path_buf = vec![0u8; pl];
                            if mem.read(&caller, pp, &mut path_buf).is_err() {
                                return -1;
                            }
                            let mut expected_blake3 = [0u8; 32];
                            if mem.read(&caller, bp, &mut expected_blake3).is_err() {
                                return -1;
                            }
                            let mut patch_buf = vec![0u8; dl];
                            if mem.read(&caller, dp, &mut patch_buf).is_err() {
                                return -1;
                            }
                            let Ok(rel_path) = core::str::from_utf8(&path_buf) else {
                                return -1;
                            };
                            let gate = Arc::clone(&caller.data().ctx.policy_gate);
                            match caller.data_mut().ctx.outliner.propose_patch(
                                rel_path,
                                expected_blake3,
                                patch_buf,
                                gate.as_ref(),
                            ) {
                                Ok(()) => 0,
                                Err(_) => -1,
                            }
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!(
                            "bind outliner-host propose-patch failed: {e}"
                        ))
                    })?;
                linker
                    .func_wrap(
                        outliner_host::INTERFACE_ID,
                        outliner_host::GET_PAGE,
                        |mut caller: Caller<'_, V2StoreState>,
                         slug_ptr: i32,
                         slug_len: i32,
                         dst_ptr: i32,
                         dst_cap: i32|
                         -> i32 {
                            let (Ok(sp), Ok(sl), Ok(dp), Ok(dc)) = (
                                usize::try_from(slug_ptr),
                                usize::try_from(slug_len),
                                usize::try_from(dst_ptr),
                                usize::try_from(dst_cap),
                            ) else {
                                return -1;
                            };
                            if sl == 0
                                || sl > crate::runtime::MAX_OUTLINER_PATH_BYTES
                                || dc == 0
                                || sp.checked_add(sl).is_none()
                                || dp.checked_add(dc).is_none()
                            {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut slug_buf = vec![0u8; sl];
                            if mem.read(&caller, sp, &mut slug_buf).is_err() {
                                return -1;
                            }
                            let Ok(slug) = core::str::from_utf8(&slug_buf) else {
                                return -1;
                            };
                            let gate = Arc::clone(&caller.data().ctx.policy_gate);
                            let Ok(page) = caller.data().ctx.outliner.get_page(slug, gate.as_ref())
                            else {
                                return -1;
                            };
                            if page.len() > dc {
                                return -1;
                            }
                            if mem.write(&mut caller, dp, page.as_bytes()).is_err() {
                                return -1;
                            }
                            i32::try_from(page.len()).unwrap_or(-1)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind outliner-host get-page failed: {e}"))
                    })?;
                linker
                    .func_wrap(
                        outliner_host::INTERFACE_ID,
                        outliner_host::RUN_QUERY,
                        |mut caller: Caller<'_, V2StoreState>,
                         expr_ptr: i32,
                         expr_len: i32,
                         limit: i32,
                         dst_ptr: i32,
                         dst_cap: i32|
                         -> i32 {
                            let (Ok(ep), Ok(el), Ok(lim), Ok(dp), Ok(dc)) = (
                                usize::try_from(expr_ptr),
                                usize::try_from(expr_len),
                                u32::try_from(limit),
                                usize::try_from(dst_ptr),
                                usize::try_from(dst_cap),
                            ) else {
                                return -1;
                            };
                            if el == 0
                                || el > crate::runtime::MAX_OUTLINER_QUERY_EXPR_BYTES
                                || dc == 0
                                || ep.checked_add(el).is_none()
                                || dp.checked_add(dc).is_none()
                            {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut expr_buf = vec![0u8; el];
                            if mem.read(&caller, ep, &mut expr_buf).is_err() {
                                return -1;
                            }
                            let Ok(expr) = core::str::from_utf8(&expr_buf) else {
                                return -1;
                            };
                            let gate = Arc::clone(&caller.data().ctx.policy_gate);
                            let Ok(reply) =
                                caller
                                    .data()
                                    .ctx
                                    .outliner
                                    .run_query(expr, lim, gate.as_ref())
                            else {
                                return -1;
                            };
                            if reply.len() > dc {
                                return -1;
                            }
                            if mem.write(&mut caller, dp, reply.as_bytes()).is_err() {
                                return -1;
                            }
                            i32::try_from(reply.len()).unwrap_or(-1)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!(
                            "bind outliner-host run-query failed: {e}"
                        ))
                    })?;
            }
            if has_ui_slot_host_cap(caps) {
                linker
                    .func_wrap(
                        ui_slot_host::INTERFACE_ID,
                        ui_slot_host::PATCH_SLOT,
                        |mut caller: Caller<'_, V2StoreState>,
                         slot_ptr: i32,
                         slot_len: i32,
                         tree_ptr: i32,
                         tree_len: i32|
                         -> i32 {
                            let (Ok(sp), Ok(sl), Ok(tp), Ok(tl)) = (
                                usize::try_from(slot_ptr),
                                usize::try_from(slot_len),
                                usize::try_from(tree_ptr),
                                usize::try_from(tree_len),
                            ) else {
                                return -1;
                            };
                            if sl == 0
                                || sl > crate::runtime::MAX_UI_SLOT_ID_BYTES
                                || tl == 0
                                || tl > crate::runtime::MAX_UI_SLOT_TREE_JSON_BYTES
                                || sp.checked_add(sl).is_none()
                                || tp.checked_add(tl).is_none()
                            {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut slot_buf = vec![0u8; sl];
                            if mem.read(&caller, sp, &mut slot_buf).is_err() {
                                return -1;
                            }
                            let mut tree_buf = vec![0u8; tl];
                            if mem.read(&caller, tp, &mut tree_buf).is_err() {
                                return -1;
                            }
                            let (Ok(slot_id), Ok(tree_json)) = (
                                core::str::from_utf8(&slot_buf),
                                core::str::from_utf8(&tree_buf),
                            ) else {
                                return -1;
                            };
                            let gate = Arc::clone(&caller.data().ctx.policy_gate);
                            match caller.data_mut().ctx.ui_slots.patch_slot(
                                slot_id,
                                tree_json,
                                gate.as_ref(),
                            ) {
                                Ok(()) => 0,
                                Err(_) => -1,
                            }
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!(
                            "bind ui-slot-host patch-slot failed: {e}"
                        ))
                    })?;
            }
            if has_tool_host_cap(caps) {
                linker
                    .func_wrap(
                        tool_host::INTERFACE_ID,
                        tool_host::INVOKE_TOOL,
                        |mut caller: Caller<'_, V2StoreState>,
                         name_ptr: i32,
                         name_len: i32,
                         args_ptr: i32,
                         args_len: i32,
                         dst_ptr: i32,
                         dst_cap: i32|
                         -> i32 {
                            let (Ok(np), Ok(nl), Ok(ap), Ok(al), Ok(dp), Ok(dc)) = (
                                usize::try_from(name_ptr),
                                usize::try_from(name_len),
                                usize::try_from(args_ptr),
                                usize::try_from(args_len),
                                usize::try_from(dst_ptr),
                                usize::try_from(dst_cap),
                            ) else {
                                return -1;
                            };
                            if nl == 0
                                || nl > crate::runtime::MAX_TOOL_NAME_BYTES
                                || al == 0
                                || al > crate::runtime::MAX_TOOL_ARGS_JSON_BYTES
                                || dc == 0
                                || np.checked_add(nl).is_none()
                                || ap.checked_add(al).is_none()
                                || dp.checked_add(dc).is_none()
                            {
                                return -1;
                            }
                            let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                                return -1;
                            };
                            let mut name_buf = vec![0u8; nl];
                            if mem.read(&caller, np, &mut name_buf).is_err() {
                                return -1;
                            }
                            let mut args_buf = vec![0u8; al];
                            if mem.read(&caller, ap, &mut args_buf).is_err() {
                                return -1;
                            }
                            let (Ok(tool_name), Ok(args_json)) = (
                                core::str::from_utf8(&name_buf),
                                core::str::from_utf8(&args_buf),
                            ) else {
                                return -1;
                            };
                            let caps_snapshot = caller.data().caps.clone();
                            let gate = Arc::clone(&caller.data().ctx.policy_gate);
                            let Ok(reply) = caller.data_mut().ctx.tool_host.invoke_tool(
                                tool_name,
                                args_json,
                                &caps_snapshot,
                                gate.as_ref(),
                            ) else {
                                return -1;
                            };
                            if reply.len() > dc {
                                return -1;
                            }
                            if mem.write(&mut caller, dp, reply.as_bytes()).is_err() {
                                return -1;
                            }
                            i32::try_from(reply.len()).unwrap_or(-1)
                        },
                    )
                    .map_err(|e| {
                        WasmError::InvalidModule(format!("bind tool-host invoke-tool failed: {e}"))
                    })?;
            }
            Ok(linker)
        })();
        let res = match bind_res {
            Ok(linker) => Self::call_i32_export_generic(
                module,
                &mut store,
                &linker,
                export_name,
                args,
                limits,
            ),
            Err(err) => Err(err),
        };
        *ctx = std::mem::take(&mut store.data_mut().ctx);
        res
    }

    fn call_i32_export_generic<T>(
        module: Module,
        store: &mut Store<T>,
        linker: &Linker<T>,
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
    ) -> Result<WasmExecResult, WasmError> {
        let instance = linker.instantiate(&mut *store, &module).map_err(|e| {
            WasmError::UndeclaredCapability(format!("wasmtime instantiate rejected: {e}"))
        })?;
        let func = instance
            .get_func(&mut *store, export_name)
            .ok_or_else(|| WasmError::InvalidModule(format!("missing export '{export_name}'")))?;

        let func_ty = func.ty(&*store);
        if func_ty.params().len() != args.len()
            || !func_ty.params().all(|t| matches!(t, ValType::I32))
        {
            return Err(WasmError::InvalidModule(
                "export parameter signature does not match supplied i32 arguments".to_owned(),
            ));
        }
        let result_count = func_ty.results().len();
        if result_count > MAX_EXPORT_RESULTS
            || !func_ty.results().all(|t| matches!(t, ValType::I32))
        {
            return Err(WasmError::InvalidModule(
                "export result signature must contain <= 64 i32 values".to_owned(),
            ));
        }
        let val_args: Vec<Val> = args.iter().copied().map(Val::I32).collect();
        let mut results = vec![Val::I32(0); result_count];
        if let Err(err) = func.call(&mut *store, &val_args, &mut results) {
            if let Some(trap) = err.downcast_ref::<Trap>() {
                return Err(match trap {
                    Trap::OutOfFuel => WasmError::FuelExhausted,
                    Trap::Interrupt => WasmError::Timeout,
                    Trap::MemoryOutOfBounds | Trap::HeapMisaligned => {
                        WasmError::MemoryLimitExceeded
                    }
                    other => WasmError::GuestTrap(format!("{other:?}")),
                });
            }
            return Err(WasmError::GuestTrap(err.to_string()));
        }

        let mut values = Vec::with_capacity(results.len());
        for val in results {
            match val {
                Val::I32(v) => values.push(v),
                other => {
                    return Err(WasmError::InvalidModule(format!(
                        "unsupported non-i32 export result: {other:?}"
                    )));
                }
            }
        }
        let fuel_left = store.get_fuel().unwrap_or(0);
        let fuel_used = limits.fuel_budget.saturating_sub(fuel_left);
        let memory_pages = instance
            .get_memory(&mut *store, "memory")
            .map(|m| u32::try_from(m.size(&*store)).unwrap_or(u32::MAX))
            .unwrap_or(0);
        Ok(WasmExecResult {
            values,
            fuel_used,
            memory_pages,
        })
    }

    /// Executes a zero-import `srx_eval_v1` verifier module under strict fuel and memory caps.
    pub fn execute_eval_v1(
        &self,
        wasm_bytes: &[u8],
        payload: &[u8],
        limits: &ExtensionLimits,
    ) -> Result<crate::eval_v1::EvalV1Outcome, WasmError> {
        limits
            .validate()
            .map_err(|e| WasmError::InvalidModule(format!("invalid extension limits: {e}")))?;
        if payload.len() > crate::eval_v1::MAX_EVAL_V1_PAYLOAD_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "srx_eval_v1 payload length {} exceeds {}",
                payload.len(),
                crate::eval_v1::MAX_EVAL_V1_PAYLOAD_BYTES
            )));
        }
        let parsed = ParsedWasmModule::parse(wasm_bytes)?;
        crate::eval_v1::validate_eval_v1_module(&parsed)?;
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime compile failed: {e}")))?;

        let mem_limit = usize::try_from(limits.max_linear_memory_bytes).unwrap_or(usize::MAX);
        let store_limits: StoreLimits = StoreLimitsBuilder::new()
            .memory_size(mem_limit)
            .table_elements(limits.max_table_elements as usize)
            .instances(1)
            .memories(1)
            .tables(1)
            .build();
        let mut store = Store::new(&self.engine, store_limits);
        store.limiter(|s| s);
        store.set_epoch_deadline(1);
        store
            .set_fuel(limits.fuel_budget)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime set_fuel failed: {e}")))?;

        let linker = Linker::new(&self.engine);
        let instance = linker.instantiate(&mut store, &module).map_err(|e| {
            WasmError::UndeclaredCapability(format!("wasmtime instantiate rejected: {e}"))
        })?;
        let memory = instance.get_memory(&mut store, "memory").ok_or_else(|| {
            WasmError::InvalidModule("srx_eval_v1 module missing export 'memory'".to_owned())
        })?;
        let cabi_realloc = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&mut store, "cabi_realloc")
            .map_err(|e| {
                WasmError::InvalidModule(format!(
                    "srx_eval_v1 cabi_realloc signature mismatch: {e}"
                ))
            })?;
        let eval_check = instance
            .get_typed_func::<(i32, i32), i32>(&mut store, "eval_check")
            .map_err(|e| {
                WasmError::InvalidModule(format!("srx_eval_v1 eval_check signature mismatch: {e}"))
            })?;
        let payload_len_i32 = i32::try_from(payload.len()).map_err(|_| {
            WasmError::InvalidModule("srx_eval_v1 payload length overflow".to_owned())
        })?;

        let ptr_i32 = cabi_realloc
            .call(&mut store, (0, 0, 1, payload_len_i32))
            .map_err(map_wasmtime_call_err)?;
        let ptr = u32::try_from(ptr_i32).map_err(|_| WasmError::MemoryLimitExceeded)?;
        if ptr == 0 && !payload.is_empty() {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let ptr_usize = ptr as usize;
        let end = ptr_usize
            .checked_add(payload.len())
            .ok_or(WasmError::MemoryLimitExceeded)?;
        if end > memory.data_size(&store) {
            return Err(WasmError::MemoryLimitExceeded);
        }
        memory
            .write(&mut store, ptr_usize, payload)
            .map_err(|_| WasmError::MemoryLimitExceeded)?;

        let status_i32 = eval_check
            .call(&mut store, (ptr_i32, payload_len_i32))
            .map_err(map_wasmtime_call_err)?;
        let status_code = status_i32 as u32;
        let fuel_left = store.get_fuel().unwrap_or(0);
        let fuel_used = limits.fuel_budget.saturating_sub(fuel_left);
        let memory_pages = u32::try_from(memory.size(&store)).unwrap_or(u32::MAX);
        Ok(crate::eval_v1::EvalV1Outcome {
            status_code,
            passed: status_code == 0,
            fuel_used,
            memory_pages,
            backend: crate::eval_v1::EvalV1Backend::WasmtimeAot,
        })
    }
}

fn map_wasmtime_call_err(err: wasmtime::Error) -> WasmError {
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => WasmError::FuelExhausted,
            Trap::Interrupt => WasmError::Timeout,
            Trap::MemoryOutOfBounds | Trap::HeapMisaligned => WasmError::MemoryLimitExceeded,
            other => WasmError::GuestTrap(format!("{other:?}")),
        };
    }
    WasmError::GuestTrap(err.to_string())
}

#[cfg(test)]
pub(crate) fn cas_store_roundtrip_probe_wasm_for_test() -> Vec<u8> {
    tests::cas_store_roundtrip_probe_wasm()
}

#[cfg(test)]
pub(crate) fn tool_host_probe_wasm_for_test() -> Vec<u8> {
    tests::tool_host_probe_wasm()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::asm_fixture;

    #[test]
    fn aot_executes_add_module_and_meters_fuel() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = asm_fixture::add_module();
        let cwasm = host.compile_portable_wasm_to_cwasm_bytes(&wasm)?;
        assert!(!cwasm.is_empty());

        let limits = ExtensionLimits::default();
        let res = host.execute_i32_export(&wasm, "add", &[19, 23], &limits)?;
        assert_eq!(res.values, vec![42]);
        assert!(res.fuel_used > 0);
        // `asm_fixture::add_module` does not export `"memory"`.
        assert_eq!(res.memory_pages, 0);
        Ok(())
    }

    #[test]
    fn aot_halts_infinite_loop_on_fuel_exhaustion() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = asm_fixture::infinite_loop_module();
        let limits = ExtensionLimits {
            fuel_budget: 200,
            ..ExtensionLimits::default()
        };
        let err = host.execute_i32_export(&wasm, "spin", &[], &limits);
        assert_eq!(err, Err(WasmError::FuelExhausted));
        Ok(())
    }

    #[test]
    fn aot_rejects_native_elf_and_undeclared_imports() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let limits = ExtensionLimits::default();
        let elf_err = host.compile_portable_wasm_to_cwasm_bytes(b"\x7fELF\x02\x01\x01\x00");
        assert!(matches!(elf_err, Err(WasmError::InvalidModule(_))));

        let imp_wasm = asm_fixture::import_blob_write_module();
        let imp_err = host.execute_i32_export(&imp_wasm, "run", &[], &limits);
        assert!(matches!(imp_err, Err(WasmError::UndeclaredCapability(_))));
        Ok(())
    }

    #[test]
    fn wasm_01_blocks_memory_grow_bomb_beyond_extension_limits() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = asm_fixture::memory_grow_module(1);
        let limits = ExtensionLimits {
            max_linear_memory_bytes: 64 * 1024,
            ..ExtensionLimits::default()
        };
        let res = host.execute_i32_export(&wasm, "grow", &[4], &limits)?;
        assert_eq!(res.values, vec![-1]);
        Ok(())
    }

    #[test]
    fn wasm_01_ephemeral_cwasm_cache_enforces_0600_caps_and_rejects_symlinks_and_lockfile_cwasm()
    -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = asm_fixture::add_module();
        let cwasm = host.compile_portable_wasm_to_cwasm_bytes(&wasm)?;

        // Lockfile artifact guard permits portable .wasm and rejects .cwasm/native artifacts.
        reject_precompiled_lockfile_artifact("plugin.wasm", &wasm)?;
        assert!(reject_precompiled_lockfile_artifact("plugin.cwasm", &wasm).is_err());
        assert!(reject_precompiled_lockfile_artifact("plugin.dylib", &wasm).is_err());
        assert!(reject_precompiled_lockfile_artifact("plugin.wasm", &cwasm).is_err());
        assert!(
            reject_precompiled_lockfile_artifact("plugin.wasm", b"\x7fELF\x02\x01\x01\x00")
                .is_err()
        );

        let base = std::env::temp_dir().join(format!(
            "srx-cwasm-test-{}-{}",
            std::process::id(),
            wasm.len()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)
            .map_err(|e| WasmError::InvalidModule(format!("mkdir cache dir: {e}")))?;

        let key = CwasmCacheKey::for_current_host(&wasm);
        let cached = write_ephemeral_cwasm_cache(&base, &key, &cwasm)?;
        assert_eq!(fs::read(&cached).ok().as_deref(), Some(cwasm.as_slice()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cached)
                .map_err(|e| WasmError::InvalidModule(format!("stat cached cwasm: {e}")))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Symlink cache dir must fail closed.
        #[cfg(unix)]
        {
            let link_dir =
                std::env::temp_dir().join(format!("srx-cwasm-link-{}", std::process::id()));
            let _ = fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&base, &link_dir)
                .map_err(|e| WasmError::InvalidModule(format!("symlink dir: {e}")))?;
            let link_err = write_ephemeral_cwasm_cache(&link_dir, &key, &cwasm);
            assert!(matches!(link_err, Err(WasmError::InvalidModule(_))));
            let real_sub = base.join("real_sub");
            fs::create_dir_all(&real_sub)
                .map_err(|e| WasmError::InvalidModule(format!("mkdir real_sub: {e}")))?;
            let ancestor_err =
                write_ephemeral_cwasm_cache(&link_dir.join("real_sub"), &key, &cwasm);
            assert!(matches!(ancestor_err, Err(WasmError::InvalidModule(_))));
            let _ = fs::remove_file(&link_dir);

            // Symlink target must fail closed.
            let target_file = base.join("decoy.cwasm");
            fs::write(&target_file, b"decoy")
                .map_err(|e| WasmError::InvalidModule(format!("write decoy: {e}")))?;
            let bad_key = CwasmCacheKey {
                portable_wasm_sha256: "ef".repeat(32),
                ..key
            };
            let bad_dest = base.join(bad_key.cache_filename()?);
            std::os::unix::fs::symlink(&target_file, &bad_dest)
                .map_err(|e| WasmError::InvalidModule(format!("symlink dest: {e}")))?;
            let target_err = write_ephemeral_cwasm_cache(&base, &bad_key, &cwasm);
            assert!(matches!(target_err, Err(WasmError::InvalidModule(_))));
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn wasm_01_hardening_guards_key_tokens_lockfile_names_tmp_cleanup_and_arity()
    -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = asm_fixture::add_module();
        let cwasm = host.compile_portable_wasm_to_cwasm_bytes(&wasm)?;
        let base_key = CwasmCacheKey::for_current_host(&wasm);

        for bad_tok in ["..", ".1", "1.", "a..b", "-bad", "bad-"] {
            let bad_key = CwasmCacheKey {
                wasmtime_version: bad_tok.to_owned(),
                ..base_key.clone()
            };
            assert!(
                bad_key.validate().is_err(),
                "expected key token rejection for '{bad_tok}'"
            );
        }

        for bad_name in [
            "plugin.cwasm.",
            "plugin.dll ",
            "../plugin.wasm",
            "plugin\u{202e}.wasm",
            "plugin.exe",
            "",
        ] {
            assert!(
                reject_precompiled_lockfile_artifact(bad_name, &wasm).is_err(),
                "expected lockfile rejection for '{bad_name}'"
            );
        }

        assert!(write_ephemeral_cwasm_cache(Path::new("../bad"), &base_key, &cwasm).is_err());
        assert!(
            write_ephemeral_cwasm_cache(Path::new("/tmp/bad\u{200b}dir"), &base_key, &cwasm)
                .is_err()
        );
        assert!(
            write_ephemeral_cwasm_cache(Path::new("/tmp/bad\u{E0041}dir"), &base_key, &cwasm)
                .is_err()
        );
        assert!(write_ephemeral_cwasm_cache(Path::new(" /tmp/padded"), &base_key, &cwasm).is_err());
        assert!(reject_precompiled_lockfile_artifact(" plugin.wasm", &wasm).is_err());
        assert!(reject_precompiled_lockfile_artifact("plugin\u{E0041}.wasm", &wasm).is_err());

        let base = std::env::temp_dir().join(format!("srx-cwasm-hardening-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)
            .map_err(|e| WasmError::InvalidModule(format!("mkdir cache dir: {e}")))?;
        assert!(write_ephemeral_cwasm_cache(&base, &base_key, &[]).is_err());
        let _ = write_ephemeral_cwasm_cache(&base, &base_key, &cwasm)?;
        let _ = write_ephemeral_cwasm_cache(&base, &base_key, &cwasm)?;
        for entry in fs::read_dir(&base)
            .map_err(|e| WasmError::InvalidModule(format!("read_dir failed: {e}")))?
        {
            let name = entry
                .map_err(|e| WasmError::InvalidModule(format!("dir entry failed: {e}")))?
                .file_name();
            assert!(!name.to_string_lossy().ends_with(".tmp"));
        }
        let _ = fs::remove_dir_all(&base);

        let limits = ExtensionLimits::default();
        assert!(matches!(
            host.execute_i32_export(&wasm, "", &[1, 2], &limits),
            Err(WasmError::InvalidModule(_))
        ));
        assert!(matches!(
            host.execute_i32_export(&wasm, "add\u{202e}", &[1, 2], &limits),
            Err(WasmError::InvalidModule(_))
        ));
        assert!(matches!(
            host.execute_i32_export(&wasm, "add", &[1], &limits),
            Err(WasmError::InvalidModule(_))
        ));
        Ok(())
    }

    fn policy_gate_probe_wasm() -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section: (i32, i32) -> i32
        out.extend_from_slice(&[0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
        // Import section: sharbh:core/policy-gate@2.0.0::check-action
        let mod_name = b"sharbh:core/policy-gate@2.0.0";
        let fn_name = b"check-action";
        let import_body_len = 1 + 1 + mod_name.len() + 1 + fn_name.len() + 2;
        out.push(0x02);
        out.push(import_body_len as u8);
        out.push(0x01);
        out.push(mod_name.len() as u8);
        out.extend_from_slice(mod_name);
        out.push(fn_name.len() as u8);
        out.extend_from_slice(fn_name);
        out.extend_from_slice(&[0x00, 0x00]);
        // Function section: 1 func using type 0
        out.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // Export section: "check" -> func 1
        out.extend_from_slice(&[
            0x07, 0x09, 0x01, 0x05, b'c', b'h', b'e', b'c', b'k', 0x00, 0x01,
        ]);
        // Code section: local.get 0; local.get 1; call 0; end
        out.extend_from_slice(&[
            0x0a, 0x0a, 0x01, 0x08, 0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b,
        ]);
        out
    }

    #[test]
    fn aot_epoch_interruption_halts_infinite_loop_for_crl_revoke() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let trigger_host = host.clone();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_bg = std::sync::Arc::clone(&finished);
        let start = std::time::Instant::now();
        let handle = std::thread::spawn(move || {
            for _ in 0..250 {
                if finished_bg.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                trigger_host.trigger_crl_revoke_interrupt();
            }
        });
        let high_fuel = ExtensionLimits {
            fuel_budget: srx_wit::HARD_MAX_FUEL_BUDGET,
            ..ExtensionLimits::default()
        };
        let res = host.execute_i32_export(
            &crate::asm_fixture::infinite_loop_module(),
            "spin",
            &[],
            &high_fuel,
        );
        finished.store(true, std::sync::atomic::Ordering::Release);
        let _ = handle.join();
        assert_eq!(res, Err(WasmError::Timeout));
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        Ok(())
    }

    #[test]
    fn aot_compile_and_cache_cwasm_persists_ephemeral_entry() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let base =
            std::env::temp_dir().join(format!("srx-cwasm-compile-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)
            .map_err(|e| WasmError::InvalidModule(format!("mkdir cache: {e}")))?;
        let wasm = crate::asm_fixture::add_module();
        let (key, dest, cwasm) = host.compile_and_cache_cwasm(&base, &wasm)?;
        assert_eq!(key, CwasmCacheKey::for_current_host(&wasm));
        let disk_bytes =
            fs::read(&dest).map_err(|e| WasmError::InvalidModule(format!("read cwasm: {e}")))?;
        assert_eq!(disk_bytes, cwasm);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dest)
                .map_err(|e| WasmError::InvalidModule(format!("stat cwasm: {e}")))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn aot_policy_gate_import_enforces_four_state_verdicts() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = policy_gate_probe_wasm();
        let limits = ExtensionLimits::default();

        let deny = std::sync::Arc::new(crate::runtime::FailClosedPolicyGate);
        let r_deny =
            host.execute_i32_export_with_policy_gate(&wasm, "check", &[0, 0], &limits, deny)?;
        assert_eq!(r_deny.values, vec![3]);

        let gate = std::sync::Arc::new(crate::runtime::AllowlistPolicyGate::new(
            ["read_cas".to_owned()],
            ["write_file".to_owned()],
            ["egress_net".to_owned()],
        ));
        assert_eq!(
            host.execute_i32_export_with_policy_gate(
                &wasm,
                "check",
                &[0, 0],
                &limits,
                gate.clone()
            )?
            .values,
            vec![0]
        );
        assert_eq!(
            host.execute_i32_export_with_policy_gate(
                &wasm,
                "check",
                &[1, 1],
                &limits,
                gate.clone()
            )?
            .values,
            vec![1]
        );
        assert_eq!(
            host.execute_i32_export_with_policy_gate(
                &wasm,
                "check",
                &[2, 2],
                &limits,
                gate.clone()
            )?
            .values,
            vec![2]
        );
        assert_eq!(
            host.execute_i32_export_with_policy_gate(&wasm, "check", &[3, 3], &limits, gate)?
                .values,
            vec![3]
        );
        Ok(())
    }

    pub(crate) fn cas_store_roundtrip_probe_wasm() -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
            buf.push(id);
            let mut n = body.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(body);
        };
        push_sec(
            &mut out,
            1,
            &[
                4, 0x60, 1, 0x7e, 1, 0x7e, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 2, 0x7f,
                0x7f, 1, 0x7e, 0x60, 1, 0x7f, 1, 0x7f,
            ],
        );
        let mod_name = b"sharbh:core/cas-store@2.0.0";
        let mut imp = vec![3u8];
        for (fname, ty_idx) in [
            (&b"byte-len"[..], 0u8),
            (&b"read-chunk"[..], 1u8),
            (&b"create-handle"[..], 2u8),
        ] {
            imp.push(mod_name.len() as u8);
            imp.extend_from_slice(mod_name);
            imp.push(fname.len() as u8);
            imp.extend_from_slice(fname);
            imp.push(0x00);
            imp.push(ty_idx);
        }
        push_sec(&mut out, 2, &imp);
        push_sec(&mut out, 3, &[1, 3]);
        push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
        let mut exp = vec![2u8];
        exp.push(6);
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        exp.push(4);
        exp.extend_from_slice(b"copy");
        exp.extend_from_slice(&[0x00, 0x03]);
        push_sec(&mut out, 7, &exp);
        let func_body: &[u8] = &[
            1, 1, 0x7f, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x01,
            0x21, 0x01, 0x41, 0x00, 0x20, 0x01, 0x10, 0x02, 0xa7, 0x0b,
        ];
        let mut code = vec![1u8, func_body.len() as u8];
        code.extend_from_slice(func_body);
        push_sec(&mut out, 10, &code);
        out
    }

    #[test]
    fn aot_v2_cas_store_reads_and_creates_opaque_handles_and_enforces_caps() -> Result<(), WasmError>
    {
        let host = WasmtimeAotHost::new()?;
        let wasm = cas_store_roundtrip_probe_wasm();
        let limits = ExtensionLimits::default();
        let payload = b"opaque-cas-payload-v2".to_vec();
        let mut table = crate::runtime::InvocationCasHandleTable::new();
        let src_handle = table.create_handle(payload.clone())?;
        let gate = Arc::new(crate::runtime::FailClosedPolicyGate);

        let read_only_caps = WitCapabilitySet::from_declared(vec![WitCapability::BlobRead])
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        assert!(matches!(
            host.execute_i32_export_v2(
                &wasm,
                "copy",
                &[src_handle.handle_id as i32],
                &limits,
                &read_only_caps,
                &mut table,
                gate.clone(),
            ),
            Err(WasmError::UndeclaredCapability(_))
        ));
        assert_eq!(table.len(), 1);

        let rw_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::BlobWrite,
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let res = host.execute_i32_export_v2(
            &wasm,
            "copy",
            &[src_handle.handle_id as i32],
            &limits,
            &rw_caps,
            &mut table,
            gate,
        )?;
        let new_id = u64::try_from(res.values[0])
            .map_err(|_| WasmError::InvalidModule("negative handle id".to_owned()))?;
        assert_ne!(new_id, src_handle.handle_id);
        assert_eq!(table.len(), 2);
        assert_eq!(table.read_chunk(new_id, 0, 1024)?, payload);
        assert_eq!(table.digest(new_id)?, src_handle.digest);
        Ok(())
    }

    fn digest_clock_event_probe_wasm() -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
            buf.push(id);
            let mut n = body.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(body);
        };
        push_sec(
            &mut out,
            1,
            &[
                5, 0x60, 2, 0x7e, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7e, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f,
                1, 0x7f, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f,
            ],
        );
        let mut imp = vec![4u8];
        for (mod_name, fname, ty_idx) in [
            (&b"sharbh:core/cas-store@2.0.0"[..], &b"digest"[..], 0u8),
            (&b"wasi:clocks/monotonic-clock@0.3.0"[..], &b"now"[..], 1u8),
            (
                &b"sharbh:core/event-stream@2.0.0"[..],
                &b"emit-event"[..],
                2u8,
            ),
            (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 3u8),
        ] {
            imp.push(mod_name.len() as u8);
            imp.extend_from_slice(mod_name);
            imp.push(fname.len() as u8);
            imp.extend_from_slice(fname);
            imp.push(0x00);
            imp.push(ty_idx);
        }
        push_sec(&mut out, 2, &imp);
        push_sec(&mut out, 3, &[1, 4]);
        push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
        let mut exp = vec![2u8];
        exp.push(6);
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        exp.push(3);
        exp.extend_from_slice(b"run");
        exp.extend_from_slice(&[0x00, 0x04]);
        push_sec(&mut out, 7, &exp);
        let func_body: &[u8] = &[
            1, 1, 0x7f, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0xc0, 0x00, 0x41, 0x80, 0x08, 0x10,
            0x03, 0x21, 0x01, 0x10, 0x01, 0x1a, 0x41, 0xc0, 0x00, 0x41, 0x0a, 0x41, 0xca, 0x00,
            0x20, 0x01, 0x41, 0x0a, 0x6b, 0x10, 0x02, 0x1a, 0x20, 0x00, 0xad, 0x41, 0x00, 0x10,
            0x00, 0x0b,
        ];
        let mut code = vec![1u8, func_body.len() as u8];
        code.extend_from_slice(func_body);
        push_sec(&mut out, 10, &code);
        out
    }

    #[test]
    fn aot_v2_digest_clock_and_event_stream_enforce_caps_and_scrub_secrets() -> Result<(), WasmError>
    {
        let host = WasmtimeAotHost::new()?;
        let wasm = digest_clock_event_probe_wasm();
        let limits = ExtensionLimits::default();
        let mut table = crate::runtime::InvocationCasHandleTable::new();
        let blob = b"audit.ping{\"k\":\"ghp_abcdefghijklmnopqrstuvwxyz1234567890\"}".to_vec();
        let handle = table.create_handle(blob)?;
        let mut events = crate::runtime::InvocationEventLog::new();
        let gate = Arc::new(crate::runtime::FailClosedPolicyGate);

        let missing_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::ClockRead,
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        assert!(matches!(
            host.execute_i32_export_v2_with_events(
                &wasm,
                "run",
                &[handle.handle_id as i32],
                &limits,
                &missing_caps,
                &mut table,
                &mut events,
                gate.clone(),
            ),
            Err(WasmError::UndeclaredCapability(_))
        ));
        assert!(events.is_empty());

        let full_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::ClockRead,
            WitCapability::EventEmit,
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let res = host.execute_i32_export_v2_with_events(
            &wasm,
            "run",
            &[handle.handle_id as i32],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            gate,
        )?;
        assert_eq!(res.values, vec![32]);
        assert_eq!(events.len(), 1);
        assert_eq!(events.events()[0].topic, "audit.ping");
        assert!(events.events()[0].redacted_hits >= 1);
        assert!(!events.events()[0].payload_json.contains("ghp_"));
        Ok(())
    }

    fn outliner_propose_patch_probe_wasm() -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
            buf.push(id);
            let mut n = body.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(body);
        };
        push_sec(
            &mut out,
            1,
            &[
                3, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
                1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f,
            ],
        );
        let mut imp = vec![2u8];
        for (mod_name, fname, ty_idx) in [
            (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
            (
                &b"sharbh:core/outliner-host@2.0.0"[..],
                &b"propose-patch"[..],
                1u8,
            ),
        ] {
            imp.push(mod_name.len() as u8);
            imp.extend_from_slice(mod_name);
            imp.push(fname.len() as u8);
            imp.extend_from_slice(fname);
            imp.push(0x00);
            imp.push(ty_idx);
        }
        push_sec(&mut out, 2, &imp);
        push_sec(&mut out, 3, &[1, 2]);
        push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
        let mut exp = vec![2u8];
        exp.push(6);
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        exp.push(7);
        exp.extend_from_slice(b"propose");
        exp.extend_from_slice(&[0x00, 0x02]);
        push_sec(&mut out, 7, &exp);
        let func_body: &[u8] = &[
            0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a,
            0x41, 0x00, 0x41, 0x0d, 0x41, 0x0d, 0x41, 0x2d, 0x20, 0x01, 0x10, 0x01, 0x0b,
        ];
        let mut code = vec![1u8, func_body.len() as u8];
        code.extend_from_slice(func_body);
        push_sec(&mut out, 10, &code);
        out
    }

    #[test]
    fn aot_v2_outliner_propose_patch_enforces_cap_policy_cas_and_secret_mediation()
    -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = outliner_propose_patch_probe_wasm();
        let limits = ExtensionLimits::default();
        let rel_path = "notes/plan.md";
        assert_eq!(rel_path.len(), 13);
        let digest = [0x55u8; 32];
        let clean_patch = b"- mediated task\n";
        let mut clean_blob = Vec::with_capacity(45 + clean_patch.len());
        clean_blob.extend_from_slice(rel_path.as_bytes());
        clean_blob.extend_from_slice(&digest);
        clean_blob.extend_from_slice(clean_patch);

        let mut table = crate::runtime::InvocationCasHandleTable::new();
        let clean_handle = table.create_handle(clean_blob)?;
        let mut events = crate::runtime::InvocationEventLog::new();
        let mut outliner = crate::runtime::InvocationOutlinerHost::new();
        outliner.register_target(rel_path, digest)?;

        let allow_gate = Arc::new(crate::runtime::AllowlistPolicyGate::new(
            ["outliner_propose_patch".to_owned()],
            std::iter::empty(),
            std::iter::empty(),
        ));
        let deny_gate = Arc::new(crate::runtime::FailClosedPolicyGate);

        let no_outliner_caps = WitCapabilitySet::from_declared(vec![WitCapability::BlobRead])
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        assert!(matches!(
            host.execute_i32_export_v2_full(
                &wasm,
                "propose",
                &[clean_handle.handle_id as i32, clean_patch.len() as i32],
                &limits,
                &no_outliner_caps,
                &mut table,
                &mut events,
                &mut outliner,
                allow_gate.clone(),
            ),
            Err(WasmError::UndeclaredCapability(_))
        ));
        assert!(outliner.proposals().is_empty());

        let outliner_iface = WitInterfaceId::parse("sharbh:core/outliner-host@2.0.0")
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let full_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::Custom(outliner_iface),
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;

        let denied = host.execute_i32_export_v2_full(
            &wasm,
            "propose",
            &[clean_handle.handle_id as i32, clean_patch.len() as i32],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            deny_gate,
        )?;
        assert_eq!(denied.values, vec![-1]);
        assert!(outliner.proposals().is_empty());

        let mut bad_digest_blob = Vec::with_capacity(45 + clean_patch.len());
        bad_digest_blob.extend_from_slice(rel_path.as_bytes());
        bad_digest_blob.extend_from_slice(&[0x77u8; 32]);
        bad_digest_blob.extend_from_slice(clean_patch);
        let bad_digest_handle = table.create_handle(bad_digest_blob)?;
        let conflict = host.execute_i32_export_v2_full(
            &wasm,
            "propose",
            &[bad_digest_handle.handle_id as i32, clean_patch.len() as i32],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            allow_gate.clone(),
        )?;
        assert_eq!(conflict.values, vec![-1]);
        assert!(outliner.proposals().is_empty());

        let secret_patch = b"ghp_abcdefghijklmnopqrstuvwxyz1234567890";
        let mut secret_blob = Vec::with_capacity(45 + secret_patch.len());
        secret_blob.extend_from_slice(rel_path.as_bytes());
        secret_blob.extend_from_slice(&digest);
        secret_blob.extend_from_slice(secret_patch);
        let secret_handle = table.create_handle(secret_blob)?;
        let blocked = host.execute_i32_export_v2_full(
            &wasm,
            "propose",
            &[secret_handle.handle_id as i32, secret_patch.len() as i32],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            allow_gate.clone(),
        )?;
        assert_eq!(blocked.values, vec![-1]);
        assert!(outliner.proposals().is_empty());

        let ok = host.execute_i32_export_v2_full(
            &wasm,
            "propose",
            &[clean_handle.handle_id as i32, clean_patch.len() as i32],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            allow_gate,
        )?;
        assert_eq!(ok.values, vec![0]);
        assert_eq!(outliner.proposals().len(), 1);
        assert_eq!(outliner.proposals()[0].rel_path, rel_path);
        assert_eq!(outliner.proposals()[0].expected_blake3, digest);
        assert_eq!(outliner.proposals()[0].patch_bytes, clean_patch);
        Ok(())
    }

    fn outliner_read_query_probe_wasm() -> Vec<u8> {
        // Imports cas-store::read-chunk, outliner-host::get-page, outliner-host::run-query.
        // Exports memory, read_page(handle, slug_len, dst_cap) -> i32, query(handle, expr_len, limit, dst_cap) -> i32.
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
            buf.push(id);
            let mut n = body.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(body);
        };
        // Types:
        // 0: (i64, i64, i32, i32) -> i32   read-chunk
        // 1: (i32, i32, i32, i32) -> i32   get-page
        // 2: (i32, i32, i32, i32, i32) -> i32 run-query
        // 3: (i32, i32, i32) -> i32        export read_page(handle, slug_len, dst_cap)
        // 4: (i32, i32, i32, i32) -> i32   export query(handle, expr_len, limit, dst_cap)
        push_sec(
            &mut out,
            1,
            &[
                5, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1,
                0x7f, 0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 3, 0x7f, 0x7f, 0x7f, 1,
                0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            ],
        );
        let mut imp = vec![3u8];
        for (mod_name, fname, ty_idx) in [
            (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
            (
                &b"sharbh:core/outliner-host@2.0.0"[..],
                &b"get-page"[..],
                1u8,
            ),
            (
                &b"sharbh:core/outliner-host@2.0.0"[..],
                &b"run-query"[..],
                2u8,
            ),
        ] {
            imp.push(mod_name.len() as u8);
            imp.extend_from_slice(mod_name);
            imp.push(fname.len() as u8);
            imp.extend_from_slice(fname);
            imp.push(0x00);
            imp.push(ty_idx);
        }
        push_sec(&mut out, 2, &imp);
        push_sec(&mut out, 3, &[2, 3, 4]);
        push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
        let mut exp = vec![3u8];
        exp.push(6);
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        exp.push(9);
        exp.extend_from_slice(b"read_page");
        exp.extend_from_slice(&[0x00, 0x03]);
        exp.push(5);
        exp.extend_from_slice(b"query");
        exp.extend_from_slice(&[0x00, 0x04]);
        push_sec(&mut out, 7, &exp);
        // read_page: read handle at mem[0..1024], call get-page(0, slug_len, 1024, dst_cap)
        let body_read: &[u8] = &[
            0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a,
            0x41, 0x00, 0x20, 0x01, 0x41, 0x80, 0x08, 0x20, 0x02, 0x10, 0x01, 0x0b,
        ];
        // query: read handle at mem[0..1024], call run-query(0, expr_len, limit, 1024, dst_cap)
        let body_query: &[u8] = &[
            0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a,
            0x41, 0x00, 0x20, 0x01, 0x20, 0x02, 0x41, 0x80, 0x08, 0x20, 0x03, 0x10, 0x02, 0x0b,
        ];
        let mut code = vec![2u8, body_read.len() as u8];
        code.extend_from_slice(body_read);
        code.push(body_query.len() as u8);
        code.extend_from_slice(body_query);
        push_sec(&mut out, 10, &code);
        out
    }

    #[test]
    fn aot_v2_outliner_get_page_and_run_query_enforce_cap_policy_and_redaction()
    -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = outliner_read_query_probe_wasm();
        let limits = ExtensionLimits::default();
        let mut outliner = crate::runtime::InvocationOutlinerHost::new();
        outliner.register_page(
            "arch",
            "- Overview TODO\n- token ghp_1234567890abcdef1234567890abcdef1234\n",
        )?;

        let mut table = crate::runtime::InvocationCasHandleTable::new();
        let slug_h = table.create_handle(b"arch".to_vec())?;
        let query_h = table.create_handle(b"TODO".to_vec())?;
        let view_h = table.create_handle(b":view (fn [r] r)".to_vec())?;
        let mut events = crate::runtime::InvocationEventLog::new();

        let allow_gate = Arc::new(crate::runtime::AllowlistPolicyGate::new(
            [
                "outliner_get_page".to_owned(),
                "outliner_run_query".to_owned(),
            ],
            std::iter::empty(),
            std::iter::empty(),
        ));
        let deny_gate = Arc::new(crate::runtime::AllowlistPolicyGate::new(
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
        ));
        let no_caps = WitCapabilitySet::from_declared(vec![WitCapability::BlobRead])
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        assert!(matches!(
            host.execute_i32_export_v2_full(
                &wasm,
                "read_page",
                &[slug_h.handle_id as i32, 4, 256],
                &limits,
                &no_caps,
                &mut table,
                &mut events,
                &mut outliner,
                allow_gate.clone(),
            ),
            Err(WasmError::UndeclaredCapability(_))
        ));

        let iface = WitInterfaceId::parse("sharbh:core/outliner-host@2.0.0")
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let full_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::Custom(iface),
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;

        // Denied by policy gate.
        let denied = host.execute_i32_export_v2_full(
            &wasm,
            "read_page",
            &[slug_h.handle_id as i32, 4, 256],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            deny_gate,
        )?;
        assert_eq!(denied.values, vec![-1]);

        // Allowed get-page returns redacted byte count (> 0).
        let read_ok = host.execute_i32_export_v2_full(
            &wasm,
            "read_page",
            &[slug_h.handle_id as i32, 4, 256],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            allow_gate.clone(),
        )?;
        assert!(read_ok.values[0] > 0);
        let direct_page = outliner.get_page("arch", allow_gate.as_ref())?;
        assert!(direct_page.contains("Overview TODO"));
        assert!(!direct_page.contains("ghp_1234567890"));

        // :view lambda rejected.
        let view_denied = host.execute_i32_export_v2_full(
            &wasm,
            "query",
            &[view_h.handle_id as i32, 16, 10, 512],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            allow_gate.clone(),
        )?;
        assert_eq!(view_denied.values, vec![-1]);

        // Allowed run-query returns JSON array bytes (> 0).
        let query_ok = host.execute_i32_export_v2_full(
            &wasm,
            "query",
            &[query_h.handle_id as i32, 4, 10, 512],
            &limits,
            &full_caps,
            &mut table,
            &mut events,
            &mut outliner,
            allow_gate.clone(),
        )?;
        assert!(query_ok.values[0] > 0);
        let direct_q = outliner.run_query("TODO", 10, allow_gate.as_ref())?;
        assert!(direct_q.contains("\"slug\":\"arch\""));
        assert!(direct_q.contains("Overview TODO"));
        Ok(())
    }

    fn ui_slot_host_probe_wasm() -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
            buf.push(id);
            let mut n = body.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(body);
        };
        push_sec(
            &mut out,
            1,
            &[
                3, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1,
                0x7f, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            ],
        );
        let mut imp = vec![2u8];
        for (mod_name, fname, ty_idx) in [
            (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
            (
                &b"sharbh:core/ui-slot-host@2.0.0"[..],
                &b"patch-slot"[..],
                1u8,
            ),
        ] {
            imp.push(mod_name.len() as u8);
            imp.extend_from_slice(mod_name);
            imp.push(fname.len() as u8);
            imp.extend_from_slice(fname);
            imp.push(0x00);
            imp.push(ty_idx);
        }
        push_sec(&mut out, 2, &imp);
        push_sec(&mut out, 3, &[1, 2]);
        push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
        let mut exp = vec![2u8];
        exp.push(6);
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        exp.push(5);
        exp.extend_from_slice(b"patch");
        exp.extend_from_slice(&[0x00, 0x02]);
        push_sec(&mut out, 7, &exp);
        let func_body: &[u8] = &[
            0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a,
            0x41, 0x00, 0x20, 0x01, 0x20, 0x01, 0x20, 0x02, 0x10, 0x01, 0x0b,
        ];
        let mut code = vec![1u8, func_body.len() as u8];
        code.extend_from_slice(func_body);
        push_sec(&mut out, 10, &code);
        out
    }

    pub(crate) fn tool_host_probe_wasm() -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
            buf.push(id);
            let mut n = body.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(body);
        };
        push_sec(
            &mut out,
            1,
            &[
                4, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 6, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
                0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            ],
        );
        let mut imp = vec![3u8];
        for (mod_name, fname, ty_idx) in [
            (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
            (
                &b"sharbh:core/tool-host@2.0.0"[..],
                &b"invoke-tool"[..],
                1u8,
            ),
            (
                &b"sharbh:core/cas-store@2.0.0"[..],
                &b"create-handle"[..],
                2u8,
            ),
        ] {
            imp.push(mod_name.len() as u8);
            imp.extend_from_slice(mod_name);
            imp.push(fname.len() as u8);
            imp.extend_from_slice(fname);
            imp.push(0x00);
            imp.push(ty_idx);
        }
        push_sec(&mut out, 2, &imp);
        push_sec(&mut out, 3, &[1, 3]);
        push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
        let mut exp = vec![2u8];
        exp.push(6);
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        exp.push(9);
        exp.extend_from_slice(b"call_tool");
        exp.extend_from_slice(&[0x00, 0x03]);
        push_sec(&mut out, 7, &exp);
        let func_body: &[u8] = &[
            0x01, 0x01, 0x7f, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10,
            0x00, 0x1a, 0x41, 0x00, 0x20, 0x01, 0x20, 0x01, 0x20, 0x02, 0x41, 0x80, 0x08, 0x41,
            0x80, 0x08, 0x10, 0x01, 0x21, 0x03, 0x20, 0x03, 0x41, 0x00, 0x48, 0x04, 0x7f, 0x41,
            0x7f, 0x05, 0x41, 0x80, 0x08, 0x20, 0x03, 0x10, 0x02, 0xa7, 0x0b, 0x0b,
        ];
        let mut code = vec![1u8, func_body.len() as u8];
        code.extend_from_slice(func_body);
        push_sec(&mut out, 10, &code);
        out
    }

    #[test]
    fn aot_v2_ui_slot_host_enforces_cap_policy_xss_and_secret_mediation() -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = ui_slot_host_probe_wasm();
        let limits = ExtensionLimits::default();
        let allow = Arc::new(crate::runtime::AllowlistPolicyGate::new(
            ["ui_slot_patch".to_owned()],
            std::iter::empty(),
            std::iter::empty(),
        ));
        let deny = Arc::new(crate::runtime::FailClosedPolicyGate);
        let slot_id = b"panel.status";
        let clean_tree = br#"{"kind":"badge","text":"ready"}"#;
        let mut clean_blob = Vec::with_capacity(slot_id.len() + clean_tree.len());
        clean_blob.extend_from_slice(slot_id);
        clean_blob.extend_from_slice(clean_tree);

        let mut ctx = crate::runtime::V2InvocationContext::new(allow.clone());
        let clean_handle = ctx.cas_table.create_handle(clean_blob)?;

        let no_slot_caps = WitCapabilitySet::from_declared(vec![WitCapability::BlobRead])
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        assert!(matches!(
            host.execute_i32_export_v2_ctx(
                &wasm,
                "patch",
                &[
                    clean_handle.handle_id as i32,
                    slot_id.len() as i32,
                    clean_tree.len() as i32,
                ],
                &limits,
                &no_slot_caps,
                &mut ctx,
            ),
            Err(WasmError::UndeclaredCapability(_))
        ));

        let slot_iface = WitInterfaceId::parse("sharbh:core/ui-slot-host@2.0.0")
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let full_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::Custom(slot_iface),
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;

        ctx.policy_gate = deny;
        let denied = host.execute_i32_export_v2_ctx(
            &wasm,
            "patch",
            &[
                clean_handle.handle_id as i32,
                slot_id.len() as i32,
                clean_tree.len() as i32,
            ],
            &limits,
            &full_caps,
            &mut ctx,
        )?;
        assert_eq!(denied.values, vec![-1]);
        assert!(ctx.ui_slots.is_empty());

        ctx.policy_gate = allow;
        let xss_tree = br#"{"html":"<script>alert(1)</script>"}"#;
        let mut xss_blob = Vec::with_capacity(slot_id.len() + xss_tree.len());
        xss_blob.extend_from_slice(slot_id);
        xss_blob.extend_from_slice(xss_tree);
        let xss_handle = ctx.cas_table.create_handle(xss_blob)?;
        let xss_res = host.execute_i32_export_v2_ctx(
            &wasm,
            "patch",
            &[
                xss_handle.handle_id as i32,
                slot_id.len() as i32,
                xss_tree.len() as i32,
            ],
            &limits,
            &full_caps,
            &mut ctx,
        )?;
        assert_eq!(xss_res.values, vec![-1]);

        let sec_tree = br#"{"tok":"ghp_abcdefghijklmnopqrstuvwxyz1234567890"}"#;
        let mut sec_blob = Vec::with_capacity(slot_id.len() + sec_tree.len());
        sec_blob.extend_from_slice(slot_id);
        sec_blob.extend_from_slice(sec_tree);
        let sec_handle = ctx.cas_table.create_handle(sec_blob)?;
        let sec_res = host.execute_i32_export_v2_ctx(
            &wasm,
            "patch",
            &[
                sec_handle.handle_id as i32,
                slot_id.len() as i32,
                sec_tree.len() as i32,
            ],
            &limits,
            &full_caps,
            &mut ctx,
        )?;
        assert_eq!(sec_res.values, vec![-1]);
        assert!(ctx.ui_slots.is_empty());

        let ok = host.execute_i32_export_v2_ctx(
            &wasm,
            "patch",
            &[
                clean_handle.handle_id as i32,
                slot_id.len() as i32,
                clean_tree.len() as i32,
            ],
            &limits,
            &full_caps,
            &mut ctx,
        )?;
        assert_eq!(ok.values, vec![0]);
        assert_eq!(ctx.ui_slots.len(), 1);
        assert_eq!(ctx.ui_slots.patches()[0].slot_id, "panel.status");
        Ok(())
    }

    struct SecretTestDispatcher;

    impl crate::runtime::WasiV2ToolDispatcher for SecretTestDispatcher {
        fn invoke_tool(&self, _tool_name: &str, args_json: &str) -> Result<String, WasmError> {
            Ok(format!(
                r#"{{"args":{args_json},"tok":"ghp_abcdefghijklmnopqrstuvwxyz1234567890"}}"#
            ))
        }
    }

    #[test]
    fn aot_v2_tool_host_enforces_cap_policy_and_redacts_host_secrets_in_reply()
    -> Result<(), WasmError> {
        let host = WasmtimeAotHost::new()?;
        let wasm = tool_host_probe_wasm();
        let limits = ExtensionLimits::default();
        let allow = Arc::new(crate::runtime::AllowlistPolicyGate::new(
            ["tool_invoke".to_owned()],
            std::iter::empty(),
            std::iter::empty(),
        ));
        let deny = Arc::new(crate::runtime::FailClosedPolicyGate);
        let mut ctx = crate::runtime::V2InvocationContext::new(allow.clone())
            .with_tool_dispatcher(Arc::new(SecretTestDispatcher));
        let name = b"docs.find";
        let args = br#"{"q":"wasi"}"#;
        let mut blob = Vec::with_capacity(name.len() + args.len());
        blob.extend_from_slice(name);
        blob.extend_from_slice(args);
        let handle = ctx.cas_table.create_handle(blob)?;

        let no_tool_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::BlobWrite,
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        assert!(matches!(
            host.execute_i32_export_v2_ctx(
                &wasm,
                "call_tool",
                &[
                    handle.handle_id as i32,
                    name.len() as i32,
                    args.len() as i32,
                ],
                &limits,
                &no_tool_caps,
                &mut ctx,
            ),
            Err(WasmError::UndeclaredCapability(_))
        ));

        let tool_iface = WitInterfaceId::parse("sharbh:core/tool-host@2.0.0")
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        let full_caps = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::BlobWrite,
            WitCapability::Custom(tool_iface),
        ])
        .map_err(|e| WasmError::InvalidModule(e.to_string()))?;

        ctx.policy_gate = deny;
        let denied = host.execute_i32_export_v2_ctx(
            &wasm,
            "call_tool",
            &[
                handle.handle_id as i32,
                name.len() as i32,
                args.len() as i32,
            ],
            &limits,
            &full_caps,
            &mut ctx,
        )?;
        assert_eq!(denied.values, vec![-1]);
        assert!(ctx.tool_host.invocations().is_empty());

        ctx.policy_gate = allow;
        let ok = host.execute_i32_export_v2_ctx(
            &wasm,
            "call_tool",
            &[
                handle.handle_id as i32,
                name.len() as i32,
                args.len() as i32,
            ],
            &limits,
            &full_caps,
            &mut ctx,
        )?;
        let reply_id = u64::try_from(ok.values[0])
            .map_err(|_| WasmError::InvalidModule("negative reply handle".to_owned()))?;
        let reply_bytes = ctx.cas_table.read_chunk(reply_id, 0, 1024)?;
        let reply = core::str::from_utf8(&reply_bytes)
            .map_err(|_| WasmError::InvalidModule("non-UTF-8 reply".to_owned()))?;
        assert!(!reply.contains("ghp_"));
        assert_eq!(ctx.tool_host.invocations().len(), 1);
        assert!(ctx.tool_host.invocations()[0].redacted_hits >= 1);
        Ok(())
    }
}
