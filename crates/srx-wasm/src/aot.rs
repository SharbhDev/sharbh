//! Optional `v0.4.0` `wasmtime` 48 LTS AOT execution backend (`FF-172`, `ADR-0015`, `ADR-0007`).
//!
//! Uses strictly safe `wasmtime` APIs (`#![forbid(unsafe_code)]`) with fuel metering,
//! bounded `StoreLimits`, zero ambient host/WASI imports, portable-`.wasm`-only lockfile
//! enforcement, and bounded ephemeral `0600` local `.cwasm` caching.

use crate::error::WasmError;
use crate::module::{ParsedWasmModule, WasmExecResult};
use sha2::{Digest, Sha256};
use srx_wit::ExtensionLimits;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use wasmtime::{
    Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap, Val, ValType,
};

/// Pinned `wasmtime` LTS baseline version (`ADR-0015`, `FF-172`).
pub const WASMTIME_LTS_BASELINE: &str = "48.0.12";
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

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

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

    let dir_meta = fs::symlink_metadata(cache_dir)
        .map_err(|e| WasmError::InvalidModule(format!("stat cwasm cache dir failed: {e}")))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(WasmError::InvalidModule(
            "cwasm cache dir must be a real non-symlink directory".to_owned(),
        ));
    }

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
    fs::rename(&tmp_path, &dest)
        .map_err(|e| WasmError::InvalidModule(format!("rename cwasm cache entry failed: {e}")))?;
    guard.disarm();
    Ok(dest)
}

/// Safe, fuel-metered `wasmtime` 48 LTS execution host for portable `.wasm` modules.
pub struct WasmtimeAotHost {
    engine: Engine,
}

impl WasmtimeAotHost {
    /// Constructs a fail-closed `wasmtime` engine with fuel consumption enabled
    /// and threads/backtraces disabled.
    pub fn new() -> Result<Self, WasmError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        // `threads` feature is disabled at compile time in Cargo.toml.
        config.wasm_backtrace_max_frames(None);
        let engine = Engine::new(&config)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime engine init failed: {e}")))?;
        Ok(Self { engine })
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
        store
            .set_fuel(limits.fuel_budget)
            .map_err(|e| WasmError::InvalidModule(format!("wasmtime set_fuel failed: {e}")))?;

        let linker = Linker::new(&self.engine);
        let instance = linker.instantiate(&mut store, &module).map_err(|e| {
            WasmError::UndeclaredCapability(format!("wasmtime instantiate rejected: {e}"))
        })?;
        let func = instance
            .get_func(&mut store, export_name)
            .ok_or_else(|| WasmError::InvalidModule(format!("missing export '{export_name}'")))?;

        let func_ty = func.ty(&store);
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
        if let Err(err) = func.call(&mut store, &val_args, &mut results) {
            if let Some(trap) = err.downcast_ref::<Trap>() {
                return Err(match trap {
                    Trap::OutOfFuel => WasmError::FuelExhausted,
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
            .get_memory(&mut store, "memory")
            .map(|m| u32::try_from(m.size(&store)).unwrap_or(u32::MAX))
            .unwrap_or(0);
        Ok(WasmExecResult {
            values,
            fuel_used,
            memory_pages,
        })
    }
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
}
