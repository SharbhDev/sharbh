//! Clean-room pure-Rust WebAssembly binary parser, capability import validator,
//! and fuel/memory-capped interpreter (`FF-116`).

use crate::error::WasmError;
use srx_wit::{ExtensionLimits, WitCapability, WitCapabilitySet, WitInterfaceId};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// Standard WebAssembly binary header (`\0asm` + version `1`).
pub const WASM_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

/// WebAssembly linear memory page size (`64 KiB`).
pub const WASM_PAGE_BYTES: u64 = 65_536;

/// Hard maximum accepted `.wasm` module binary size (`4 MiB`).
pub const MAX_WASM_MODULE_BYTES: usize = 4 * 1024 * 1024;
/// Hard maximum type entries accepted in section 1.
pub const MAX_WASM_TYPES: usize = 1_024;
/// Hard maximum function imports accepted in section 2.
pub const MAX_WASM_IMPORTS: usize = 256;
/// Hard maximum defined functions accepted in sections 3 and 10.
pub const MAX_WASM_FUNCS: usize = 4_096;
/// Hard maximum exported functions accepted in section 7.
pub const MAX_WASM_EXPORTS: usize = 1_024;
/// Hard maximum parameters per function type.
pub const MAX_WASM_PARAMS: usize = 64;
/// Hard maximum results per function type.
pub const MAX_WASM_RESULTS: usize = 16;
/// Hard maximum total locals (params + declared locals) per function.
pub const MAX_WASM_LOCALS: usize = 1_024;
/// Hard maximum UTF-8 byte length for any import/export name.
pub const MAX_WASM_STRING_BYTES: usize = 256;
/// Hard maximum WebAssembly linear memory page count (`4 GiB` logical ceiling).
pub const MAX_WASM_MEMORY_PAGES: u32 = 65_536;
/// Hard maximum table descriptors accepted in section 4.
const MAX_WASM_TABLES: usize = 16;

/// Hard call-stack depth cap preventing stack exhaustion inside guest recursion.
pub const MAX_WASM_CALL_DEPTH: usize = 64;

/// Hard operand-stack cap per invocation.
pub const MAX_WASM_VALUE_STACK: usize = 4_096;

/// Hard block nesting cap per frame.
pub const MAX_WASM_BLOCK_DEPTH: usize = 128;

/// Function signature (`params` and `results` counts for `i32` core MVP subset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncType {
    pub param_count: usize,
    pub result_count: usize,
}

/// Imported host function mapped to a typed [`WitCapability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub type_idx: u32,
    pub capability: WitCapability,
}

/// Parsed, validated WebAssembly module ready for fuel-metered execution.
#[derive(Debug, Clone)]
pub struct ParsedWasmModule {
    types: Vec<FuncType>,
    imports: Vec<WasmImport>,
    func_type_indices: Vec<u32>,
    exports: BTreeMap<String, u32>,
    bodies: Vec<FuncBody>,
    has_memory: bool,
    initial_memory_pages: u32,
    max_memory_pages: Option<u32>,
    table_elements: u32,
}

#[derive(Debug, Clone)]
struct FuncBody {
    local_count: usize,
    code: Vec<u8>,
}

/// Result returned from invoking an exported WebAssembly function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmExecResult {
    pub values: Vec<i32>,
    pub fuel_used: u64,
    pub memory_pages: u32,
}

/// Host import dispatcher called when a guest executes a capability-gated import.
pub trait WasmHostDispatcher {
    fn call_import(
        &mut self,
        import: &WasmImport,
        args: &[i32],
        memory: &mut [u8],
    ) -> Result<Option<i32>, WasmError>;
}

/// No-op dispatcher used when a plugin declares zero host imports.
pub struct NullHostDispatcher;

impl WasmHostDispatcher for NullHostDispatcher {
    fn call_import(
        &mut self,
        import: &WasmImport,
        _args: &[i32],
        _memory: &mut [u8],
    ) -> Result<Option<i32>, WasmError> {
        Err(WasmError::UndeclaredCapability(format!(
            "{}:{}",
            import.module, import.name
        )))
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, WasmError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| WasmError::InvalidModule("unexpected EOF".to_owned()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], WasmError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WasmError::InvalidModule("length overflow".to_owned()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| WasmError::InvalidModule("truncated section bytes".to_owned()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_leb_u32(&mut self) -> Result<u32, WasmError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_u8()?;
            let low = u32::from(byte & 0x7f);
            if shift == 28 && (low > 0x0f) {
                return Err(WasmError::InvalidModule("u32 LEB128 overflow".to_owned()));
            }
            result |= low << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 28 {
                return Err(WasmError::InvalidModule("u32 LEB128 too long".to_owned()));
            }
        }
    }

    fn read_leb_i32(&mut self) -> Result<i32, WasmError> {
        let mut result: i32 = 0;
        let mut shift: u32 = 0;
        let mut byte: u8;
        loop {
            byte = self.read_u8()?;
            if shift >= 28 {
                let rem = byte & 0x7f;
                let sign = (byte & 0x40) != 0;
                if (sign && rem < 0x78) || (!sign && rem > 0x07) {
                    return Err(WasmError::InvalidModule("i32 LEB128 overflow".to_owned()));
                }
            }
            result |= i32::from(byte & 0x7f) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                break;
            }
            if shift >= 35 {
                return Err(WasmError::InvalidModule("i32 LEB128 too long".to_owned()));
            }
        }
        if shift < 32 && (byte & 0x40) != 0 {
            result |= !0i32 << shift;
        }
        Ok(result)
    }

    fn read_string(&mut self) -> Result<String, WasmError> {
        let len = self.read_leb_u32()? as usize;
        if len > MAX_WASM_STRING_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "wasm string length {len} exceeds {MAX_WASM_STRING_BYTES} bytes"
            )));
        }
        let bytes = self.read_bytes(len)?;
        let s = std::str::from_utf8(bytes)
            .map_err(|_| WasmError::InvalidModule("non-UTF-8 name in wasm module".to_owned()))?;
        if s.chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WasmError::InvalidModule(
                "wasm name contains control or invisible format character".to_owned(),
            ));
        }
        Ok(s.to_owned())
    }

    fn read_limits(&mut self) -> Result<(u32, Option<u32>), WasmError> {
        let flags = self.read_u8()?;
        let min = self.read_leb_u32()?;
        let max = match flags {
            0x00 => None,
            0x01 => Some(self.read_leb_u32()?),
            other => {
                return Err(WasmError::InvalidModule(format!(
                    "unsupported limits flag 0x{other:02x}"
                )));
            }
        };
        if let Some(m) = max
            && m < min
        {
            return Err(WasmError::InvalidModule(
                "limits max must be >= min".to_owned(),
            ));
        }
        Ok((min, max))
    }
}

/// Maps a WebAssembly `(module, name)` import pair to a typed [`WitCapability`].
pub fn map_import_to_capability(module: &str, name: &str) -> Result<WitCapability, WasmError> {
    match (module, name) {
        ("sharbh:core/blob-store@1.0.0", "get-blob") => Ok(WitCapability::BlobRead),
        ("sharbh:core/blob-store@1.0.0", "put-blob") => Ok(WitCapability::BlobWrite),
        ("sharbh:core/tool-host@1.0.0", tool) => Ok(WitCapability::ToolInvoke {
            tool_name: tool.to_owned(),
        }),
        ("sharbh:core/event-stream@1.0.0", "emit-event") => Ok(WitCapability::EventEmit),
        ("sharbh:core/cas-store@2.0.0", "open-handle" | "read-chunk" | "digest" | "byte-len") => {
            Ok(WitCapability::BlobRead)
        }
        ("sharbh:core/cas-store@2.0.0", "create-handle") => Ok(WitCapability::BlobWrite),
        ("sharbh:core/tool-host@2.0.0", tool) => Ok(WitCapability::ToolInvoke {
            tool_name: tool.to_owned(),
        }),
        ("sharbh:core/event-stream@2.0.0", "emit-event") => Ok(WitCapability::EventEmit),
        ("sharbh:core/outliner-host@2.0.0", "get-page" | "run-query" | "propose-patch") => {
            Ok(WitCapability::Custom(
                WitInterfaceId::parse("sharbh:core/outliner-host@2.0.0")
                    .map_err(|e| WasmError::InvalidModule(e.to_string()))?,
            ))
        }
        ("wasi:clocks/monotonic-clock@0.3.0", "now") => Ok(WitCapability::ClockRead),
        (mod_name, _) => {
            if let Ok(id) = WitInterfaceId::parse(mod_name) {
                Ok(WitCapability::Custom(id))
            } else {
                Err(WasmError::UndeclaredCapability(format!(
                    "unrecognized import '{module}::{name}'"
                )))
            }
        }
    }
}

fn is_native_or_precompiled_header(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ") {
        return true;
    }
    if bytes.len() >= 4 {
        let hdr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            hdr,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
        ) {
            return true;
        }
    }
    false
}

impl ParsedWasmModule {
    /// Parses a binary `.wasm` module and checks basic structural validity.
    pub fn parse(bytes: &[u8]) -> Result<Self, WasmError> {
        if is_native_or_precompiled_header(bytes) {
            return Err(WasmError::InvalidModule(
                "precompiled native or .cwasm binary rejected; only portable WebAssembly v1 modules are permitted".to_owned(),
            ));
        }
        if bytes.len() < WASM_MAGIC.len() || bytes[..8] != WASM_MAGIC {
            return Err(WasmError::InvalidModule(
                "missing WebAssembly v1 magic header".to_owned(),
            ));
        }

        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "wasm module exceeds {MAX_WASM_MODULE_BYTES} byte limit"
            )));
        }

        let mut reader = Reader::new(&bytes[8..]);
        let mut seen_sections = BTreeSet::new();
        let mut last_section_rank = 0u8;
        let mut types = Vec::new();
        let mut imports = Vec::new();
        let mut func_type_indices = Vec::new();
        let mut exports = BTreeMap::new();
        let mut bodies = Vec::new();
        let mut has_memory = false;
        let mut initial_memory_pages = 0u32;
        let mut max_memory_pages = None;
        let mut table_elements = 0u32;

        while reader.remaining() > 0 {
            let section_id = reader.read_u8()?;
            if section_id != 0 {
                if !seen_sections.insert(section_id) {
                    return Err(WasmError::InvalidModule(format!(
                        "duplicate wasm section id {section_id}"
                    )));
                }
                let rank = match section_id {
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    4 => 4,
                    5 => 5,
                    6 => 6,
                    7 => 7,
                    8 => 8,
                    9 => 9,
                    12 => 10,
                    10 => 11,
                    11 => 12,
                    _ => 0,
                };
                if rank != 0 {
                    if rank < last_section_rank {
                        return Err(WasmError::InvalidModule(format!(
                            "out-of-order wasm section id {section_id}"
                        )));
                    }
                    last_section_rank = rank;
                }
            }
            let section_len = reader.read_leb_u32()? as usize;
            let section_bytes = reader.read_bytes(section_len)?;
            let mut sr = Reader::new(section_bytes);

            match section_id {
                0 => {
                    // Custom section (ignored).
                }
                1 => {
                    // Type section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_TYPES {
                        return Err(WasmError::InvalidModule(format!(
                            "type count {count} exceeds {MAX_WASM_TYPES}"
                        )));
                    }
                    for _ in 0..count {
                        let tag = sr.read_u8()?;
                        if tag != 0x60 {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported type form 0x{tag:02x}"
                            )));
                        }
                        let param_count = sr.read_leb_u32()? as usize;
                        if param_count > MAX_WASM_PARAMS {
                            return Err(WasmError::InvalidModule(format!(
                                "param count {param_count} exceeds {MAX_WASM_PARAMS}"
                            )));
                        }
                        let param_bytes = sr.read_bytes(param_count)?;
                        if param_bytes.iter().any(|&b| !matches!(b, 0x7c..=0x7f)) {
                            return Err(WasmError::InvalidModule(
                                "invalid wasm param value type".to_owned(),
                            ));
                        }
                        let result_count = sr.read_leb_u32()? as usize;
                        if result_count > MAX_WASM_RESULTS {
                            return Err(WasmError::InvalidModule(format!(
                                "result count {result_count} exceeds {MAX_WASM_RESULTS}"
                            )));
                        }
                        let result_bytes = sr.read_bytes(result_count)?;
                        if result_bytes.iter().any(|&b| !matches!(b, 0x7c..=0x7f)) {
                            return Err(WasmError::InvalidModule(
                                "invalid wasm result value type".to_owned(),
                            ));
                        }
                        types.push(FuncType {
                            param_count,
                            result_count,
                        });
                    }
                }
                2 => {
                    // Import section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_IMPORTS {
                        return Err(WasmError::InvalidModule(format!(
                            "import count {count} exceeds {MAX_WASM_IMPORTS}"
                        )));
                    }
                    for _ in 0..count {
                        let module = sr.read_string()?;
                        let name = sr.read_string()?;
                        let desc = sr.read_u8()?;
                        if desc != 0x00 {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported non-function import desc 0x{desc:02x}"
                            )));
                        }
                        let type_idx = sr.read_leb_u32()?;
                        let capability = map_import_to_capability(&module, &name)?;
                        imports.push(WasmImport {
                            module,
                            name,
                            type_idx,
                            capability,
                        });
                    }
                }
                3 => {
                    // Function section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_FUNCS {
                        return Err(WasmError::InvalidModule(format!(
                            "function count {count} exceeds {MAX_WASM_FUNCS}"
                        )));
                    }
                    for _ in 0..count {
                        func_type_indices.push(sr.read_leb_u32()?);
                    }
                }
                4 => {
                    // Table section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_TABLES {
                        return Err(WasmError::InvalidModule(format!(
                            "table count {count} exceeds {MAX_WASM_TABLES}"
                        )));
                    }
                    for _ in 0..count {
                        let elem_type = sr.read_u8()?;
                        if !matches!(elem_type, 0x70 | 0x6f) {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported table elem_type 0x{elem_type:02x}"
                            )));
                        }
                        let (min, _max) = sr.read_limits()?;
                        table_elements = table_elements.saturating_add(min);
                    }
                }
                5 => {
                    // Memory section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > 1 {
                        return Err(WasmError::InvalidModule(
                            "multiple memories are not supported".to_owned(),
                        ));
                    }
                    if count == 1 {
                        let (min, max) = sr.read_limits()?;
                        if min > MAX_WASM_MEMORY_PAGES
                            || max.is_some_and(|m| m > MAX_WASM_MEMORY_PAGES)
                        {
                            return Err(WasmError::MemoryLimitExceeded);
                        }
                        has_memory = true;
                        initial_memory_pages = min;
                        max_memory_pages = max;
                    }
                }
                7 => {
                    // Export section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_EXPORTS {
                        return Err(WasmError::InvalidModule(format!(
                            "export count {count} exceeds {MAX_WASM_EXPORTS}"
                        )));
                    }
                    let mut seen_export_names = BTreeSet::new();
                    for _ in 0..count {
                        let name = sr.read_string()?;
                        let desc = sr.read_u8()?;
                        if desc > 0x03 {
                            return Err(WasmError::InvalidModule(format!(
                                "invalid export descriptor 0x{desc:02x}"
                            )));
                        }
                        let index = sr.read_leb_u32()?;
                        if !seen_export_names.insert(name.clone()) {
                            return Err(WasmError::InvalidModule(format!(
                                "duplicate export name '{name}'"
                            )));
                        }
                        if desc == 0x00 {
                            exports.insert(name, index);
                        }
                    }
                }
                10 => {
                    // Code section.
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_FUNCS {
                        return Err(WasmError::InvalidModule(format!(
                            "code body count {count} exceeds {MAX_WASM_FUNCS}"
                        )));
                    }
                    for _ in 0..count {
                        let body_len = sr.read_leb_u32()? as usize;
                        let body_bytes = sr.read_bytes(body_len)?;
                        let mut br = Reader::new(body_bytes);
                        let local_groups = br.read_leb_u32()? as usize;
                        if local_groups > MAX_WASM_LOCALS {
                            return Err(WasmError::InvalidModule(format!(
                                "local group count {local_groups} exceeds {MAX_WASM_LOCALS}"
                            )));
                        }
                        let mut local_count = 0usize;
                        for _ in 0..local_groups {
                            let n = br.read_leb_u32()? as usize;
                            let valtype = br.read_u8()?;
                            if !matches!(valtype, 0x7c..=0x7f) {
                                return Err(WasmError::InvalidModule(format!(
                                    "invalid wasm local value type 0x{valtype:02x}"
                                )));
                            }
                            local_count = local_count.checked_add(n).ok_or_else(|| {
                                WasmError::InvalidModule("local count overflow".to_owned())
                            })?;
                            if local_count > MAX_WASM_LOCALS {
                                return Err(WasmError::InvalidModule(format!(
                                    "local count {local_count} exceeds {MAX_WASM_LOCALS}"
                                )));
                            }
                        }
                        let code = br.read_bytes(br.remaining())?.to_vec();
                        bodies.push(FuncBody { local_count, code });
                    }
                }
                _ => {
                    // Skip unsupported non-essential sections cleanly (data/global/start etc.).
                }
            }
            if matches!(section_id, 1 | 2 | 3 | 4 | 5 | 7 | 10) && sr.remaining() != 0 {
                return Err(WasmError::InvalidModule(format!(
                    "trailing bytes in wasm section id {section_id}"
                )));
            }
        }

        if func_type_indices.len() != bodies.len() {
            return Err(WasmError::InvalidModule(
                "function section count does not match code section count".to_owned(),
            ));
        }

        for imp in &imports {
            if (imp.type_idx as usize) >= types.len() {
                return Err(WasmError::InvalidModule(
                    "import type index out of bounds".to_owned(),
                ));
            }
        }
        for (&type_idx, body) in func_type_indices.iter().zip(&bodies) {
            let ftype = types.get(type_idx as usize).ok_or_else(|| {
                WasmError::InvalidModule("function type index out of bounds".to_owned())
            })?;
            let total_locals = ftype
                .param_count
                .checked_add(body.local_count)
                .ok_or_else(|| WasmError::InvalidModule("total locals overflow".to_owned()))?;
            if total_locals > MAX_WASM_LOCALS {
                return Err(WasmError::InvalidModule(format!(
                    "function total locals {total_locals} exceeds {MAX_WASM_LOCALS}"
                )));
            }
        }
        let total_funcs = imports.len().saturating_add(func_type_indices.len());
        for (name, &func_idx) in &exports {
            if (func_idx as usize) >= total_funcs {
                return Err(WasmError::InvalidModule(format!(
                    "export '{name}' references out-of-bounds function index {func_idx}"
                )));
            }
        }

        Ok(Self {
            types,
            imports,
            func_type_indices,
            exports,
            bodies,
            has_memory,
            initial_memory_pages,
            max_memory_pages,
            table_elements,
        })
    }

    /// Returns all host imports declared by this module.
    pub fn imports(&self) -> &[WasmImport] {
        &self.imports
    }

    /// Validates imports, initial linear memory, and table bounds BEFORE instantiation.
    pub fn validate_against(
        &self,
        caps: &WitCapabilitySet,
        limits: &ExtensionLimits,
    ) -> Result<(), WasmError> {
        let required: Vec<WitCapability> =
            self.imports.iter().map(|i| i.capability.clone()).collect();
        caps.validate_required_imports(&required)
            .map_err(|e| WasmError::UndeclaredCapability(e.to_string()))?;

        let initial_bytes = u64::from(self.initial_memory_pages).saturating_mul(WASM_PAGE_BYTES);
        if initial_bytes > limits.max_linear_memory_bytes {
            return Err(WasmError::MemoryLimitExceeded);
        }
        if self.table_elements > limits.max_table_elements {
            return Err(WasmError::MemoryLimitExceeded);
        }
        Ok(())
    }

    /// Executes an exported function under strict fuel, wall-timeout, and linear-memory caps.
    pub fn execute_export(
        &self,
        export_name: &str,
        args: &[i32],
        limits: &ExtensionLimits,
        host: &mut dyn WasmHostDispatcher,
    ) -> Result<WasmExecResult, WasmError> {
        limits
            .validate()
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        if self.table_elements > limits.max_table_elements {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let func_idx = *self
            .exports
            .get(export_name)
            .ok_or_else(|| WasmError::GuestTrap(format!("export '{export_name}' not found")))?;
        let ftype = self.func_type(func_idx)?;
        if args.len() != ftype.param_count {
            return Err(WasmError::GuestTrap(format!(
                "argument count mismatch for export '{export_name}': expected {}, got {}",
                ftype.param_count,
                args.len()
            )));
        }

        let initial_bytes = u64::from(self.initial_memory_pages).saturating_mul(WASM_PAGE_BYTES);
        if initial_bytes > limits.max_linear_memory_bytes {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let alloc_bytes =
            usize::try_from(initial_bytes).map_err(|_| WasmError::MemoryLimitExceeded)?;
        let mut memory = vec![0u8; alloc_bytes];
        let mut fuel_remaining = limits.fuel_budget;
        let deadline = Instant::now() + limits.wall_timeout();
        let mut stack = args.to_vec();

        self.exec_func(
            func_idx,
            &mut stack,
            &mut memory,
            &mut fuel_remaining,
            deadline,
            limits,
            host,
            0,
        )?;

        let memory_pages = u32::try_from(memory.len() as u64 / WASM_PAGE_BYTES).unwrap_or(0);
        Ok(WasmExecResult {
            values: stack,
            fuel_used: limits.fuel_budget.saturating_sub(fuel_remaining),
            memory_pages,
        })
    }

    fn func_type(&self, func_idx: u32) -> Result<&FuncType, WasmError> {
        let import_count = self.imports.len() as u32;
        let type_idx = if func_idx < import_count {
            self.imports
                .get(func_idx as usize)
                .ok_or_else(|| WasmError::InvalidModule("import index out of bounds".to_owned()))?
                .type_idx
        } else {
            *self
                .func_type_indices
                .get((func_idx - import_count) as usize)
                .ok_or_else(|| {
                    WasmError::InvalidModule("function index out of bounds".to_owned())
                })?
        };
        self.types
            .get(type_idx as usize)
            .ok_or_else(|| WasmError::InvalidModule("type index out of bounds".to_owned()))
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_func(
        &self,
        func_idx: u32,
        stack: &mut Vec<i32>,
        memory: &mut Vec<u8>,
        fuel: &mut u64,
        deadline: Instant,
        limits: &ExtensionLimits,
        host: &mut dyn WasmHostDispatcher,
        depth: usize,
    ) -> Result<(), WasmError> {
        if depth >= MAX_WASM_CALL_DEPTH {
            return Err(WasmError::GuestTrap("call stack overflow".to_owned()));
        }
        let ftype = self.func_type(func_idx)?;
        let import_count = self.imports.len() as u32;
        if func_idx < import_count {
            let import = self
                .imports
                .get(func_idx as usize)
                .ok_or_else(|| WasmError::InvalidModule("import out of bounds".to_owned()))?;
            if stack.len() < ftype.param_count {
                return Err(WasmError::GuestTrap("operand stack underflow".to_owned()));
            }
            let start = stack.len() - ftype.param_count;
            let call_args: Vec<i32> = stack.drain(start..).collect();
            if let Some(res) = host.call_import(import, &call_args, memory)?
                && ftype.result_count > 0
            {
                stack.push(res);
            }
            return Ok(());
        }

        let body_idx = (func_idx - import_count) as usize;
        let body = self
            .bodies
            .get(body_idx)
            .ok_or_else(|| WasmError::InvalidModule("body out of bounds".to_owned()))?;

        if stack.len() < ftype.param_count {
            return Err(WasmError::GuestTrap("operand stack underflow".to_owned()));
        }
        let param_start = stack.len() - ftype.param_count;
        let mut locals: Vec<i32> = stack.drain(param_start..).collect();
        let total_locals = ftype
            .param_count
            .checked_add(body.local_count)
            .ok_or_else(|| WasmError::InvalidModule("local count overflow".to_owned()))?;
        if total_locals > MAX_WASM_LOCALS {
            return Err(WasmError::InvalidModule(format!(
                "function total locals {total_locals} exceeds {MAX_WASM_LOCALS}"
            )));
        }
        locals.resize(total_locals, 0);

        let code = &body.code;
        let mut pc = 0usize;
        let mut blocks: Vec<(u8, usize, Option<usize>)> = Vec::new(); // (kind: 0x02 block / 0x03 loop / 0x04 if, start_pc, end_pc)

        while pc < code.len() {
            if *fuel == 0 {
                return Err(WasmError::FuelExhausted);
            }
            *fuel -= 1;
            if Instant::now() > deadline {
                return Err(WasmError::Timeout);
            }
            if stack.len() > MAX_WASM_VALUE_STACK {
                return Err(WasmError::GuestTrap("operand stack overflow".to_owned()));
            }

            let op = code[pc];
            pc += 1;
            match op {
                0x00 => return Err(WasmError::GuestTrap("unreachable".to_owned())),
                0x01 => {} // nop
                0x02 => {
                    // block bt
                    let _bt = *code
                        .get(pc)
                        .ok_or_else(|| WasmError::InvalidModule("truncated block".to_owned()))?;
                    pc += 1;
                    let end_pc = find_matching_end(code, pc)?;
                    if blocks.len() >= MAX_WASM_BLOCK_DEPTH {
                        return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                    }
                    blocks.push((0x02, pc, Some(end_pc)));
                }
                0x03 => {
                    // loop bt
                    let _bt = *code
                        .get(pc)
                        .ok_or_else(|| WasmError::InvalidModule("truncated loop".to_owned()))?;
                    pc += 1;
                    let end_pc = find_matching_end(code, pc)?;
                    if blocks.len() >= MAX_WASM_BLOCK_DEPTH {
                        return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                    }
                    blocks.push((0x03, pc, Some(end_pc)));
                }
                0x04 => {
                    // if bt
                    let _bt = *code
                        .get(pc)
                        .ok_or_else(|| WasmError::InvalidModule("truncated if".to_owned()))?;
                    pc += 1;
                    let cond = pop_i32(stack)?;
                    let (else_pc, end_pc) = find_if_targets(code, pc)?;
                    if blocks.len() >= MAX_WASM_BLOCK_DEPTH {
                        return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                    }
                    blocks.push((0x04, pc, Some(end_pc)));
                    if cond == 0 {
                        if let Some(ep) = else_pc {
                            pc = ep;
                        } else {
                            let _ = blocks.pop();
                            pc = end_pc;
                        }
                    }
                }
                0x05 => {
                    // else -> jump to matching end (valid only inside an `if` block)
                    if let Some((0x04, _, Some(end_pc))) = blocks.pop() {
                        pc = end_pc;
                    } else {
                        return Err(WasmError::InvalidModule("unmatched else".to_owned()));
                    }
                }
                0x0b => {
                    // end
                    if blocks.pop().is_none() {
                        return Ok(());
                    }
                }
                0x0c | 0x0d => {
                    // br / br_if
                    let mut r = Reader::new(&code[pc..]);
                    let rel_depth = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let take = if op == 0x0d {
                        pop_i32(stack)? != 0
                    } else {
                        true
                    };
                    if take {
                        if rel_depth >= blocks.len() {
                            return Ok(());
                        }
                        let target_idx = blocks.len() - 1 - rel_depth;
                        let (kind, start_pc, end_pc) = blocks[target_idx];
                        if kind == 0x03 {
                            blocks.truncate(target_idx + 1);
                            pc = start_pc;
                        } else {
                            blocks.truncate(target_idx);
                            pc = end_pc.ok_or_else(|| {
                                WasmError::InvalidModule("missing block end".to_owned())
                            })?;
                        }
                    }
                }
                0x0f => return Ok(()), // return
                0x10 => {
                    // call idx
                    let mut r = Reader::new(&code[pc..]);
                    let target = r.read_leb_u32()?;
                    pc += r.pos;
                    self.exec_func(
                        target,
                        stack,
                        memory,
                        fuel,
                        deadline,
                        limits,
                        host,
                        depth + 1,
                    )?;
                }
                0x1a => {
                    let _ = pop_i32(stack)?;
                }
                0x20 => {
                    // local.get
                    let mut r = Reader::new(&code[pc..]);
                    let idx = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let val = *locals.get(idx).ok_or_else(|| {
                        WasmError::InvalidModule("local out of bounds".to_owned())
                    })?;
                    stack.push(val);
                }
                0x21 => {
                    // local.set
                    let mut r = Reader::new(&code[pc..]);
                    let idx = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let val = pop_i32(stack)?;
                    let slot = locals.get_mut(idx).ok_or_else(|| {
                        WasmError::InvalidModule("local out of bounds".to_owned())
                    })?;
                    *slot = val;
                }
                0x22 => {
                    // local.tee
                    let mut r = Reader::new(&code[pc..]);
                    let idx = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let val = *stack
                        .last()
                        .ok_or_else(|| WasmError::GuestTrap("stack underflow".to_owned()))?;
                    let slot = locals.get_mut(idx).ok_or_else(|| {
                        WasmError::InvalidModule("local out of bounds".to_owned())
                    })?;
                    *slot = val;
                }
                0x28 => {
                    // i32.load align offset
                    if !self.has_memory {
                        return Err(WasmError::InvalidModule(
                            "memory load without declared memory".to_owned(),
                        ));
                    }
                    let mut r = Reader::new(&code[pc..]);
                    let _align = r.read_leb_u32()?;
                    let offset = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let addr = pop_i32(stack)? as u32 as usize;
                    let start = addr.checked_add(offset).ok_or_else(|| {
                        WasmError::GuestTrap("memory address overflow".to_owned())
                    })?;
                    let end = start.checked_add(4).ok_or_else(|| {
                        WasmError::GuestTrap("memory address overflow".to_owned())
                    })?;
                    let slice = memory.get(start..end).ok_or_else(|| {
                        WasmError::GuestTrap("out-of-bounds memory read".to_owned())
                    })?;
                    let val = i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                    stack.push(val);
                }
                0x36 => {
                    // i32.store align offset
                    if !self.has_memory {
                        return Err(WasmError::InvalidModule(
                            "memory store without declared memory".to_owned(),
                        ));
                    }
                    let mut r = Reader::new(&code[pc..]);
                    let _align = r.read_leb_u32()?;
                    let offset = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let val = pop_i32(stack)?;
                    let addr = pop_i32(stack)? as u32 as usize;
                    let start = addr.checked_add(offset).ok_or_else(|| {
                        WasmError::GuestTrap("memory address overflow".to_owned())
                    })?;
                    let end = start.checked_add(4).ok_or_else(|| {
                        WasmError::GuestTrap("memory address overflow".to_owned())
                    })?;
                    let slice = memory.get_mut(start..end).ok_or_else(|| {
                        WasmError::GuestTrap("out-of-bounds memory write".to_owned())
                    })?;
                    slice.copy_from_slice(&val.to_le_bytes());
                }
                0x3f => {
                    // memory.size
                    if !self.has_memory {
                        return Err(WasmError::InvalidModule(
                            "memory.size without declared memory".to_owned(),
                        ));
                    }
                    let mem_idx = *code.get(pc).ok_or_else(|| {
                        WasmError::InvalidModule("truncated memory.size".to_owned())
                    })?;
                    pc += 1;
                    if mem_idx != 0x00 {
                        return Err(WasmError::InvalidModule(
                            "invalid non-zero memory index".to_owned(),
                        ));
                    }
                    let pages = i32::try_from(memory.len() as u64 / WASM_PAGE_BYTES).unwrap_or(0);
                    stack.push(pages);
                }
                0x40 => {
                    // memory.grow
                    if !self.has_memory {
                        return Err(WasmError::InvalidModule(
                            "memory.grow without declared memory".to_owned(),
                        ));
                    }
                    let mem_idx = *code.get(pc).ok_or_else(|| {
                        WasmError::InvalidModule("truncated memory.grow".to_owned())
                    })?;
                    pc += 1;
                    if mem_idx != 0x00 {
                        return Err(WasmError::InvalidModule(
                            "invalid non-zero memory index".to_owned(),
                        ));
                    }
                    let delta = pop_i32(stack)?;
                    if delta < 0 {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    let current_pages = memory.len() as u64 / WASM_PAGE_BYTES;
                    let next_pages = current_pages.saturating_add(delta as u64);
                    if next_pages > u64::from(MAX_WASM_MEMORY_PAGES) {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    if let Some(max_p) = self.max_memory_pages
                        && next_pages > u64::from(max_p)
                    {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    let next_bytes = next_pages.saturating_mul(WASM_PAGE_BYTES);
                    if next_bytes > limits.max_linear_memory_bytes {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    let resize_to =
                        usize::try_from(next_bytes).map_err(|_| WasmError::MemoryLimitExceeded)?;
                    memory.resize(resize_to, 0);
                    stack.push(i32::try_from(current_pages).unwrap_or(-1));
                }
                0x41 => {
                    // i32.const
                    let mut r = Reader::new(&code[pc..]);
                    let val = r.read_leb_i32()?;
                    pc += r.pos;
                    stack.push(val);
                }
                0x45 => {
                    let a = pop_i32(stack)?;
                    stack.push(i32::from(a == 0));
                }
                0x46 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i32::from(a == b));
                }
                0x49 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i32::from((a as u32) < (b as u32)));
                }
                0x4f => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i32::from((a as u32) >= (b as u32)));
                }
                0x6a => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(a.wrapping_add(b));
                }
                0x6b => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(a.wrapping_sub(b));
                }
                0x6c => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(a.wrapping_mul(b));
                }
                other => {
                    return Err(WasmError::InvalidModule(format!(
                        "unsupported wasm opcode 0x{other:02x}"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn pop_i32(stack: &mut Vec<i32>) -> Result<i32, WasmError> {
    stack
        .pop()
        .ok_or_else(|| WasmError::GuestTrap("operand stack underflow".to_owned()))
}

fn skip_immediates(code: &[u8], op: u8, pc: &mut usize) -> Result<(), WasmError> {
    match op {
        0x02 | 0x03 | 0x04 | 0x3f | 0x40 => {
            if *pc >= code.len() {
                return Err(WasmError::InvalidModule("truncated immediate".to_owned()));
            }
            *pc += 1;
        }
        0x0c | 0x0d | 0x10 | 0x20 | 0x21 | 0x22 => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_u32()?;
            *pc += r.pos;
        }
        0x41 => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_i32()?;
            *pc += r.pos;
        }
        0x28 | 0x36 => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_u32()?;
            let _ = r.read_leb_u32()?;
            *pc += r.pos;
        }
        _ => {}
    }
    Ok(())
}

fn find_matching_end(code: &[u8], start_pc: usize) -> Result<usize, WasmError> {
    let mut pc = start_pc;
    let mut depth = 1usize;
    while pc < code.len() {
        let op = code[pc];
        pc += 1;
        match op {
            0x02..=0x04 => {
                depth += 1;
                if depth > MAX_WASM_BLOCK_DEPTH + 1 {
                    return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                }
                skip_immediates(code, op, &mut pc)?;
            }
            0x0b => {
                depth -= 1;
                if depth == 0 {
                    return Ok(pc);
                }
            }
            _ => skip_immediates(code, op, &mut pc)?,
        }
    }
    Err(WasmError::InvalidModule(
        "unterminated block/loop".to_owned(),
    ))
}

fn find_if_targets(code: &[u8], start_pc: usize) -> Result<(Option<usize>, usize), WasmError> {
    let mut pc = start_pc;
    let mut depth = 1usize;
    let mut else_pc = None;
    while pc < code.len() {
        let op = code[pc];
        pc += 1;
        match op {
            0x02..=0x04 => {
                depth += 1;
                if depth > MAX_WASM_BLOCK_DEPTH + 1 {
                    return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                }
                skip_immediates(code, op, &mut pc)?;
            }
            0x05 if depth == 1 => {
                if else_pc.is_some() {
                    return Err(WasmError::InvalidModule(
                        "duplicate else in if block".to_owned(),
                    ));
                }
                else_pc = Some(pc);
            }
            0x0b => {
                depth -= 1;
                if depth == 0 {
                    return Ok((else_pc, pc));
                }
            }
            _ => skip_immediates(code, op, &mut pc)?,
        }
    }
    Err(WasmError::InvalidModule("unterminated if block".to_owned()))
}

/// Deterministic WebAssembly binary builders for unit tests, integration tests, and `--self-test`.
pub mod asm_fixture {
    use super::WASM_MAGIC;

    fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_leb_u32(out, payload.len() as u32);
        out.extend_from_slice(payload);
    }

    fn push_name(out: &mut Vec<u8>, name: &str) {
        push_leb_u32(out, name.len() as u32);
        out.extend_from_slice(name.as_bytes());
    }

    /// Builds a valid `.wasm` module exporting `add(i32, i32) -> i32`.
    pub fn add_module() -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        // Type: (i32, i32) -> i32
        push_section(&mut out, 1, &[1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
        // Function: 1 func of type 0
        push_section(&mut out, 3, &[1, 0]);
        // Memory: min 1 page
        push_section(&mut out, 5, &[1, 0x00, 1]);
        // Export: "add" -> func 0
        let mut exp = vec![1];
        push_name(&mut exp, "add");
        exp.extend_from_slice(&[0x00, 0]);
        push_section(&mut out, 7, &exp);
        // Code: local.get 0; local.get 1; i32.add; end
        let body = [0, 0x20, 0, 0x20, 1, 0x6a, 0x0b];
        let mut code = vec![1];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut out, 10, &code);
        out
    }

    /// Builds a valid `.wasm` module exporting `spin()` containing an infinite loop.
    pub fn infinite_loop_module() -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        push_section(&mut out, 1, &[1, 0x60, 0, 0]);
        push_section(&mut out, 3, &[1, 0]);
        let mut exp = vec![1];
        push_name(&mut exp, "spin");
        exp.extend_from_slice(&[0x00, 0]);
        push_section(&mut out, 7, &exp);
        // loop void; br 0; end; end
        let body = [0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x0b];
        let mut code = vec![1];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut out, 10, &code);
        out
    }

    /// Builds a valid `.wasm` module whose `grow(pages)` attempts `memory.grow`.
    pub fn memory_grow_module(initial_pages: u32) -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        push_section(&mut out, 1, &[1, 0x60, 1, 0x7f, 1, 0x7f]);
        push_section(&mut out, 3, &[1, 0]);
        let mut mem = vec![1, 0x00];
        push_leb_u32(&mut mem, initial_pages);
        push_section(&mut out, 5, &mem);
        let mut exp = vec![1];
        push_name(&mut exp, "grow");
        exp.extend_from_slice(&[0x00, 0]);
        push_section(&mut out, 7, &exp);
        let body = [0, 0x20, 0, 0x40, 0x00, 0x0b];
        let mut code = vec![1];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut out, 10, &code);
        out
    }

    /// Builds a valid `.wasm` module importing `sharbh:core/blob-store@1.0.0::put-blob`.
    pub fn import_blob_write_module() -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        push_section(&mut out, 1, &[1, 0x60, 0, 0]);
        let mut imp = vec![1];
        push_name(&mut imp, "sharbh:core/blob-store@1.0.0");
        push_name(&mut imp, "put-blob");
        imp.extend_from_slice(&[0x00, 0]);
        push_section(&mut out, 2, &imp);
        push_section(&mut out, 3, &[1, 0]);
        let mut exp = vec![1];
        push_name(&mut exp, "run");
        exp.extend_from_slice(&[0x00, 1]);
        push_section(&mut out, 7, &exp);
        let body = [0, 0x10, 0, 0x0b];
        let mut code = vec![1];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut out, 10, &code);
        out
    }

    /// Builds a valid `.wasm` module declaring an oversized table.
    pub fn oversized_table_module(elements: u32) -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        push_section(&mut out, 1, &[1, 0x60, 0, 0]);
        push_section(&mut out, 3, &[1, 0]);
        let mut tbl = vec![1, 0x70, 0x00];
        push_leb_u32(&mut tbl, elements);
        push_section(&mut out, 4, &tbl);
        let mut exp = vec![1];
        push_name(&mut exp, "noop");
        exp.extend_from_slice(&[0x00, 0]);
        push_section(&mut out, 7, &exp);
        let body = [0, 0x0b];
        let mut code = vec![1];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut out, 10, &code);
        out
    }
}

/// Mediated patch proposal emitted by a `WASI 0.3` `outliner-extension` plugin (`FF-236`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlinerPatchProposal {
    pub rel_path: String,
    pub expected_blake3: [u8; 32],
    pub actual_blake3: [u8; 32],
    pub patch_bytes: Vec<u8>,
    pub policy_verdict: srx_wit::WitPolicyGateVerdict,
}

/// Validates an `outliner-extension` patch proposal before any host write occurs (`FF-236`).
///
/// Fails closed unless `policy_verdict` is `Permit`, `rel_path` passes
/// `srx_policy::is_safe_vault_rel_path`, `expected_blake3` matches `actual_blake3`, and
/// `LinearSecretMatcher` reports zero secrets inside `patch_bytes`.
pub fn mediate_outliner_plugin_patch(proposal: &OutlinerPatchProposal) -> Result<(), WasmError> {
    if proposal.policy_verdict != srx_wit::WitPolicyGateVerdict::Permit {
        return Err(WasmError::UndeclaredCapability(format!(
            "outliner plugin patch denied by policy-gate: {:?}",
            proposal.policy_verdict
        )));
    }
    if !srx_policy::is_safe_vault_rel_path(&proposal.rel_path) {
        return Err(WasmError::InvalidModule(format!(
            "unsafe outliner plugin target path '{}'",
            proposal.rel_path
        )));
    }
    if proposal.expected_blake3 != proposal.actual_blake3 {
        return Err(WasmError::InvalidModule(
            "outliner plugin patch CAS conflict: expected_blake3 mismatch".to_owned(),
        ));
    }
    use srx_policy::SecretMatcher;
    if matches!(
        srx_policy::LinearSecretMatcher::default().scan(&proposal.patch_bytes),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err(WasmError::InvalidModule(
            "outliner plugin patch blocked: secret detected".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_native_and_precompiled_binary_headers() {
        let headers: &[&[u8]] = &[
            b"\x7fELF\x02\x01\x01\x00extra",
            &[0xFE, 0xED, 0xFA, 0xCE, 0, 0, 0, 0],
            &[0xFE, 0xED, 0xFA, 0xCF, 0, 0, 0, 0],
            &[0xCE, 0xFA, 0xED, 0xFE, 0, 0, 0, 0],
            &[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0],
            &[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0],
            b"MZ\x90\x00\x03\x00\x00\x00",
        ];
        for hdr in headers {
            let err = ParsedWasmModule::parse(hdr);
            assert!(
                matches!(
                    err,
                    Err(WasmError::InvalidModule(ref msg))
                        if msg.contains("precompiled native or .cwasm binary rejected")
                ),
                "expected precompiled rejection for {hdr:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn maps_sharbh_core_v2_imports_to_capabilities() -> Result<(), WasmError> {
        for op in ["open-handle", "read-chunk", "digest", "byte-len"] {
            assert_eq!(
                map_import_to_capability("sharbh:core/cas-store@2.0.0", op)?,
                WitCapability::BlobRead
            );
        }
        assert_eq!(
            map_import_to_capability("sharbh:core/cas-store@2.0.0", "create-handle")?,
            WitCapability::BlobWrite
        );
        assert_eq!(
            map_import_to_capability("sharbh:core/tool-host@2.0.0", "read_file")?,
            WitCapability::ToolInvoke {
                tool_name: "read_file".to_owned(),
            }
        );
        assert_eq!(
            map_import_to_capability("sharbh:core/event-stream@2.0.0", "emit-event")?,
            WitCapability::EventEmit
        );
        assert!(matches!(
            map_import_to_capability("sharbh:core/policy-gate@2.0.0", "check-action")?,
            WitCapability::Custom(id) if id.as_str() == "sharbh:core/policy-gate@2.0.0"
        ));
        assert!(matches!(
            map_import_to_capability("sharbh:core/ui-slot-host@2.0.0", "patch-slot")?,
            WitCapability::Custom(id) if id.as_str() == "sharbh:core/ui-slot-host@2.0.0"
        ));
        for op in ["get-page", "run-query", "propose-patch"] {
            assert!(matches!(
                map_import_to_capability("sharbh:core/outliner-host@2.0.0", op)?,
                WitCapability::Custom(id) if id.as_str() == "sharbh:core/outliner-host@2.0.0"
            ));
        }
        Ok(())
    }

    #[test]
    fn mediate_outliner_plugin_patch_fails_closed_on_policy_path_cas_and_secret() {
        let base = OutlinerPatchProposal {
            rel_path: "pages/notes.md".to_owned(),
            expected_blake3: [3u8; 32],
            actual_blake3: [3u8; 32],
            patch_bytes: b"- Safe update\n".to_vec(),
            policy_verdict: srx_wit::WitPolicyGateVerdict::Permit,
        };
        assert!(mediate_outliner_plugin_patch(&base).is_ok());

        let mut denied = base.clone();
        denied.policy_verdict = srx_wit::WitPolicyGateVerdict::RequireApproval;
        assert!(matches!(
            mediate_outliner_plugin_patch(&denied),
            Err(WasmError::UndeclaredCapability(_))
        ));

        let mut bad_path = base.clone();
        bad_path.rel_path = "../escape.md".to_owned();
        assert!(mediate_outliner_plugin_patch(&bad_path).is_err());

        let mut stale_cas = base.clone();
        stale_cas.expected_blake3 = [4u8; 32];
        assert!(mediate_outliner_plugin_patch(&stale_cas).is_err());

        let mut secret = base;
        secret.patch_bytes = b"OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n".to_vec();
        assert!(mediate_outliner_plugin_patch(&secret).is_err());
    }

    #[test]
    fn rejects_undeclared_memory_ops_unmatched_else_duplicate_else_and_table_overflow() {
        // Oversized table rejected during execute_export too.
        let tbl_mod = ParsedWasmModule::parse(&asm_fixture::oversized_table_module(99_999));
        assert!(tbl_mod.is_ok());
        if let Ok(m) = tbl_mod {
            let limits = ExtensionLimits::default();
            let mut host = NullHostDispatcher;
            assert!(matches!(
                m.execute_export("noop", &[], &limits, &mut host),
                Err(WasmError::MemoryLimitExceeded)
            ));
        }

        // Duplicate export name across distinct export kinds rejected.
        let mut dup_exp = WASM_MAGIC.to_vec();
        dup_exp.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]); // type 0: () -> ()
        dup_exp.extend_from_slice(&[3, 2, 1, 0]); // func 0
        dup_exp.extend_from_slice(&[5, 3, 1, 0x00, 1]); // memory 0
        // exports: "x" func 0, "x" memory 0
        dup_exp.extend_from_slice(&[7, 9, 2, 1, b'x', 0x00, 0, 1, b'x', 0x02, 0]);
        dup_exp.extend_from_slice(&[10, 4, 1, 2, 0, 0x0b]);
        assert!(matches!(
            ParsedWasmModule::parse(&dup_exp),
            Err(WasmError::InvalidModule(_))
        ));

        // memory.grow without a declared memory section is rejected.
        let mut no_mem = WASM_MAGIC.to_vec();
        no_mem.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        no_mem.extend_from_slice(&[3, 2, 1, 0]);
        no_mem.extend_from_slice(&[7, 5, 1, 1, b'g', 0x00, 0]);
        // i32.const 1; memory.grow 0; end
        no_mem.extend_from_slice(&[10, 8, 1, 6, 0, 0x41, 1, 0x40, 0x00, 0x0b]);
        if let Ok(m) = ParsedWasmModule::parse(&no_mem) {
            let limits = ExtensionLimits::default();
            let mut host = NullHostDispatcher;
            assert!(matches!(
                m.execute_export("g", &[], &limits, &mut host),
                Err(WasmError::InvalidModule(_))
            ));
        }

        // Duplicate `else` in `if` block rejected.
        let dup_else = [0x01, 0x05, 0x01, 0x05, 0x01, 0x0b];
        assert!(matches!(
            find_if_targets(&dup_else, 0),
            Err(WasmError::InvalidModule(_))
        ));

        // `else` inside a `block` (not `if`) rejected.
        let mut bad_else = WASM_MAGIC.to_vec();
        bad_else.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        bad_else.extend_from_slice(&[3, 2, 1, 0]);
        bad_else.extend_from_slice(&[7, 5, 1, 1, b'b', 0x00, 0]);
        // block void; else; end; end
        bad_else.extend_from_slice(&[10, 8, 1, 6, 0, 0x02, 0x40, 0x05, 0x0b, 0x0b]);
        if let Ok(m) = ParsedWasmModule::parse(&bad_else) {
            let limits = ExtensionLimits::default();
            let mut host = NullHostDispatcher;
            assert!(matches!(
                m.execute_export("b", &[], &limits, &mut host),
                Err(WasmError::InvalidModule(_))
            ));
        }
    }
}
