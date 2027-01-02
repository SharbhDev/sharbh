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
/// Hard maximum global variables accepted in section 6.
const MAX_WASM_GLOBALS: usize = 64;
/// Hard maximum data segments accepted in section 11.
const MAX_WASM_DATA_SEGMENTS: usize = 64;
/// Hard maximum combined data segment bytes accepted in section 11 (`2 MiB`).
const MAX_WASM_DATA_BYTES: usize = 2 * 1024 * 1024;
/// Hard maximum custom sections (section 0) accepted per module (`SRX-ASSURE-07`).
pub const MAX_CUSTOM_SECTIONS: usize = 16;
/// Hard maximum combined custom section payload bytes per module (`SRX-ASSURE-07`).
pub const MAX_CUSTOM_BYTES: usize = 64 * 1024;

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
    memory_exported: bool,
    initial_memory_pages: u32,
    max_memory_pages: Option<u32>,
    table_elements: u32,
    globals: Vec<WasmGlobal>,
    data_segments: Vec<WasmDataSegment>,
}

#[derive(Debug, Clone, Copy)]
struct WasmGlobal {
    mutable: bool,
    init: i32,
}

#[derive(Debug, Clone)]
struct WasmDataSegment {
    offset: u32,
    bytes: Vec<u8>,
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
///
/// Implementors and callers must drop internal host or registry mutex locks before
/// calling `execute_export` or entering `call_import` to prevent re-entrant deadlocks.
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

    fn read_leb_i64(&mut self) -> Result<i64, WasmError> {
        let mut result: i64 = 0;
        let mut shift: u32 = 0;
        let mut byte: u8;
        loop {
            byte = self.read_u8()?;
            if shift == 63 {
                let rem = byte & 0x7f;
                let sign = (byte & 0x40) != 0;
                if (sign && rem != 0x7f) || (!sign && rem != 0x00) {
                    return Err(WasmError::InvalidModule("i64 LEB128 overflow".to_owned()));
                }
            }
            result |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                break;
            }
            if shift >= 70 {
                return Err(WasmError::InvalidModule("i64 LEB128 too long".to_owned()));
            }
        }
        if shift < 64 && (byte & 0x40) != 0 {
            result |= !0i64 << shift;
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
        ("sharbh:core/tool-host@2.0.0", "invoke-tool") => Ok(WitCapability::Custom(
            WitInterfaceId::parse("sharbh:core/tool-host@2.0.0")
                .map_err(|e| WasmError::InvalidModule(e.to_string()))?,
        )),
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

/// Validation summary emitted by [`WasmModuleValidator::validate_module`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmValidationSummary {
    pub type_count: usize,
    pub import_count: usize,
    pub func_count: usize,
    pub export_count: usize,
    pub custom_section_count: usize,
    pub custom_section_bytes: usize,
}

/// First-party Sharbh validation boundary wrapping external `Foundation` Wasm validators (`SRX-ASSURE-07`).
pub trait WasmModuleValidator {
    /// Validates a portable WebAssembly binary module and enforces Sharbh resource caps.
    fn validate_module(&self, bytes: &[u8]) -> Result<WasmValidationSummary, WasmError>;
}

/// `wasmparser`-backed implementation of [`WasmModuleValidator`] restricted to core WebAssembly 1.0.
pub struct WasmParserValidator;

impl WasmModuleValidator for WasmParserValidator {
    fn validate_module(&self, bytes: &[u8]) -> Result<WasmValidationSummary, WasmError> {
        use wasmparser::{Encoding, ExternalKind, Parser, Payload, Validator, WasmFeatures};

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

        let map_err = |e: wasmparser::BinaryReaderError| {
            WasmError::InvalidModule(format!("wasmparser validation failed: {e}"))
        };
        let mut validator = Validator::new_with_features(WasmFeatures::WASM1);
        let mut summary = WasmValidationSummary {
            type_count: 0,
            import_count: 0,
            func_count: 0,
            export_count: 0,
            custom_section_count: 0,
            custom_section_bytes: 0,
        };
        let mut data_bytes_total = 0usize;
        let mut has_memory = false;
        let mut seen_export_names = BTreeSet::new();

        for payload in Parser::new(0).parse_all(bytes) {
            match payload.map_err(map_err)? {
                Payload::Version {
                    num,
                    encoding,
                    range,
                } => {
                    if encoding != Encoding::Module {
                        return Err(WasmError::InvalidModule(
                            "only core WebAssembly v1 modules are permitted".to_owned(),
                        ));
                    }
                    validator.version(num, encoding, &range).map_err(map_err)?;
                }
                Payload::CustomSection(reader) => {
                    summary.custom_section_count =
                        summary.custom_section_count.checked_add(1).ok_or_else(|| {
                            WasmError::InvalidModule("custom section count overflow".to_owned())
                        })?;
                    if summary.custom_section_count > MAX_CUSTOM_SECTIONS {
                        return Err(WasmError::InvalidModule(format!(
                            "custom section count exceeds {MAX_CUSTOM_SECTIONS}"
                        )));
                    }
                    summary.custom_section_bytes = summary
                        .custom_section_bytes
                        .checked_add(reader.data().len())
                        .ok_or_else(|| {
                            WasmError::InvalidModule("custom section byte overflow".to_owned())
                        })?;
                    if summary.custom_section_bytes > MAX_CUSTOM_BYTES {
                        return Err(WasmError::InvalidModule(format!(
                            "custom section bytes exceed {MAX_CUSTOM_BYTES}"
                        )));
                    }
                }
                Payload::TypeSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_TYPES {
                        return Err(WasmError::InvalidModule(format!(
                            "type count {count} exceeds {MAX_WASM_TYPES}"
                        )));
                    }
                    summary.type_count = count;
                    validator.type_section(&reader).map_err(map_err)?;
                }
                Payload::ImportSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_IMPORTS {
                        return Err(WasmError::InvalidModule(format!(
                            "import count {count} exceeds {MAX_WASM_IMPORTS}"
                        )));
                    }
                    summary.import_count = count;
                    validator.import_section(&reader).map_err(map_err)?;
                }
                Payload::FunctionSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_FUNCS {
                        return Err(WasmError::InvalidModule(format!(
                            "function count {count} exceeds {MAX_WASM_FUNCS}"
                        )));
                    }
                    summary.func_count = count;
                    validator.function_section(&reader).map_err(map_err)?;
                }
                Payload::TableSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_TABLES {
                        return Err(WasmError::InvalidModule(format!(
                            "table count {count} exceeds {MAX_WASM_TABLES}"
                        )));
                    }
                    validator.table_section(&reader).map_err(map_err)?;
                }
                Payload::MemorySection(reader) => {
                    if reader.count() > 1 {
                        return Err(WasmError::InvalidModule(
                            "multiple memories are not supported".to_owned(),
                        ));
                    }
                    validator.memory_section(&reader).map_err(map_err)?;
                    for mem in reader.clone() {
                        let mem = mem.map_err(map_err)?;
                        let max_pages = u64::from(MAX_WASM_MEMORY_PAGES);
                        if mem.initial > max_pages || mem.maximum.is_some_and(|m| m > max_pages) {
                            return Err(WasmError::MemoryLimitExceeded);
                        }
                        has_memory = true;
                    }
                }
                Payload::GlobalSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_GLOBALS {
                        return Err(WasmError::InvalidModule(format!(
                            "global count {count} exceeds {MAX_WASM_GLOBALS}"
                        )));
                    }
                    validator.global_section(&reader).map_err(map_err)?;
                }
                Payload::ExportSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_EXPORTS {
                        return Err(WasmError::InvalidModule(format!(
                            "export count {count} exceeds {MAX_WASM_EXPORTS}"
                        )));
                    }
                    validator.export_section(&reader).map_err(map_err)?;
                    for export in reader.clone() {
                        let export = export.map_err(map_err)?;
                        if !seen_export_names.insert(export.name.to_owned()) {
                            return Err(WasmError::InvalidModule(format!(
                                "duplicate export name '{}'",
                                export.name
                            )));
                        }
                        let allowed = export.kind == ExternalKind::Func
                            || (export.kind == ExternalKind::Memory
                                && export.name == "memory"
                                && export.index == 0
                                && has_memory);
                        if !allowed {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported wasm export '{}' ({:?})",
                                export.name, export.kind
                            )));
                        }
                    }
                    summary.export_count = count;
                }
                Payload::StartSection { .. } => {
                    return Err(WasmError::InvalidModule(
                        "unsupported wasm section id 8 (start)".to_owned(),
                    ));
                }
                Payload::ElementSection(_) => {
                    return Err(WasmError::InvalidModule(
                        "unsupported wasm section id 9 (element)".to_owned(),
                    ));
                }
                Payload::DataCountSection { .. } => {
                    return Err(WasmError::InvalidModule(
                        "unsupported wasm section id 12 (data count)".to_owned(),
                    ));
                }
                Payload::TagSection(_) => {
                    return Err(WasmError::InvalidModule(
                        "unsupported wasm section id 13 (tag)".to_owned(),
                    ));
                }
                Payload::DataSection(reader) => {
                    let count = reader.count() as usize;
                    if count > MAX_WASM_DATA_SEGMENTS {
                        return Err(WasmError::InvalidModule(format!(
                            "data segment count {count} exceeds {MAX_WASM_DATA_SEGMENTS}"
                        )));
                    }
                    validator.data_section(&reader).map_err(map_err)?;
                    for seg in reader.clone() {
                        let seg = seg.map_err(map_err)?;
                        data_bytes_total = data_bytes_total
                            .checked_add(seg.data.len())
                            .ok_or_else(|| {
                                WasmError::InvalidModule("data segment byte overflow".to_owned())
                            })?;
                        if data_bytes_total > MAX_WASM_DATA_BYTES {
                            return Err(WasmError::InvalidModule(format!(
                                "data segment bytes exceed {MAX_WASM_DATA_BYTES}"
                            )));
                        }
                    }
                }
                Payload::CodeSectionStart { count, range, .. } => {
                    if count as usize > MAX_WASM_FUNCS {
                        return Err(WasmError::InvalidModule(format!(
                            "code body count {count} exceeds {MAX_WASM_FUNCS}"
                        )));
                    }
                    validator.code_section_start(&range).map_err(map_err)?;
                }
                Payload::CodeSectionEntry(body) => {
                    let func_to_validate = validator.code_section_entry(&body).map_err(map_err)?;
                    let mut func_validator = func_to_validate.into_validator(Default::default());
                    func_validator.validate(&body).map_err(map_err)?;
                }
                Payload::End(offset) => {
                    validator.end(offset).map_err(map_err)?;
                }
                Payload::UnknownSection { id, .. } => {
                    return Err(WasmError::InvalidModule(format!(
                        "unsupported wasm section id {id}"
                    )));
                }
                _ => {
                    return Err(WasmError::InvalidModule(
                        "unsupported wasm section payload".to_owned(),
                    ));
                }
            }
        }
        Ok(summary)
    }
}

impl ParsedWasmModule {
    /// Parses a binary `.wasm` module and runs full `wasmparser` spec validation (`SRX-ASSURE-07`).
    pub fn parse(bytes: &[u8]) -> Result<Self, WasmError> {
        let _ = WasmParserValidator.validate_module(bytes)?;

        let mut reader = Reader::new(&bytes[8..]);
        let mut seen_sections = BTreeSet::new();
        let mut last_section_rank = 0u8;
        let mut types = Vec::new();
        let mut imports = Vec::new();
        let mut func_type_indices = Vec::new();
        let mut exports = BTreeMap::new();
        let mut bodies = Vec::new();
        let mut has_memory = false;
        let mut memory_exported = false;
        let mut initial_memory_pages = 0u32;
        let mut max_memory_pages = None;
        let mut table_elements = 0u32;
        let mut globals = Vec::new();
        let mut data_segments = Vec::new();
        let mut total_data_bytes = 0usize;
        let mut custom_sections = 0usize;
        let mut custom_bytes = 0usize;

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
                    // Custom section (capped per SRX-ASSURE-07).
                    custom_sections = custom_sections.saturating_add(1);
                    if custom_sections > MAX_CUSTOM_SECTIONS {
                        return Err(WasmError::InvalidModule(format!(
                            "custom section count {custom_sections} exceeds {MAX_CUSTOM_SECTIONS}"
                        )));
                    }
                    custom_bytes = custom_bytes.saturating_add(section_len);
                    if custom_bytes > MAX_CUSTOM_BYTES {
                        return Err(WasmError::InvalidModule(format!(
                            "custom section payload {custom_bytes} exceeds {MAX_CUSTOM_BYTES} bytes"
                        )));
                    }
                    let _custom_name = sr.read_string()?;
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
                6 => {
                    // Global section (MVP i32 globals with i32.const init expr only).
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_GLOBALS {
                        return Err(WasmError::InvalidModule(format!(
                            "global count {count} exceeds {MAX_WASM_GLOBALS}"
                        )));
                    }
                    for _ in 0..count {
                        let valtype = sr.read_u8()?;
                        if valtype != 0x7f {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported global value type 0x{valtype:02x} (only i32 supported)"
                            )));
                        }
                        let mutability = sr.read_u8()?;
                        let mutable = match mutability {
                            0x00 => false,
                            0x01 => true,
                            other => {
                                return Err(WasmError::InvalidModule(format!(
                                    "invalid global mutability byte 0x{other:02x}"
                                )));
                            }
                        };
                        let op = sr.read_u8()?;
                        if op != 0x41 {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported global init opcode 0x{op:02x}"
                            )));
                        }
                        let init = sr.read_leb_i32()?;
                        let end = sr.read_u8()?;
                        if end != 0x0b {
                            return Err(WasmError::InvalidModule(
                                "global init expr missing terminating end opcode".to_owned(),
                            ));
                        }
                        globals.push(WasmGlobal { mutable, init });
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
                        let index = sr.read_leb_u32()?;
                        if !seen_export_names.insert(name.clone()) {
                            return Err(WasmError::InvalidModule(format!(
                                "duplicate export name '{name}'"
                            )));
                        }
                        if desc == 0x00 {
                            exports.insert(name, index);
                        } else if desc == 0x02 && name == "memory" && index == 0 && has_memory {
                            // Linear memory export required by WASI v2 hub plugins and srx_eval_v1.
                            memory_exported = true;
                        } else {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported wasm export kind 0x{desc:02x}"
                            )));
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
                        if code.last() != Some(&0x0b) {
                            return Err(WasmError::InvalidModule(
                                "wasm function body missing terminating end opcode".to_owned(),
                            ));
                        }
                        bodies.push(FuncBody { local_count, code });
                    }
                }
                11 => {
                    // Data section (active memory 0 segments with i32.const offset only).
                    if !has_memory {
                        return Err(WasmError::InvalidModule(
                            "data section present without declared memory".to_owned(),
                        ));
                    }
                    let count = sr.read_leb_u32()? as usize;
                    if count > MAX_WASM_DATA_SEGMENTS {
                        return Err(WasmError::InvalidModule(format!(
                            "data segment count {count} exceeds {MAX_WASM_DATA_SEGMENTS}"
                        )));
                    }
                    for _ in 0..count {
                        let flags = sr.read_leb_u32()?;
                        if flags != 0 {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported data segment flags {flags} (only active memory 0 supported)"
                            )));
                        }
                        let op = sr.read_u8()?;
                        if op != 0x41 {
                            return Err(WasmError::InvalidModule(format!(
                                "unsupported data offset opcode 0x{op:02x}"
                            )));
                        }
                        let offset_i32 = sr.read_leb_i32()?;
                        if offset_i32 < 0 {
                            return Err(WasmError::InvalidModule(
                                "negative data segment offset".to_owned(),
                            ));
                        }
                        let end = sr.read_u8()?;
                        if end != 0x0b {
                            return Err(WasmError::InvalidModule(
                                "data offset expr missing terminating end opcode".to_owned(),
                            ));
                        }
                        let byte_len = sr.read_leb_u32()? as usize;
                        total_data_bytes =
                            total_data_bytes.checked_add(byte_len).ok_or_else(|| {
                                WasmError::InvalidModule("data segment bytes overflow".to_owned())
                            })?;
                        if total_data_bytes > MAX_WASM_DATA_BYTES {
                            return Err(WasmError::InvalidModule(format!(
                                "data segment total {total_data_bytes} exceeds {MAX_WASM_DATA_BYTES} bytes"
                            )));
                        }
                        let seg_bytes = sr.read_bytes(byte_len)?.to_vec();
                        data_segments.push(WasmDataSegment {
                            offset: offset_i32 as u32,
                            bytes: seg_bytes,
                        });
                    }
                }
                _ => {
                    return Err(WasmError::InvalidModule(format!(
                        "unsupported wasm section id {section_id}"
                    )));
                }
            }
            if matches!(section_id, 1 | 2 | 3 | 4 | 5 | 6 | 7 | 10 | 11) && sr.remaining() != 0 {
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
        let total_funcs = imports
            .len()
            .checked_add(func_type_indices.len())
            .ok_or_else(|| WasmError::InvalidModule("function count overflow".to_owned()))?;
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
            memory_exported,
            initial_memory_pages,
            max_memory_pages,
            table_elements,
            globals,
            data_segments,
        })
    }

    /// Returns all host imports declared by this module.
    pub fn imports(&self) -> &[WasmImport] {
        &self.imports
    }

    /// Returns all exported function names and indices declared by this module.
    pub fn exports(&self) -> &BTreeMap<String, u32> {
        &self.exports
    }

    /// Returns `true` when the module exports linear memory `"memory"` (index `0`).
    pub fn has_exported_memory(&self) -> bool {
        self.memory_exported
    }

    /// Returns the function signature for an exported function name.
    pub fn export_signature(&self, name: &str) -> Result<FuncType, WasmError> {
        let func_idx = *self
            .exports
            .get(name)
            .ok_or_else(|| WasmError::InvalidModule(format!("missing export '{name}'")))?;
        Ok(self.func_type(func_idx)?.clone())
    }

    /// Executes an `srx_eval_v1` module using the pure-Rust fuel- and memory-capped interpreter.
    pub fn execute_eval_v1(
        &self,
        payload: &[u8],
        limits: &ExtensionLimits,
    ) -> Result<crate::eval_v1::EvalV1Outcome, WasmError> {
        limits
            .validate()
            .map_err(|e| WasmError::InvalidModule(e.to_string()))?;
        if payload.len() > crate::eval_v1::MAX_EVAL_V1_PAYLOAD_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "srx_eval_v1 payload length {} exceeds {}",
                payload.len(),
                crate::eval_v1::MAX_EVAL_V1_PAYLOAD_BYTES
            )));
        }
        crate::eval_v1::validate_eval_v1_module(self)?;
        if self.table_elements > limits.max_table_elements {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let initial_bytes = u64::from(self.initial_memory_pages).saturating_mul(WASM_PAGE_BYTES);
        if initial_bytes > limits.max_linear_memory_bytes {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let alloc_bytes =
            usize::try_from(initial_bytes).map_err(|_| WasmError::MemoryLimitExceeded)?;
        let payload_len_i32 = i32::try_from(payload.len()).map_err(|_| {
            WasmError::InvalidModule("srx_eval_v1 payload length overflow".to_owned())
        })?;
        let realloc_idx = *self.exports.get("cabi_realloc").ok_or_else(|| {
            WasmError::InvalidModule("srx_eval_v1 module missing export 'cabi_realloc'".to_owned())
        })?;
        let eval_idx = *self.exports.get("eval_check").ok_or_else(|| {
            WasmError::InvalidModule("srx_eval_v1 module missing export 'eval_check'".to_owned())
        })?;

        let mut memory = vec![0u8; alloc_bytes];
        self.apply_data_segments(&mut memory)?;
        let mut globals: Vec<i32> = self.globals.iter().map(|g| g.init).collect();
        let mut fuel_remaining = limits.fuel_budget;
        let deadline = Instant::now() + limits.wall_timeout();
        let mut null_host = NullHostDispatcher;

        let mut realloc_stack = vec![0i64, 0, 1, i64::from(payload_len_i32)];
        self.exec_func(
            realloc_idx,
            &mut realloc_stack,
            &mut memory,
            &mut globals,
            &mut fuel_remaining,
            deadline,
            limits,
            &mut null_host,
            0,
        )?;
        let ptr_i32 = realloc_stack.pop().map(|v| v as i32).ok_or_else(|| {
            WasmError::GuestTrap("srx_eval_v1 cabi_realloc returned no value".to_owned())
        })?;
        let ptr = u32::try_from(ptr_i32).map_err(|_| WasmError::MemoryLimitExceeded)?;
        if ptr == 0 && !payload.is_empty() {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let ptr_usize = ptr as usize;
        let end = ptr_usize
            .checked_add(payload.len())
            .ok_or(WasmError::MemoryLimitExceeded)?;
        let slice = memory
            .get_mut(ptr_usize..end)
            .ok_or(WasmError::MemoryLimitExceeded)?;
        slice.copy_from_slice(payload);

        let mut eval_stack = vec![i64::from(ptr_i32), i64::from(payload_len_i32)];
        self.exec_func(
            eval_idx,
            &mut eval_stack,
            &mut memory,
            &mut globals,
            &mut fuel_remaining,
            deadline,
            limits,
            &mut null_host,
            0,
        )?;
        let status_i32 = eval_stack.pop().map(|v| v as i32).ok_or_else(|| {
            WasmError::GuestTrap("srx_eval_v1 eval_check returned no value".to_owned())
        })?;
        let status_code = status_i32 as u32;
        let memory_pages = u32::try_from(memory.len() as u64 / WASM_PAGE_BYTES).unwrap_or(0);
        Ok(crate::eval_v1::EvalV1Outcome {
            status_code,
            passed: status_code == 0,
            fuel_used: limits.fuel_budget.saturating_sub(fuel_remaining),
            memory_pages,
            backend: crate::eval_v1::EvalV1Backend::PureRustInterpreter,
        })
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
        self.apply_data_segments(&mut memory)?;
        let mut globals: Vec<i32> = self.globals.iter().map(|g| g.init).collect();
        let mut fuel_remaining = limits.fuel_budget;
        let deadline = Instant::now() + limits.wall_timeout();
        let mut stack: Vec<i64> = args.iter().map(|&v| i64::from(v)).collect();

        self.exec_func(
            func_idx,
            &mut stack,
            &mut memory,
            &mut globals,
            &mut fuel_remaining,
            deadline,
            limits,
            host,
            0,
        )?;

        let memory_pages = u32::try_from(memory.len() as u64 / WASM_PAGE_BYTES).unwrap_or(0);
        Ok(WasmExecResult {
            values: stack.into_iter().map(|v| v as i32).collect(),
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

    fn apply_data_segments(&self, memory: &mut [u8]) -> Result<(), WasmError> {
        for seg in &self.data_segments {
            let start = seg.offset as usize;
            let end = start
                .checked_add(seg.bytes.len())
                .ok_or(WasmError::MemoryLimitExceeded)?;
            let slice = memory
                .get_mut(start..end)
                .ok_or(WasmError::MemoryLimitExceeded)?;
            slice.copy_from_slice(&seg.bytes);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_func(
        &self,
        func_idx: u32,
        stack: &mut Vec<i64>,
        memory: &mut Vec<u8>,
        globals: &mut [i32],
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
            let call_args: Vec<i32> = stack.drain(start..).map(|v| v as i32).collect();
            if let Some(res) = host.call_import(import, &call_args, memory)?
                && ftype.result_count > 0
            {
                stack.push(i64::from(res));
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
        let mut locals: Vec<i64> = stack.drain(param_start..).collect();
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
        let frame_base = stack.len();
        let result_count = ftype.result_count;
        // (kind: 0x02 block / 0x03 loop / 0x04 if, start_pc, end_pc, entry stack height, arity)
        let mut blocks: Vec<(u8, usize, Option<usize>, usize, usize)> = Vec::new();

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
                    let bt = *code
                        .get(pc)
                        .ok_or_else(|| WasmError::InvalidModule("truncated block".to_owned()))?;
                    pc += 1;
                    let end_pc = find_matching_end(code, pc)?;
                    if blocks.len() >= MAX_WASM_BLOCK_DEPTH {
                        return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                    }
                    blocks.push((0x02, pc, Some(end_pc), stack.len(), block_arity(bt)?));
                }
                0x03 => {
                    // loop bt
                    let bt = *code
                        .get(pc)
                        .ok_or_else(|| WasmError::InvalidModule("truncated loop".to_owned()))?;
                    pc += 1;
                    let end_pc = find_matching_end(code, pc)?;
                    if blocks.len() >= MAX_WASM_BLOCK_DEPTH {
                        return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                    }
                    blocks.push((0x03, pc, Some(end_pc), stack.len(), block_arity(bt)?));
                }
                0x04 => {
                    // if bt
                    let bt = *code
                        .get(pc)
                        .ok_or_else(|| WasmError::InvalidModule("truncated if".to_owned()))?;
                    pc += 1;
                    let cond = pop_i32(stack)?;
                    let (else_pc, end_pc) = find_if_targets(code, pc)?;
                    if blocks.len() >= MAX_WASM_BLOCK_DEPTH {
                        return Err(WasmError::GuestTrap("block depth exceeded".to_owned()));
                    }
                    blocks.push((0x04, pc, Some(end_pc), stack.len(), block_arity(bt)?));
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
                    if let Some((0x04, _, Some(end_pc), _, _)) = blocks.pop() {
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
                            unwind_operands(stack, frame_base, result_count)?;
                            return Ok(());
                        }
                        let target_idx = blocks.len() - 1 - rel_depth;
                        let (kind, start_pc, end_pc, height, arity) = blocks[target_idx];
                        if kind == 0x03 {
                            unwind_operands(stack, height, 0)?;
                            blocks.truncate(target_idx + 1);
                            pc = start_pc;
                        } else {
                            unwind_operands(stack, height, arity)?;
                            blocks.truncate(target_idx);
                            pc = end_pc.ok_or_else(|| {
                                WasmError::InvalidModule("missing block end".to_owned())
                            })?;
                        }
                    }
                }
                0x0f => {
                    // return
                    unwind_operands(stack, frame_base, result_count)?;
                    return Ok(());
                }
                0x10 => {
                    // call idx
                    let mut r = Reader::new(&code[pc..]);
                    let target = r.read_leb_u32()?;
                    pc += r.pos;
                    self.exec_func(
                        target,
                        stack,
                        memory,
                        globals,
                        fuel,
                        deadline,
                        limits,
                        host,
                        depth + 1,
                    )?;
                }
                0x1a => {
                    let _ = pop_i64(stack)?;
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
                    let val = pop_i64(stack)?;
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
                0x23 => {
                    // global.get
                    let mut r = Reader::new(&code[pc..]);
                    let idx = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let val = *globals.get(idx).ok_or_else(|| {
                        WasmError::InvalidModule("global out of bounds".to_owned())
                    })?;
                    stack.push(i64::from(val));
                }
                0x24 => {
                    // global.set
                    let mut r = Reader::new(&code[pc..]);
                    let idx = r.read_leb_u32()? as usize;
                    pc += r.pos;
                    let meta = self.globals.get(idx).ok_or_else(|| {
                        WasmError::InvalidModule("global out of bounds".to_owned())
                    })?;
                    if !meta.mutable {
                        return Err(WasmError::InvalidModule("immutable global.set".to_owned()));
                    }
                    let val = pop_i32(stack)?;
                    let slot = globals.get_mut(idx).ok_or_else(|| {
                        WasmError::InvalidModule("global out of bounds".to_owned())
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
                    stack.push(i64::from(val));
                }
                0x2d => {
                    // i32.load8_u align offset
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
                    let pos = addr.checked_add(offset).ok_or_else(|| {
                        WasmError::GuestTrap("memory address overflow".to_owned())
                    })?;
                    let byte = *memory.get(pos).ok_or_else(|| {
                        WasmError::GuestTrap("out-of-bounds memory read".to_owned())
                    })?;
                    stack.push(i64::from(byte));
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
                0x3a => {
                    // i32.store8 align offset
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
                    let pos = addr.checked_add(offset).ok_or_else(|| {
                        WasmError::GuestTrap("memory address overflow".to_owned())
                    })?;
                    let slot = memory.get_mut(pos).ok_or_else(|| {
                        WasmError::GuestTrap("out-of-bounds memory write".to_owned())
                    })?;
                    *slot = val as u8;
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
                    stack.push(i64::from(pages));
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
                    stack.push(i64::from(i32::try_from(current_pages).unwrap_or(-1)));
                }
                0x41 => {
                    // i32.const
                    let mut r = Reader::new(&code[pc..]);
                    let val = r.read_leb_i32()?;
                    pc += r.pos;
                    stack.push(i64::from(val));
                }
                0x42 => {
                    // i64.const
                    let mut r = Reader::new(&code[pc..]);
                    let val = r.read_leb_i64()?;
                    pc += r.pos;
                    stack.push(val);
                }
                0x45 => {
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a == 0));
                }
                0x46 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a == b));
                }
                0x47 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a != b));
                }
                0x48 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a < b));
                }
                0x49 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from((a as u32) < (b as u32)));
                }
                0x4a => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a > b));
                }
                0x4b => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from((a as u32) > (b as u32)));
                }
                0x4c => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a <= b));
                }
                0x4d => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from((a as u32) <= (b as u32)));
                }
                0x4e => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a >= b));
                }
                0x4f => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from((a as u32) >= (b as u32)));
                }
                0x50 => {
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a == 0));
                }
                0x51 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a == b));
                }
                0x52 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a != b));
                }
                0x53 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a < b));
                }
                0x54 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from((a as u64) < (b as u64)));
                }
                0x55 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a > b));
                }
                0x56 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from((a as u64) > (b as u64)));
                }
                0x57 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a <= b));
                }
                0x58 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from((a as u64) <= (b as u64)));
                }
                0x59 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a >= b));
                }
                0x5a => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(i64::from((a as u64) >= (b as u64)));
                }
                0x6a => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a.wrapping_add(b)));
                }
                0x6b => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a.wrapping_sub(b)));
                }
                0x6c => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a.wrapping_mul(b)));
                }
                0x71 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a & b));
                }
                0x72 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a | b));
                }
                0x73 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a ^ b));
                }
                0x74 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a.wrapping_shl(b as u32)));
                }
                0x75 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a.wrapping_shr(b as u32)));
                }
                0x76 => {
                    let b = pop_i32(stack)?;
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(((a as u32).wrapping_shr(b as u32)) as i32));
                }
                0x7c => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a.wrapping_add(b));
                }
                0x7d => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a.wrapping_sub(b));
                }
                0x7e => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a.wrapping_mul(b));
                }
                0x83 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a & b);
                }
                0x84 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a | b);
                }
                0x85 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a ^ b);
                }
                0x86 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a.wrapping_shl(b as u32));
                }
                0x87 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(a.wrapping_shr(b as u32));
                }
                0x88 => {
                    let b = pop_i64(stack)?;
                    let a = pop_i64(stack)?;
                    stack.push(((a as u64).wrapping_shr(b as u32)) as i64);
                }
                0xa7 => {
                    // i32.wrap_i64
                    let a = pop_i64(stack)?;
                    stack.push(i64::from(a as i32));
                }
                0xac => {
                    // i64.extend_i32_s
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a));
                }
                0xad => {
                    // i64.extend_i32_u
                    let a = pop_i32(stack)?;
                    stack.push(i64::from(a as u32));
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

fn pop_i64(stack: &mut Vec<i64>) -> Result<i64, WasmError> {
    stack
        .pop()
        .ok_or_else(|| WasmError::GuestTrap("operand stack underflow".to_owned()))
}

fn pop_i32(stack: &mut Vec<i64>) -> Result<i32, WasmError> {
    pop_i64(stack).map(|v| v as i32)
}

/// Returns the result arity of a WebAssembly 1.0 single-byte block type.
fn block_arity(bt: u8) -> Result<usize, WasmError> {
    match bt {
        0x40 => Ok(0),
        0x7c..=0x7f => Ok(1),
        other => Err(WasmError::InvalidModule(format!(
            "unsupported block type 0x{other:02x}"
        ))),
    }
}

/// Keeps the top `keep` operands and drops every operand between `height` and them.
fn unwind_operands(stack: &mut Vec<i64>, height: usize, keep: usize) -> Result<(), WasmError> {
    let kept_from = stack
        .len()
        .checked_sub(keep)
        .filter(|&start| start >= height)
        .ok_or_else(|| WasmError::GuestTrap("operand stack underflow".to_owned()))?;
    stack.drain(height..kept_from);
    Ok(())
}

fn skip_immediates(code: &[u8], op: u8, pc: &mut usize) -> Result<(), WasmError> {
    match op {
        0x02 | 0x03 | 0x04 | 0x3f | 0x40 => {
            if *pc >= code.len() {
                return Err(WasmError::InvalidModule("truncated immediate".to_owned()));
            }
            *pc += 1;
        }
        0x0c | 0x0d | 0x10 | 0x20 | 0x21 | 0x22 | 0x23 | 0x24 => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_u32()?;
            *pc += r.pos;
        }
        0x41 => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_i32()?;
            *pc += r.pos;
        }
        0x42 => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_i64()?;
            *pc += r.pos;
        }
        // call_indirect (typeidx, table byte) and every memarg load/store (align, offset).
        0x11 | 0x28..=0x3e => {
            let mut r = Reader::new(&code[*pc..]);
            let _ = r.read_leb_u32()?;
            let _ = r.read_leb_u32()?;
            *pc += r.pos;
        }
        // br_table: vec(labelidx) then the default labelidx.
        0x0e => {
            let mut r = Reader::new(&code[*pc..]);
            let count = r.read_leb_u32()?;
            for _ in 0..=count {
                let _ = r.read_leb_u32()?;
            }
            *pc += r.pos;
        }
        // f32.const and f64.const carry fixed-width IEEE 754 bytes.
        0x43 | 0x44 => {
            let width = if op == 0x43 { 4 } else { 8 };
            *pc = pc
                .checked_add(width)
                .filter(|&next| next <= code.len())
                .ok_or_else(|| WasmError::InvalidModule("truncated immediate".to_owned()))?;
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

    fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
            if !done {
                b |= 0x80;
            }
            out.push(b);
            if done {
                break;
            }
        }
    }

    fn build_eval_v1_module(realloc_body: &[u8], eval_body: &[u8]) -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        // Type 0: (i32, i32, i32, i32) -> i32; Type 1: (i32, i32) -> i32.
        push_section(
            &mut out,
            1,
            &[
                2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f,
            ],
        );
        // Functions: func 0 (cabi_realloc) -> type 0, func 1 (eval_check) -> type 1.
        push_section(&mut out, 3, &[2, 0, 1]);
        // Memory: min 1 page.
        push_section(&mut out, 5, &[1, 0x00, 1]);
        // Exports: "memory", "cabi_realloc", "eval_check".
        let mut exp = vec![3];
        push_name(&mut exp, "memory");
        exp.extend_from_slice(&[0x02, 0]);
        push_name(&mut exp, "cabi_realloc");
        exp.extend_from_slice(&[0x00, 0]);
        push_name(&mut exp, "eval_check");
        exp.extend_from_slice(&[0x00, 1]);
        push_section(&mut out, 7, &exp);
        // Code bodies.
        let mut code = vec![2];
        push_leb_u32(&mut code, realloc_body.len() as u32);
        code.extend_from_slice(realloc_body);
        push_leb_u32(&mut code, eval_body.len() as u32);
        code.extend_from_slice(eval_body);
        push_section(&mut out, 10, &code);
        out
    }

    /// Builds a valid `srx_eval_v1` module returning `0` iff `len >= 4` and prefix is `b"OK\0\0"`.
    pub fn eval_v1_header_check_module() -> Vec<u8> {
        // cabi_realloc: if new_size >= 60000 { 0 } else { 1024 }
        let mut realloc_body = vec![0, 0x20, 3, 0x41];
        push_leb_i32(&mut realloc_body, 60_000);
        realloc_body.extend_from_slice(&[0x4f, 0x04, 0x7f, 0x41, 0, 0x05, 0x41]);
        push_leb_i32(&mut realloc_body, 1_024);
        realloc_body.extend_from_slice(&[0x0b, 0x0b]);

        // eval_check: if len < 4 { 2 } else if load_i32(ptr) == 0x4b4f { 0 } else { 1 }
        let mut eval_body = vec![
            0, 0x20, 1, 0x41, 4, 0x49, 0x04, 0x7f, 0x41, 2, 0x05, 0x20, 0, 0x28, 2, 0, 0x41,
        ];
        push_leb_i32(&mut eval_body, 0x4b4f);
        eval_body.extend_from_slice(&[0x46, 0x04, 0x7f, 0x41, 0, 0x05, 0x41, 1, 0x0b, 0x0b, 0x0b]);
        build_eval_v1_module(&realloc_body, &eval_body)
    }

    /// Builds a valid `srx_eval_v1` module whose `eval_check` enters an infinite loop.
    pub fn eval_v1_spin_module() -> Vec<u8> {
        let mut realloc_body = vec![0, 0x20, 3, 0x41];
        push_leb_i32(&mut realloc_body, 60_000);
        realloc_body.extend_from_slice(&[0x4f, 0x04, 0x7f, 0x41, 0, 0x05, 0x41]);
        push_leb_i32(&mut realloc_body, 1_024);
        realloc_body.extend_from_slice(&[0x0b, 0x0b]);

        let eval_body = [0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x41, 0, 0x0b];
        build_eval_v1_module(&realloc_body, &eval_body)
    }

    /// Builds a valid `srx_eval_v1` module whose `cabi_realloc` attempts to grow beyond 1 page.
    pub fn eval_v1_oom_module() -> Vec<u8> {
        // cabi_realloc: if memory.grow(4) == -1 { 0 } else { 1024 }
        let mut realloc_body = vec![
            0, 0x41, 4, 0x40, 0x00, 0x41, 0x7f, 0x46, 0x04, 0x7f, 0x41, 0, 0x05, 0x41,
        ];
        push_leb_i32(&mut realloc_body, 1_024);
        realloc_body.extend_from_slice(&[0x0b, 0x0b]);

        let eval_body = [0, 0x41, 0, 0x0b];
        build_eval_v1_module(&realloc_body, &eval_body)
    }
}

/// Hard byte ceiling for one mediated `outliner-extension` plugin patch (`256 KiB`).
pub const MAX_OUTLINER_PATCH_BYTES: usize = 256 * 1024;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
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
/// `srx_policy::is_safe_vault_rel_path`, `expected_blake3` matches `actual_blake3` in constant
/// time, `patch_bytes` is bounded valid UTF-8 free of control/BiDi/invisible chars, and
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
    if !ct_eq_32(&proposal.expected_blake3, &proposal.actual_blake3) {
        return Err(WasmError::InvalidModule(
            "outliner plugin patch CAS conflict: expected_blake3 mismatch".to_owned(),
        ));
    }
    if proposal.patch_bytes.len() > MAX_OUTLINER_PATCH_BYTES {
        return Err(WasmError::InvalidModule(format!(
            "outliner plugin patch exceeds {MAX_OUTLINER_PATCH_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(&proposal.patch_bytes).map_err(|_| {
        WasmError::InvalidModule("outliner plugin patch must be valid UTF-8".to_owned())
    })?;
    if text.chars().any(|c| {
        srx_policy::is_invisible_format(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    }) {
        return Err(WasmError::InvalidModule(
            "outliner plugin patch contains forbidden control, BiDi, or invisible chars".to_owned(),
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
    let stripped: String = text
        .chars()
        .filter(|c| !c.is_control() && !srx_policy::is_invisible_format(*c))
        .collect();
    if matches!(
        srx_policy::LinearSecretMatcher::default().scan(stripped.as_bytes()),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err(WasmError::InvalidModule(
            "outliner plugin patch blocked: obfuscated secret detected".to_owned(),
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

        let mut secret = base.clone();
        secret.patch_bytes = b"OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n".to_vec();
        assert!(mediate_outliner_plugin_patch(&secret).is_err());

        for bad_bytes in [
            vec![b'a'; MAX_OUTLINER_PATCH_BYTES + 1],
            vec![0xFF, 0xFE],
            b"ok\0bad".to_vec(),
            b"ok\x1b[31mred".to_vec(),
            "ok\u{202E}bad".as_bytes().to_vec(),
            "ok\u{E0041}bad".as_bytes().to_vec(),
            "sk-proj-\u{200B}abcdefghijklmnopqrstuvwxyz123456"
                .as_bytes()
                .to_vec(),
        ] {
            let mut bad = base.clone();
            bad.patch_bytes = bad_bytes;
            assert!(mediate_outliner_plugin_patch(&bad).is_err());
        }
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

    #[test]
    fn wasm_rejects_non_allowlisted_sections_and_exports() {
        for sec_id in [8u8, 9, 12, 13] {
            let mut mod_bytes = WASM_MAGIC.to_vec();
            mod_bytes.extend_from_slice(&[sec_id, 1, 0]);
            assert!(
                matches!(
                    ParsedWasmModule::parse(&mod_bytes),
                    Err(WasmError::InvalidModule(_))
                ),
                "expected section {sec_id} to be rejected"
            );
        }

        // Export kinds 0x01, 0x03, 0x04, and non-"memory" 0x02 fail closed.
        for (name, desc) in [
            (b"t".as_slice(), 0x01u8),
            (b"g", 0x03),
            (b"x", 0x04),
            (b"m", 0x02),
        ] {
            let mut mod_bytes = WASM_MAGIC.to_vec();
            mod_bytes.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
            mod_bytes.extend_from_slice(&[3, 2, 1, 0]);
            mod_bytes.extend_from_slice(&[5, 3, 1, 0x00, 1]);
            let mut exp = vec![1, name.len() as u8];
            exp.extend_from_slice(name);
            exp.extend_from_slice(&[desc, 0]);
            mod_bytes.push(7);
            mod_bytes.push(exp.len() as u8);
            mod_bytes.extend_from_slice(&exp);
            mod_bytes.extend_from_slice(&[10, 4, 1, 2, 0, 0x0b]);
            assert!(matches!(
                ParsedWasmModule::parse(&mod_bytes),
                Err(WasmError::InvalidModule(_))
            ));
        }

        // Declared linear "memory" export (0x02, index 0) succeeds only when memory exists.
        let mut ok_mem = WASM_MAGIC.to_vec();
        ok_mem.extend_from_slice(&[5, 3, 1, 0x00, 1]);
        ok_mem.extend_from_slice(&[7, 10, 1, 6, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0]);
        assert!(ParsedWasmModule::parse(&ok_mem).is_ok());

        let mut no_mem = WASM_MAGIC.to_vec();
        no_mem.extend_from_slice(&[7, 10, 1, 6, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0]);
        assert!(matches!(
            ParsedWasmModule::parse(&no_mem),
            Err(WasmError::InvalidModule(_))
        ));
    }

    #[test]
    fn wasm_caps_custom_sections() {
        let mut ok_mod = WASM_MAGIC.to_vec();
        for _ in 0..MAX_CUSTOM_SECTIONS {
            ok_mod.extend_from_slice(&[0, 2, 1, b'a']);
        }
        assert!(ParsedWasmModule::parse(&ok_mod).is_ok());

        let mut too_many = ok_mod;
        too_many.extend_from_slice(&[0, 2, 1, b'a']);
        assert!(matches!(
            ParsedWasmModule::parse(&too_many),
            Err(WasmError::InvalidModule(_))
        ));

        let mut too_big = WASM_MAGIC.to_vec();
        too_big.push(0);
        let payload_len = MAX_CUSTOM_BYTES + 1;
        let mut n = payload_len;
        loop {
            let mut b = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            too_big.push(b);
            if n == 0 {
                break;
            }
        }
        too_big.resize(too_big.len() + payload_len, b'x');
        assert!(matches!(
            ParsedWasmModule::parse(&too_big),
            Err(WasmError::InvalidModule(_))
        ));

        // Valid empty and ASCII custom section names pass.
        let mut valid_names = WASM_MAGIC.to_vec();
        valid_names.extend_from_slice(&[0, 1, 0]);
        valid_names.extend_from_slice(&[0, 5, 4, b'n', b'a', b'm', b'e']);
        assert!(ParsedWasmModule::parse(&valid_names).is_ok());

        // Truncated name length, invalid UTF-8, BiDi/control char, and overlong name fail closed.
        let mut bad_trunc = WASM_MAGIC.to_vec();
        bad_trunc.extend_from_slice(&[0, 2, 5, b'a']);
        assert!(ParsedWasmModule::parse(&bad_trunc).is_err());

        let mut bad_utf8 = WASM_MAGIC.to_vec();
        bad_utf8.extend_from_slice(&[0, 3, 2, 0xff, 0xfe]);
        assert!(ParsedWasmModule::parse(&bad_utf8).is_err());

        let mut bad_bidi = WASM_MAGIC.to_vec();
        let bidi = "a\u{202E}b";
        bad_bidi.push(0);
        bad_bidi.push((1 + bidi.len()) as u8);
        bad_bidi.push(bidi.len() as u8);
        bad_bidi.extend_from_slice(bidi.as_bytes());
        assert!(ParsedWasmModule::parse(&bad_bidi).is_err());

        let mut bad_ctrl = WASM_MAGIC.to_vec();
        bad_ctrl.extend_from_slice(&[0, 3, 2, b'a', 0x00]);
        assert!(ParsedWasmModule::parse(&bad_ctrl).is_err());

        let mut overlong_name = WASM_MAGIC.to_vec();
        let name_len = MAX_WASM_STRING_BYTES + 1;
        let sec_len = 2 + name_len;
        overlong_name.push(0);
        overlong_name.push((sec_len & 0x7f) as u8 | 0x80);
        overlong_name.push((sec_len >> 7) as u8);
        overlong_name.push((name_len & 0x7f) as u8 | 0x80);
        overlong_name.push((name_len >> 7) as u8);
        overlong_name.resize(overlong_name.len() + name_len, b'a');
        assert!(ParsedWasmModule::parse(&overlong_name).is_err());

        // Code body missing terminating 0x0b end opcode fails closed.
        let mut no_end = WASM_MAGIC.to_vec();
        no_end.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        no_end.extend_from_slice(&[3, 2, 1, 0]);
        no_end.extend_from_slice(&[10, 4, 1, 2, 0, 0x01]);
        assert!(matches!(
            ParsedWasmModule::parse(&no_end),
            Err(WasmError::InvalidModule(_))
        ));
    }

    #[test]
    fn wasm_executes_bounded_i32_globals_data_segments_and_mvp_ops()
    -> Result<(), Box<dyn std::error::Error>> {
        // Module with mutable global 0 = 10, immutable global 1 = 3, memory 1 page,
        // data segment at offset 16 = [0x42, 0x07], exported fn run() -> i32 that
        // increments global 0, writes byte, reads byte, and applies shifts/bitwise/cmp.
        let mut ok_mod = WASM_MAGIC.to_vec();
        ok_mod.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]); // type 0: () -> i32
        ok_mod.extend_from_slice(&[3, 2, 1, 0]); // func 0
        ok_mod.extend_from_slice(&[5, 3, 1, 0x00, 1]); // memory 1 page
        // section 6: 2 globals (mut i32 = 10, const i32 = 3)
        ok_mod.extend_from_slice(&[
            6, 11, 2, 0x7f, 0x01, 0x41, 10, 0x0b, 0x7f, 0x00, 0x41, 3, 0x0b,
        ]);
        ok_mod.extend_from_slice(&[7, 7, 1, 3, b'r', b'u', b'n', 0x00, 0]);
        // body: global.get 0; global.get 1; add; global.set 0;
        //       i32.const 20; i32.const 0x15; i32.store8 0 0;
        //       i32.const 16; i32.load8_u 0 0; i32.const 20; i32.load8_u 0 0; or;
        //       global.get 0; add; i32.const 1; shl; i32.const 1; shr_u;
        let body = [
            0u8, 0x23, 0, 0x23, 1, 0x6a, 0x24, 0, 0x41, 20, 0x41, 0x15, 0x3a, 0, 0, 0x41, 16, 0x2d,
            0, 0, 0x41, 20, 0x2d, 0, 0, 0x72, 0x23, 0, 0x6a, 0x41, 1, 0x74, 0x41, 1, 0x76, 0x0b,
        ];
        ok_mod.extend_from_slice(&[10, (body.len() + 2) as u8, 1, body.len() as u8]);
        ok_mod.extend_from_slice(&body);
        // section 11: active mem 0, offset 16, len 2, [0x42, 0x07]
        ok_mod.extend_from_slice(&[11, 8, 1, 0, 0x41, 16, 0x0b, 2, 0x42, 0x07]);

        let parsed = ParsedWasmModule::parse(&ok_mod)?;
        let limits = ExtensionLimits::default();
        let mut host = NullHostDispatcher;
        let res = parsed.execute_export("run", &[], &limits, &mut host)?;
        assert_eq!(res.values, vec![(0x42 | 0x15) + 13]);

        // Reject immutable global.set at parse time via wasmparser.
        let mut imm_set = WASM_MAGIC.to_vec();
        imm_set.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        imm_set.extend_from_slice(&[3, 2, 1, 0]);
        imm_set.extend_from_slice(&[6, 6, 1, 0x7f, 0x00, 0x41, 1, 0x0b]);
        imm_set.extend_from_slice(&[7, 5, 1, 1, b's', 0x00, 0]);
        imm_set.extend_from_slice(&[10, 8, 1, 6, 0, 0x41, 2, 0x24, 0, 0x0b]);
        assert!(matches!(
            ParsedWasmModule::parse(&imm_set),
            Err(WasmError::InvalidModule(_))
        ));

        // Reject non-i32 global and bad mutability.
        let mut bad_g_ty = WASM_MAGIC.to_vec();
        bad_g_ty.extend_from_slice(&[6, 6, 1, 0x7e, 0x00, 0x41, 0, 0x0b]);
        assert!(ParsedWasmModule::parse(&bad_g_ty).is_err());

        let mut bad_g_mut = WASM_MAGIC.to_vec();
        bad_g_mut.extend_from_slice(&[6, 6, 1, 0x7f, 0x02, 0x41, 0, 0x0b]);
        assert!(ParsedWasmModule::parse(&bad_g_mut).is_err());

        // Reject data section without memory, non-zero flags, negative offset, and OOB segment.
        let mut data_no_mem = WASM_MAGIC.to_vec();
        data_no_mem.extend_from_slice(&[11, 7, 1, 0, 0x41, 0, 0x0b, 1, 0xAA]);
        assert!(ParsedWasmModule::parse(&data_no_mem).is_err());

        let mut data_flags = WASM_MAGIC.to_vec();
        data_flags.extend_from_slice(&[5, 3, 1, 0x00, 1]);
        data_flags.extend_from_slice(&[11, 4, 1, 1, 1, 0xAA]);
        assert!(ParsedWasmModule::parse(&data_flags).is_err());

        let mut data_neg = WASM_MAGIC.to_vec();
        data_neg.extend_from_slice(&[5, 3, 1, 0x00, 1]);
        data_neg.extend_from_slice(&[11, 7, 1, 0, 0x41, 0x7f, 0x0b, 1, 0xAA]);
        assert!(ParsedWasmModule::parse(&data_neg).is_err());

        let mut data_oob = WASM_MAGIC.to_vec();
        data_oob.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        data_oob.extend_from_slice(&[3, 2, 1, 0]);
        data_oob.extend_from_slice(&[5, 3, 1, 0x00, 1]);
        data_oob.extend_from_slice(&[7, 5, 1, 1, b'f', 0x00, 0]);
        data_oob.extend_from_slice(&[10, 4, 1, 2, 0, 0x0b]);
        // offset 65536 (0x80 0x80 0x04) is OOB for 1 page (65536 bytes) with 1-byte segment
        data_oob.extend_from_slice(&[11, 9, 1, 0, 0x41, 0x80, 0x80, 0x04, 0x0b, 1, 0xAA]);
        let parsed_oob = ParsedWasmModule::parse(&data_oob)?;
        assert!(matches!(
            parsed_oob.execute_export("f", &[], &limits, &mut host),
            Err(WasmError::MemoryLimitExceeded)
        ));

        Ok(())
    }

    #[test]
    fn wasm_executes_i64_extend_compare_and_wrap_ops() -> Result<(), Box<dyn std::error::Error>> {
        // fn check(x: i32) -> i32:
        //   if i64.extend_i32_s(x) == 0 { return 1; }
        //   if i64.extend_i32_s(x) <s 0 { return 2; }
        //   return i32.wrap_i64(i64.extend_i32_s(x) + 10);
        let mut mod_bytes = WASM_MAGIC.to_vec();
        mod_bytes.extend_from_slice(&[1, 6, 1, 0x60, 1, 0x7f, 1, 0x7f]);
        mod_bytes.extend_from_slice(&[3, 2, 1, 0]);
        mod_bytes.extend_from_slice(&[7, 9, 1, 5, b'c', b'h', b'e', b'c', b'k', 0x00, 0]);
        let body = [
            0u8, 0x20, 0, 0xac, 0x42, 0, 0x51, 0x04, 0x40, 0x41, 1, 0x0f, 0x0b, 0x20, 0, 0xac,
            0x42, 0, 0x53, 0x04, 0x40, 0x41, 2, 0x0f, 0x0b, 0x20, 0, 0xac, 0x42, 10, 0x7c, 0xa7,
            0x0b,
        ];
        mod_bytes.extend_from_slice(&[10, (body.len() + 2) as u8, 1, body.len() as u8]);
        mod_bytes.extend_from_slice(&body);

        let parsed = ParsedWasmModule::parse(&mod_bytes)?;
        let limits = ExtensionLimits::default();
        let mut host = NullHostDispatcher;
        assert_eq!(
            parsed
                .execute_export("check", &[0], &limits, &mut host)?
                .values,
            vec![1]
        );
        assert_eq!(
            parsed
                .execute_export("check", &[-5], &limits, &mut host)?
                .values,
            vec![2]
        );
        assert_eq!(
            parsed
                .execute_export("check", &[7], &limits, &mut host)?
                .values,
            vec![17]
        );
        Ok(())
    }

    #[test]
    fn wasmparser_rejects_type_stack_underflow_and_else_in_block_at_parse_time()
    -> Result<(), Box<dyn std::error::Error>> {
        // (a) i32.add on an empty stack rejected at parse time.
        let mut underflow = WASM_MAGIC.to_vec();
        underflow.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        underflow.extend_from_slice(&[3, 2, 1, 0]);
        underflow.extend_from_slice(&[7, 5, 1, 1, b'f', 0x00, 0]);
        underflow.extend_from_slice(&[10, 5, 1, 3, 0, 0x6a, 0x0b]);
        assert!(matches!(
            WasmParserValidator.validate_module(&underflow),
            Err(WasmError::InvalidModule(_))
        ));
        assert!(matches!(
            ParsedWasmModule::parse(&underflow),
            Err(WasmError::InvalidModule(_))
        ));

        // (b) `block void; else; end; end` rejected at parse time (not only at execute time).
        let mut bad_else = WASM_MAGIC.to_vec();
        bad_else.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        bad_else.extend_from_slice(&[3, 2, 1, 0]);
        bad_else.extend_from_slice(&[7, 5, 1, 1, b'b', 0x00, 0]);
        bad_else.extend_from_slice(&[10, 8, 1, 6, 0, 0x02, 0x40, 0x05, 0x0b, 0x0b]);
        assert!(matches!(
            ParsedWasmModule::parse(&bad_else),
            Err(WasmError::InvalidModule(_))
        ));

        // (c) Returning i64 for an i32 signature rejected at parse time.
        let mut bad_ret = WASM_MAGIC.to_vec();
        bad_ret.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        bad_ret.extend_from_slice(&[3, 2, 1, 0]);
        bad_ret.extend_from_slice(&[7, 5, 1, 1, b'r', 0x00, 0]);
        bad_ret.extend_from_slice(&[10, 6, 1, 4, 0, 0x42, 7, 0x0b]);
        assert!(matches!(
            ParsedWasmModule::parse(&bad_ret),
            Err(WasmError::InvalidModule(_))
        ));

        // (d) Valid module returns exact WasmValidationSummary counts.
        let mut valid = WASM_MAGIC.to_vec();
        valid.extend_from_slice(&[0, 3, 1, b'c', 0x42]);
        valid.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        valid.extend_from_slice(&[3, 2, 1, 0]);
        valid.extend_from_slice(&[7, 5, 1, 1, b'v', 0x00, 0]);
        valid.extend_from_slice(&[10, 6, 1, 4, 0, 0x41, 42, 0x0b]);
        let summary = WasmParserValidator.validate_module(&valid)?;
        assert_eq!(
            summary,
            WasmValidationSummary {
                type_count: 1,
                import_count: 0,
                func_count: 1,
                export_count: 1,
                custom_section_count: 1,
                custom_section_bytes: 1,
            }
        );
        assert!(ParsedWasmModule::parse(&valid).is_ok());
        Ok(())
    }

    /// Builds a module that exports `f() -> i32` with one function `body`.
    fn i32_result_module(body: &[u8]) -> Vec<u8> {
        let mut out = WASM_MAGIC.to_vec();
        out.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        out.extend_from_slice(&[3, 2, 1, 0]);
        out.extend_from_slice(&[7, 5, 1, 1, b'f', 0x00, 0]);
        out.extend_from_slice(&[10, (body.len() + 2) as u8, 1, body.len() as u8]);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn wasm_branch_and_return_unwind_operand_stack_to_label_height()
    -> Result<(), Box<dyn std::error::Error>> {
        let limits = ExtensionLimits::default();
        let mut host = NullHostDispatcher;

        // i32.const 5; block (result i32) i32.const 1; i32.const 2; br 0; end; i32.sub
        let block_br = [
            0u8, 0x41, 5, 0x02, 0x7f, 0x41, 1, 0x41, 2, 0x0c, 0, 0x0b, 0x6b, 0x0b,
        ];
        let parsed = ParsedWasmModule::parse(&i32_result_module(&block_br))?;
        let res = parsed.execute_export("f", &[], &limits, &mut host)?;
        assert_eq!(res.values, vec![3], "br must keep only the block result");

        // i32.const 1; i32.const 2; return
        let early_return = [0u8, 0x41, 1, 0x41, 2, 0x0f, 0x0b];
        let parsed = ParsedWasmModule::parse(&i32_result_module(&early_return))?;
        let res = parsed.execute_export("f", &[], &limits, &mut host)?;
        assert_eq!(
            res.values,
            vec![2],
            "return must keep only the function result"
        );

        // func 0 is `early_return`; func 1: i32.const 10; call 0; i32.add
        let mut nested = WASM_MAGIC.to_vec();
        nested.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        nested.extend_from_slice(&[3, 3, 2, 0, 0]);
        nested.extend_from_slice(&[7, 5, 1, 1, b'f', 0x00, 1]);
        nested.extend_from_slice(&[10, 17, 2, 7]);
        nested.extend_from_slice(&early_return);
        nested.extend_from_slice(&[7, 0, 0x41, 10, 0x10, 0, 0x6a, 0x0b]);
        let parsed = ParsedWasmModule::parse(&nested)?;
        let res = parsed.execute_export("f", &[], &limits, &mut host)?;
        assert_eq!(res.values, vec![12], "return must keep the caller operands");

        // local n; loop: i32.const 7; n = n + 1; br_if 0 (n < 5000); drop; end; n
        let loop_br_if = [
            1u8, 1, 0x7f, 0x03, 0x40, 0x41, 7, 0x20, 0, 0x41, 1, 0x6a, 0x22, 0, 0x41, 0x88, 0x27,
            0x48, 0x0d, 0, 0x1a, 0x0b, 0x20, 0, 0x0b,
        ];
        let parsed = ParsedWasmModule::parse(&i32_result_module(&loop_br_if))?;
        let res = parsed.execute_export("f", &[], &limits, &mut host)?;
        assert_eq!(
            res.values,
            vec![5_000],
            "br_if to a loop must drop extra operands"
        );
        Ok(())
    }
}
