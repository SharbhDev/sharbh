//! Single-schema pure-Rust emitter for post-`M3` dual-lane `*-ffi` C11 headers,
//! `module.modulemap` files, and Swift/C frame codecs (`design/apps.md` §5, item 17).
//!
//! Zero external crates, zero `unsafe`, fixed-width integers only (`usize`/`isize`
//! cannot be represented in [`FfiScalarType`]).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Extension TLV bit requiring receivers to reject unknown tags (`design/apps.md` §5).
pub const EXT_TLV_MUST_UNDERSTAND: u16 = 0x8000;

/// Fixed magic prefix for all generated dual-lane FFI frame headers (`"SRXF"`).
pub const FFI_FRAME_MAGIC: u32 = 0x5352_5846;

/// Canonical FFI control-plane status codes.
pub const FFI_STATUS_CODES: &[(&str, i32, &str)] = &[
    ("OK", 0, "Operation succeeded."),
    (
        "ERR_INVALID_HANDLE",
        -1,
        "Handle is null, unknown, or destroyed.",
    ),
    (
        "ERR_INVALID_ARG",
        -2,
        "Input argument or length is invalid.",
    ),
    (
        "ERR_DECODE",
        -3,
        "Frame header, payload, or required TLV tag failed decoding.",
    ),
    (
        "ERR_BACKPRESSURE",
        -4,
        "Bounded control_events queue is full.",
    ),
    (
        "ERR_POLICY_DENIED",
        -5,
        "Host policy gate denied the requested command.",
    ),
    ("ERR_INTERNAL", -6, "Engine returned an internal error."),
    (
        "ERR_PANIC",
        -7,
        "Engine trapped a panic across the FFI boundary.",
    ),
];

/// Fixed-width scalar types permitted inside wire and hot-data-plane POD structs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiScalarType {
    U8,
    U16,
    U32,
    U64,
    I32,
    I64,
    FixedBytes(u16),
}

impl FfiScalarType {
    pub const fn size_bytes(self) -> u32 {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 | Self::I32 => 4,
            Self::U64 | Self::I64 => 8,
            Self::FixedBytes(n) => n as u32,
        }
    }

    pub const fn align_bytes(self) -> u32 {
        match self {
            Self::U8 | Self::FixedBytes(_) => 1,
            Self::U16 => 2,
            Self::U32 | Self::I32 => 4,
            Self::U64 | Self::I64 => 8,
        }
    }

    pub const fn c_type(self) -> &'static str {
        match self {
            Self::U8 | Self::FixedBytes(_) => "uint8_t",
            Self::U16 => "uint16_t",
            Self::U32 => "uint32_t",
            Self::U64 => "uint64_t",
            Self::I32 => "int32_t",
            Self::I64 => "int64_t",
        }
    }

    pub const fn is_fixed_array(self) -> Option<u16> {
        match self {
            Self::FixedBytes(n) => Some(n),
            _ => None,
        }
    }
}

/// One field inside a flat `#[repr(C)]` POD struct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FfiPodField {
    pub name: &'static str,
    pub ty: FfiScalarType,
}

/// Flat `#[repr(C)]` POD struct emitted with `_Static_assert(sizeof(...))`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FfiPodStruct {
    pub name: &'static str,
    pub doc: &'static str,
    pub fields: &'static [FfiPodField],
    pub expected_size_bytes: u32,
}

/// Append-only `#[repr(u16)]` command discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FfiCommandOp {
    pub name: &'static str,
    pub discriminant: u16,
    pub doc: &'static str,
}

/// Append-only TLV extension tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FfiTlvExtTag {
    pub name: &'static str,
    pub tag: u16,
    pub must_understand: bool,
    pub doc: &'static str,
}

/// Single-schema specification for one post-`M3` `*-ffi` leaf crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FfiEngineSchema {
    pub id: &'static str,
    pub c_prefix: &'static str,
    pub upper_prefix: &'static str,
    pub struct_prefix: &'static str,
    pub header_name: &'static str,
    pub header_guard: &'static str,
    pub swift_module: &'static str,
    pub abi_version: u32,
    pub control_queue_cap: u32,
    pub pod_structs: &'static [FfiPodStruct],
    pub commands: &'static [FfiCommandOp],
    pub ext_tags: &'static [FfiTlvExtTag],
}

const FRAME_HEADER_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "magic",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "version",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "opcode",
        ty: FfiScalarType::U16,
    },
    FfiPodField {
        name: "flags",
        ty: FfiScalarType::U16,
    },
    FfiPodField {
        name: "payload_len",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "trace_id",
        ty: FfiScalarType::FixedBytes(16),
    },
];

const ERROR_INFO_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "category",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "subcode",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "msg_len",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "reserved",
        ty: FfiScalarType::U32,
    },
];

const STATS_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "dropped_deltas",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "control_queue_depth",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "control_queue_cap",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "active_handles",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "reserved",
        ty: FfiScalarType::U32,
    },
];

const EDITOR_VIEWPORT_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "generation",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "buffer_rev",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "first_visible_line",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "visible_lines",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "cursor_byte",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "dirty_flags",
        ty: FfiScalarType::U32,
    },
];

const PTY_VIEWPORT_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "generation",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "rows",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "cols",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "cursor_row",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "cursor_col",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "dirty_row_count",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "alt_screen",
        ty: FfiScalarType::U32,
    },
];

const WEBVIEW_VIEWPORT_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "generation",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "width_px",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "height_px",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "scroll_y_px",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "ref_count",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "trust_rank",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "reserved",
        ty: FfiScalarType::U32,
    },
];

const KIT_VIEWPORT_FIELDS: &[FfiPodField] = &[
    FfiPodField {
        name: "generation",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "last_seq",
        ty: FfiScalarType::U64,
    },
    FfiPodField {
        name: "node_count",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "tail_bytes",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "max_trust_rank",
        ty: FfiScalarType::U32,
    },
    FfiPodField {
        name: "reserved",
        ty: FfiScalarType::U32,
    },
];

const EDITOR_PODS: &[FfiPodStruct] = &[
    FfiPodStruct {
        name: "SrxEditorFrameHeaderV1",
        doc: "Versioned header for editor control-plane frames.",
        fields: FRAME_HEADER_FIELDS,
        expected_size_bytes: 32,
    },
    FfiPodStruct {
        name: "SrxEditorErrorInfoV1",
        doc: "Structured error category and subcode pair.",
        fields: ERROR_INFO_FIELDS,
        expected_size_bytes: 16,
    },
    FfiPodStruct {
        name: "SrxEditorStatsV1",
        doc: "Queue depth and dropped delta telemetry counters.",
        fields: STATS_FIELDS,
        expected_size_bytes: 24,
    },
    FfiPodStruct {
        name: "PackedEditorViewportV1",
        doc: "Double-buffered flat editor viewport snapshot.",
        fields: EDITOR_VIEWPORT_FIELDS,
        expected_size_bytes: 32,
    },
];

const PTY_PODS: &[FfiPodStruct] = &[
    FfiPodStruct {
        name: "SrxPtyFrameHeaderV1",
        doc: "Versioned header for terminal control-plane frames.",
        fields: FRAME_HEADER_FIELDS,
        expected_size_bytes: 32,
    },
    FfiPodStruct {
        name: "SrxPtyErrorInfoV1",
        doc: "Structured error category and subcode pair.",
        fields: ERROR_INFO_FIELDS,
        expected_size_bytes: 16,
    },
    FfiPodStruct {
        name: "SrxPtyStatsV1",
        doc: "Queue depth and dropped delta telemetry counters.",
        fields: STATS_FIELDS,
        expected_size_bytes: 24,
    },
    FfiPodStruct {
        name: "PackedViewportFrameV1",
        doc: "Double-buffered flat terminal grid snapshot.",
        fields: PTY_VIEWPORT_FIELDS,
        expected_size_bytes: 32,
    },
];

const WEBVIEW_PODS: &[FfiPodStruct] = &[
    FfiPodStruct {
        name: "SrxWebviewFrameHeaderV1",
        doc: "Versioned header for browser control-plane frames.",
        fields: FRAME_HEADER_FIELDS,
        expected_size_bytes: 32,
    },
    FfiPodStruct {
        name: "SrxWebviewErrorInfoV1",
        doc: "Structured error category and subcode pair.",
        fields: ERROR_INFO_FIELDS,
        expected_size_bytes: 16,
    },
    FfiPodStruct {
        name: "SrxWebviewStatsV1",
        doc: "Queue depth and dropped delta telemetry counters.",
        fields: STATS_FIELDS,
        expected_size_bytes: 24,
    },
    FfiPodStruct {
        name: "PackedBrowserViewportV1",
        doc: "Double-buffered flat browser viewport metadata.",
        fields: WEBVIEW_VIEWPORT_FIELDS,
        expected_size_bytes: 32,
    },
];

const KIT_PODS: &[FfiPodStruct] = &[
    FfiPodStruct {
        name: "SrxKitFrameHeaderV1",
        doc: "Versioned header for chat DAG control-plane frames.",
        fields: FRAME_HEADER_FIELDS,
        expected_size_bytes: 32,
    },
    FfiPodStruct {
        name: "SrxKitErrorInfoV1",
        doc: "Structured error category and subcode pair.",
        fields: ERROR_INFO_FIELDS,
        expected_size_bytes: 16,
    },
    FfiPodStruct {
        name: "SrxKitStatsV1",
        doc: "Queue depth and dropped delta telemetry counters.",
        fields: STATS_FIELDS,
        expected_size_bytes: 24,
    },
    FfiPodStruct {
        name: "PackedChatViewportV1",
        doc: "Double-buffered flat chat DAG viewport summary.",
        fields: KIT_VIEWPORT_FIELDS,
        expected_size_bytes: 32,
    },
];

const EDITOR_COMMANDS: &[FfiCommandOp] = &[
    FfiCommandOp {
        name: "CMD_NOOP",
        discriminant: 0x0000,
        doc: "No-op liveness probe.",
    },
    FfiCommandOp {
        name: "CMD_OPEN_BUFFER",
        discriminant: 0x0001,
        doc: "Load UTF-8 text into a new editor buffer.",
    },
    FfiCommandOp {
        name: "CMD_APPLY_EDIT",
        discriminant: 0x0002,
        doc: "Apply a byte-range edit and advance buffer_rev.",
    },
    FfiCommandOp {
        name: "CMD_SNAPSHOT_VIEWPORT",
        discriminant: 0x0003,
        doc: "Request a fresh PackedEditorViewportV1 snapshot.",
    },
];

const PTY_COMMANDS: &[FfiCommandOp] = &[
    FfiCommandOp {
        name: "CMD_NOOP",
        discriminant: 0x0000,
        doc: "No-op liveness probe.",
    },
    FfiCommandOp {
        name: "CMD_RESIZE",
        discriminant: 0x0001,
        doc: "Resize terminal grid rows and columns.",
    },
    FfiCommandOp {
        name: "CMD_FEED_BYTES",
        discriminant: 0x0002,
        doc: "Feed sanitized VT stream bytes into grid.",
    },
    FfiCommandOp {
        name: "CMD_SNAPSHOT_VIEWPORT",
        discriminant: 0x0003,
        doc: "Request a fresh PackedViewportFrameV1 snapshot.",
    },
];

const WEBVIEW_COMMANDS: &[FfiCommandOp] = &[
    FfiCommandOp {
        name: "CMD_NOOP",
        discriminant: 0x0000,
        doc: "No-op liveness probe.",
    },
    FfiCommandOp {
        name: "CMD_CHECK_EGRESS",
        discriminant: 0x0001,
        doc: "Check target host against fail-closed EgressGuard.",
    },
    FfiCommandOp {
        name: "CMD_PARSE_PREVIEW",
        discriminant: 0x0002,
        doc: "Parse bounded HTML or PDF preview metadata.",
    },
    FfiCommandOp {
        name: "CMD_SNAPSHOT_VIEWPORT",
        discriminant: 0x0003,
        doc: "Request a fresh PackedBrowserViewportV1 snapshot.",
    },
];

const KIT_COMMANDS: &[FfiCommandOp] = &[
    FfiCommandOp {
        name: "CMD_NOOP",
        discriminant: 0x0000,
        doc: "No-op liveness probe.",
    },
    FfiCommandOp {
        name: "CMD_APPEND_NODE",
        discriminant: 0x0001,
        doc: "Append a TrustLevel-tagged node into chat_dag.",
    },
    FfiCommandOp {
        name: "CMD_SNAPSHOT_REPLACE",
        discriminant: 0x0002,
        doc: "Replace active projection from an ordered snapshot.",
    },
    FfiCommandOp {
        name: "CMD_SNAPSHOT_VIEWPORT",
        discriminant: 0x0003,
        doc: "Request a fresh PackedChatViewportV1 snapshot.",
    },
];

const COMMON_EXT_TAGS: &[FfiTlvExtTag] = &[
    FfiTlvExtTag {
        name: "EXT_TRACE_SPAN",
        tag: 0x0001,
        must_understand: false,
        doc: "Optional parent span identifier bytes.",
    },
    FfiTlvExtTag {
        name: "EXT_POLICY_EPOCH",
        tag: EXT_TLV_MUST_UNDERSTAND | 0x0001,
        must_understand: true,
        doc: "Required policy epoch fence.",
    },
];

/// Built-in Core 4 post-`M3` dual-lane FFI schemas.
pub const BUILTIN_SCHEMAS: &[FfiEngineSchema] = &[
    FfiEngineSchema {
        id: "editor",
        c_prefix: "srx_editor",
        upper_prefix: "SRX_EDITOR",
        struct_prefix: "SrxEditor",
        header_name: "srx_editor_ffi.h",
        header_guard: "SRX_EDITOR_FFI_H",
        swift_module: "SrxEditorFFI",
        abi_version: 1,
        control_queue_cap: 256,
        pod_structs: EDITOR_PODS,
        commands: EDITOR_COMMANDS,
        ext_tags: COMMON_EXT_TAGS,
    },
    FfiEngineSchema {
        id: "pty",
        c_prefix: "srx_pty",
        upper_prefix: "SRX_PTY",
        struct_prefix: "SrxPty",
        header_name: "srx_pty_ffi.h",
        header_guard: "SRX_PTY_FFI_H",
        swift_module: "SrxPtyFFI",
        abi_version: 1,
        control_queue_cap: 256,
        pod_structs: PTY_PODS,
        commands: PTY_COMMANDS,
        ext_tags: COMMON_EXT_TAGS,
    },
    FfiEngineSchema {
        id: "webview",
        c_prefix: "srx_webview",
        upper_prefix: "SRX_WEBVIEW",
        struct_prefix: "SrxWebview",
        header_name: "srx_webview_ffi.h",
        header_guard: "SRX_WEBVIEW_FFI_H",
        swift_module: "SrxWebviewFFI",
        abi_version: 1,
        control_queue_cap: 128,
        pod_structs: WEBVIEW_PODS,
        commands: WEBVIEW_COMMANDS,
        ext_tags: COMMON_EXT_TAGS,
    },
    FfiEngineSchema {
        id: "kit",
        c_prefix: "srx_kit",
        upper_prefix: "SRX_KIT",
        struct_prefix: "SrxKit",
        header_name: "srx_kit_ffi.h",
        header_guard: "SRX_KIT_FFI_H",
        swift_module: "SrxKitFFI",
        abi_version: 1,
        control_queue_cap: 256,
        pod_structs: KIT_PODS,
        commands: KIT_COMMANDS,
        ext_tags: COMMON_EXT_TAGS,
    },
];

/// Looks up one built-in Core 4 schema by short ID (`editor`, `pty`, `webview`, `kit`).
pub fn builtin_schema(id: &str) -> Option<&'static FfiEngineSchema> {
    BUILTIN_SCHEMAS.iter().find(|s| s.id == id)
}

fn is_clean_ident(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Computes standard C11 natural struct size (including trailing alignment padding).
pub fn compute_c11_pod_size(fields: &[FfiPodField]) -> u32 {
    let mut offset: u32 = 0;
    let mut max_align: u32 = 1;
    for field in fields {
        let align = field.ty.align_bytes();
        let rem = offset % align;
        if rem != 0 {
            offset = offset.saturating_add(align - rem);
        }
        offset = offset.saturating_add(field.ty.size_bytes());
        if align > max_align {
            max_align = align;
        }
    }
    let rem = offset % max_align;
    if rem != 0 {
        offset = offset.saturating_add(max_align - rem);
    }
    offset
}

/// Validates schema identifiers, command uniqueness, TLV bits, and C11 POD layout sizes.
pub fn validate_schema(schema: &FfiEngineSchema) -> Result<(), String> {
    for (label, val) in [
        ("id", schema.id),
        ("c_prefix", schema.c_prefix),
        ("upper_prefix", schema.upper_prefix),
        ("struct_prefix", schema.struct_prefix),
        ("header_guard", schema.header_guard),
        ("swift_module", schema.swift_module),
    ] {
        if !is_clean_ident(val) {
            return Err(format!("Schema {} has invalid identifier '{val}'.", label));
        }
    }
    if schema.abi_version == 0 {
        return Err("Schema abi_version must be >= 1.".to_owned());
    }
    if schema.control_queue_cap == 0 {
        return Err("Schema control_queue_cap must be >= 1.".to_owned());
    }

    let mut seen_ops = BTreeSet::new();
    let mut seen_op_names = BTreeSet::new();
    for op in schema.commands {
        if !is_clean_ident(op.name) {
            return Err(format!("Invalid command name '{}'.", op.name));
        }
        if !seen_ops.insert(op.discriminant) {
            return Err(format!(
                "Duplicate command discriminant {:#06x} for '{}'.",
                op.discriminant, op.name
            ));
        }
        if !seen_op_names.insert(op.name) {
            return Err(format!("Duplicate command name '{}'.", op.name));
        }
    }

    let mut seen_tags = BTreeSet::new();
    for ext in schema.ext_tags {
        if !is_clean_ident(ext.name) {
            return Err(format!("Invalid TLV tag name '{}'.", ext.name));
        }
        let has_mu = (ext.tag & EXT_TLV_MUST_UNDERSTAND) != 0;
        if ext.must_understand != has_mu {
            return Err(format!(
                "TLV tag '{}' ({:#06x}) must_understand={} disagrees with EXT_TLV_MUST_UNDERSTAND bit.",
                ext.name, ext.tag, ext.must_understand
            ));
        }
        if !seen_tags.insert(ext.tag) {
            return Err(format!(
                "Duplicate TLV tag {:#06x} for '{}'.",
                ext.tag, ext.name
            ));
        }
    }

    for pod in schema.pod_structs {
        if !is_clean_ident(pod.name) {
            return Err(format!("Invalid POD struct name '{}'.", pod.name));
        }
        let mut seen_fields = BTreeSet::new();
        for f in pod.fields {
            if !is_clean_ident(f.name) {
                return Err(format!(
                    "Invalid field name '{}' in '{}'.",
                    f.name, pod.name
                ));
            }
            if !seen_fields.insert(f.name) {
                return Err(format!(
                    "Duplicate field name '{}' in '{}'.",
                    f.name, pod.name
                ));
            }
        }
        let actual = compute_c11_pod_size(pod.fields);
        if actual != pod.expected_size_bytes {
            return Err(format!(
                "POD struct '{}' expected_size_bytes={} does not match aligned C11 size {}.",
                pod.name, pod.expected_size_bytes, actual
            ));
        }
    }
    Ok(())
}

/// Emits a strict ISO C11 header with `_Static_assert` checks and the 8-symbol control plane.
pub fn emit_c11_header(schema: &FfiEngineSchema) -> Result<String, String> {
    validate_schema(schema)?;
    let up = schema.upper_prefix;
    let p = schema.c_prefix;
    let sp = schema.struct_prefix;
    let mut out = String::new();
    out.push_str(&format!(
        "/* Generated by `cargo xtask ffi-header emit {} --c11`. Do not edit by hand. */\n",
        schema.id
    ));
    out.push_str(&format!("#ifndef {}\n", schema.header_guard));
    out.push_str(&format!("#define {}\n\n", schema.header_guard));
    out.push_str("#include <stddef.h>\n#include <stdint.h>\n\n");
    out.push_str("#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");

    out.push_str(&format!(
        "#define {up}_ABI_VERSION {}u\n",
        schema.abi_version
    ));
    out.push_str(&format!(
        "#define {up}_FRAME_MAGIC 0x{FFI_FRAME_MAGIC:08X}u\n"
    ));
    out.push_str(&format!(
        "#define {up}_CONTROL_QUEUE_CAP {}u\n",
        schema.control_queue_cap
    ));
    out.push_str(&format!(
        "#define {up}_EXT_TLV_MUST_UNDERSTAND 0x{EXT_TLV_MUST_UNDERSTAND:04X}u\n\n"
    ));

    out.push_str("/* Control-plane status codes. */\n");
    for &(name, code, doc) in FFI_STATUS_CODES {
        out.push_str(&format!("/* {doc} */\n#define {up}_{name} ({code})\n"));
    }
    out.push('\n');

    out.push_str("/* Append-only uint16_t command opcodes. */\n");
    for op in schema.commands {
        out.push_str(&format!(
            "/* {} */\n#define {up}_{} 0x{:04X}u\n",
            op.doc, op.name, op.discriminant
        ));
    }
    out.push('\n');

    out.push_str("/* Append-only TLV extension tags. */\n");
    for ext in schema.ext_tags {
        out.push_str(&format!(
            "/* {} */\n#define {up}_{} 0x{:04X}u\n",
            ext.doc, ext.name, ext.tag
        ));
    }
    out.push('\n');

    for pod in schema.pod_structs {
        out.push_str(&format!(
            "/* {} */\ntypedef struct {} {{\n",
            pod.doc, pod.name
        ));
        for f in pod.fields {
            if let Some(len) = f.ty.is_fixed_array() {
                out.push_str(&format!("    {} {}[{}];\n", f.ty.c_type(), f.name, len));
            } else {
                out.push_str(&format!("    {} {};\n", f.ty.c_type(), f.name));
            }
        }
        out.push_str(&format!("}} {};\n", pod.name));
        out.push_str("#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L\n");
        out.push_str(&format!(
            "_Static_assert(sizeof({}) == {}u, \"{} layout mismatch\");\n",
            pod.name, pod.expected_size_bytes, pod.name
        ));
        out.push_str("#endif\n\n");
    }

    out.push_str(
        "/* Namespaced 8-symbol dual-lane control plane (fixed-width integers only). */\n",
    );
    out.push_str(&format!("uint32_t {p}_abi_version(void);\n"));
    out.push_str(&format!("uint64_t {p}_create(void);\n"));
    out.push_str(&format!("int32_t {p}_destroy(uint64_t handle);\n"));
    out.push_str(&format!(
        "int32_t {p}_send_frame(\n    uint64_t handle,\n    const uint8_t *ptr,\n    uint32_t len,\n    uint8_t **out_ptr,\n    uint32_t *out_len);\n"
    ));
    out.push_str(&format!(
        "int32_t {p}_poll_event(\n    uint64_t handle,\n    uint8_t **out_ptr,\n    uint32_t *out_len);\n"
    ));
    out.push_str(&format!(
        "int32_t {p}_stats(\n    uint64_t handle,\n    {sp}StatsV1 *out_stats);\n"
    ));
    out.push_str(&format!(
        "int32_t {p}_last_error(\n    uint64_t handle,\n    {sp}ErrorInfoV1 *out_err,\n    uint8_t **out_msg_ptr,\n    uint32_t *out_msg_len);\n"
    ));
    out.push_str(&format!(
        "void {p}_free_buf(uint8_t *ptr, uint32_t len);\n\n"
    ));

    out.push_str("#ifdef __cplusplus\n}\n#endif\n\n");
    out.push_str(&format!("#endif /* {} */\n", schema.header_guard));
    Ok(out)
}

fn upper_snake_to_camel(raw: &str) -> String {
    let mut out = String::new();
    for (idx, part) in raw.to_ascii_lowercase().split('_').enumerate() {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            if idx == 0 {
                out.push(first);
            } else {
                out.push(first.to_ascii_uppercase());
            }
            out.push_str(chars.as_str());
        }
    }
    out
}

/// Emits a self-contained Swift 6-compatible frame/TLV codec with `EXT_TLV_MUST_UNDERSTAND`.
pub fn emit_swift_codec(schema: &FfiEngineSchema) -> Result<String, String> {
    validate_schema(schema)?;
    let mut out = String::new();
    out.push_str(&format!(
        "// Generated by `cargo xtask ffi-header emit {} --swift`. Do not edit by hand.\n",
        schema.id
    ));
    out.push_str("import Foundation\n\n");
    out.push_str(&format!("public enum {}Codec {{\n", schema.struct_prefix));
    out.push_str(&format!(
        "    public static let abiVersion: UInt32 = {}\n",
        schema.abi_version
    ));
    out.push_str(&format!(
        "    public static let frameMagic: UInt32 = 0x{FFI_FRAME_MAGIC:08X}\n"
    ));
    out.push_str(&format!(
        "    public static let controlQueueCap: UInt32 = {}\n",
        schema.control_queue_cap
    ));
    out.push_str(&format!(
        "    public static let extTlvMustUnderstand: UInt16 = 0x{EXT_TLV_MUST_UNDERSTAND:04X}\n\n"
    ));

    out.push_str("    public enum StatusCode: Int32, Sendable {\n");
    for &(name, code, _) in FFI_STATUS_CODES {
        out.push_str(&format!(
            "        case {} = {code}\n",
            upper_snake_to_camel(name)
        ));
    }
    out.push_str("    }\n\n");

    out.push_str("    public enum CommandOp: UInt16, Sendable {\n");
    for op in schema.commands {
        let stripped = op.name.strip_prefix("CMD_").unwrap_or(op.name);
        out.push_str(&format!(
            "        case {} = 0x{:04X}\n",
            upper_snake_to_camel(stripped),
            op.discriminant
        ));
    }
    out.push_str("    }\n\n");

    out.push_str("    public struct TlvExtension: Equatable, Sendable {\n");
    out.push_str("        public let tag: UInt16\n        public let value: Data\n");
    out.push_str(
        "        public init(tag: UInt16, value: Data) {\n            self.tag = tag\n            self.value = value\n        }\n    }\n\n",
    );
    out.push_str("    public struct DecodedFrame: Equatable, Sendable {\n");
    out.push_str("        public let opcode: UInt16\n        public let flags: UInt16\n");
    out.push_str("        public let traceId: Data\n        public let payload: Data\n");
    out.push_str("        public let extensions: [TlvExtension]\n    }\n\n");

    out.push_str("    public enum CodecError: Error, Equatable {\n");
    out.push_str("        case truncated\n        case badMagic\n");
    out.push_str(
        "        case badVersion\n        case unknownRequiredExtension(UInt16)\n    }\n\n",
    );

    out.push_str(
        "    public static func encodeFrame(\n        opcode: CommandOp,\n        flags: UInt16 = 0,\n        traceId: Data,\n        payload: Data,\n        extensions: [TlvExtension] = []\n    ) -> Data {\n",
    );
    out.push_str("        var buf = Data()\n");
    out.push_str("        appendLE32(&buf, frameMagic)\n");
    out.push_str("        appendLE32(&buf, abiVersion)\n");
    out.push_str("        appendLE16(&buf, opcode.rawValue)\n");
    out.push_str("        appendLE16(&buf, flags)\n");
    out.push_str("        appendLE32(&buf, UInt32(payload.count))\n");
    out.push_str("        let paddedTrace = traceId.prefix(16)\n");
    out.push_str("        buf.append(paddedTrace)\n");
    out.push_str("        if paddedTrace.count < 16 { buf.append(Data(repeating: 0, count: 16 - paddedTrace.count)) }\n");
    out.push_str("        buf.append(payload)\n");
    out.push_str("        for ext in extensions {\n");
    out.push_str("            appendLE16(&buf, ext.tag)\n");
    out.push_str("            appendLE16(&buf, UInt16(ext.value.count))\n");
    out.push_str("            buf.append(ext.value)\n        }\n");
    out.push_str("        return buf\n    }\n\n");

    out.push_str("    public static func decodeFrame(_ data: Data, knownTags: Set<UInt16> = []) throws -> DecodedFrame {\n");
    out.push_str("        guard data.count >= 32 else { throw CodecError.truncated }\n");
    out.push_str("        let magic = readLE32(data, 0)\n");
    out.push_str("        guard magic == frameMagic else { throw CodecError.badMagic }\n");
    out.push_str("        let ver = readLE32(data, 4)\n");
    out.push_str("        guard ver == abiVersion else { throw CodecError.badVersion }\n");
    out.push_str("        let opcode = readLE16(data, 8)\n");
    out.push_str("        let flags = readLE16(data, 10)\n");
    out.push_str("        let payloadLen = Int(readLE32(data, 12))\n");
    out.push_str(
        "        guard 32 + payloadLen <= data.count else { throw CodecError.truncated }\n",
    );
    out.push_str("        let traceId = data.subdata(in: 16..<32)\n");
    out.push_str("        let payload = data.subdata(in: 32..<(32 + payloadLen))\n");
    out.push_str("        var cursor = 32 + payloadLen\n");
    out.push_str("        var exts: [TlvExtension] = []\n");
    out.push_str("        while cursor < data.count {\n");
    out.push_str(
        "            guard cursor + 4 <= data.count else { throw CodecError.truncated }\n",
    );
    out.push_str("            let tag = readLE16(data, cursor)\n");
    out.push_str("            let len = Int(readLE16(data, cursor + 2))\n");
    out.push_str("            cursor += 4\n");
    out.push_str(
        "            guard cursor + len <= data.count else { throw CodecError.truncated }\n",
    );
    out.push_str(
        "            if (tag & extTlvMustUnderstand) != 0 && !knownTags.contains(tag) {\n",
    );
    out.push_str("                throw CodecError.unknownRequiredExtension(tag)\n            }\n");
    out.push_str("            exts.append(TlvExtension(tag: tag, value: data.subdata(in: cursor..<(cursor + len))))\n");
    out.push_str("            cursor += len\n        }\n");
    out.push_str("        return DecodedFrame(opcode: opcode, flags: flags, traceId: traceId, payload: payload, extensions: exts)\n    }\n\n");

    out.push_str("    private static func appendLE16(_ data: inout Data, _ v: UInt16) {\n");
    out.push_str("        var le = v.littleEndian\n        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }\n    }\n");
    out.push_str("    private static func appendLE32(_ data: inout Data, _ v: UInt32) {\n");
    out.push_str("        var le = v.littleEndian\n        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }\n    }\n");
    out.push_str("    private static func readLE16(_ data: Data, _ offset: Int) -> UInt16 {\n");
    out.push_str("        UInt16(data[data.startIndex + offset]) | (UInt16(data[data.startIndex + offset + 1]) << 8)\n    }\n");
    out.push_str("    private static func readLE32(_ data: Data, _ offset: Int) -> UInt32 {\n");
    out.push_str("        readLE16(data, offset) |> { UInt32($0) } | (UInt32(readLE16(data, offset + 2)) << 16)\n    }\n");
    out.push_str("}\n");
    // Replace non-standard Swift pipe operator with valid expression.
    Ok(out.replace(
        "readLE16(data, offset) |> { UInt32($0) } | (UInt32(readLE16(data, offset + 2)) << 16)",
        "UInt32(readLE16(data, offset)) | (UInt32(readLE16(data, offset + 2)) << 16)",
    ))
}

/// Emits a Clang `module.modulemap` exposing the generated C11 header to Swift.
pub fn emit_modulemap(schema: &FfiEngineSchema) -> String {
    format!(
        "module {} {{\n    header \"{}\"\n    export *\n}}\n",
        schema.swift_module, schema.header_name
    )
}

fn check_golden_file(repo_root: &Path, rel: &str, expected: &str) -> Result<(), String> {
    let path = repo_root.join(rel);
    let meta =
        fs::symlink_metadata(&path).map_err(|e| format!("Cannot inspect golden {rel}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Golden file '{rel}' must be a regular non-symlink file."
        ));
    }
    let actual = fs::read_to_string(&path).map_err(|e| format!("Cannot read {rel}: {e}"))?;
    if actual != expected {
        return Err(format!(
            "Golden FFI artifact drift detected in '{rel}'. Re-emit with `cargo xtask ffi-header emit`."
        ));
    }
    Ok(())
}

/// CLI entrypoint for `cargo xtask ffi-header <list|emit|check>`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            for s in BUILTIN_SCHEMAS {
                println!("{}", s.id);
            }
            Ok(())
        }
        Some("emit") => {
            let Some(id) = args.get(1) else {
                return Err("Usage: cargo xtask ffi-header emit <editor|pty|webview|kit> [--c11|--swift|--modulemap]".to_owned());
            };
            let schema = builtin_schema(id).ok_or_else(|| format!("Unknown FFI schema '{id}'."))?;
            let mode = args.get(2).map(String::as_str).unwrap_or("--c11");
            let text = match mode {
                "--c11" => emit_c11_header(schema)?,
                "--swift" => emit_swift_codec(schema)?,
                "--modulemap" => emit_modulemap(schema),
                other => return Err(format!("Unknown emit format '{other}'.")),
            };
            print!("{text}");
            Ok(())
        }
        Some("check") => {
            let Some(id) = args.get(1) else {
                return Err("Usage: cargo xtask ffi-header check <id> --c11-path <path> [--swift-path <path>]".to_owned());
            };
            let schema = builtin_schema(id).ok_or_else(|| format!("Unknown FFI schema '{id}'."))?;
            let mut c11_path: Option<&str> = None;
            let mut swift_path: Option<&str> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--c11-path" => {
                        c11_path = Some(
                            args.get(i + 1)
                                .map(String::as_str)
                                .ok_or("Missing value for --c11-path.")?,
                        );
                        i += 2;
                    }
                    "--swift-path" => {
                        swift_path = Some(
                            args.get(i + 1)
                                .map(String::as_str)
                                .ok_or("Missing value for --swift-path.")?,
                        );
                        i += 2;
                    }
                    other => return Err(format!("Unknown check argument '{other}'.")),
                }
            }
            let mut checked = 0usize;
            if let Some(rel) = c11_path {
                check_golden_file(repo_root, rel, &emit_c11_header(schema)?)?;
                checked += 1;
            }
            if let Some(rel) = swift_path {
                check_golden_file(repo_root, rel, &emit_swift_codec(schema)?)?;
                checked += 1;
            }
            if checked == 0 {
                return Err("Pass --c11-path and/or --swift-path to ffi-header check.".to_owned());
            }
            println!("OK: ffi-header check passed for '{id}' ({checked} file(s)).");
            Ok(())
        }
        Some(other) => Err(format!(
            "Unknown ffi-header subcommand '{other}' (expected list, emit, or check)."
        )),
        None => Err("Usage: cargo xtask ffi-header <list|emit|check> [args...]".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_schemas_validate_and_emit_all_targets() -> Result<(), String> {
        for schema in BUILTIN_SCHEMAS {
            validate_schema(schema)?;
            let c11 = emit_c11_header(schema)?;
            assert!(c11.contains(&format!("{}_abi_version(void);", schema.c_prefix)));
            assert!(c11.contains(&format!("{}_stats(", schema.c_prefix)));
            assert!(c11.contains("ERR_BACKPRESSURE"));
            assert!(!c11.contains("size_t"));
            assert!(!c11.contains("usize"));

            let swift = emit_swift_codec(schema)?;
            assert!(swift.contains("errBackpressure"));
            assert!(swift.contains("unknownRequiredExtension"));
            assert!(swift.contains("extTlvMustUnderstand: UInt16 = 0x8000"));
            assert!(!swift.contains("|>"));

            let mm = emit_modulemap(schema);
            assert!(mm.contains(schema.swift_module));
            assert!(mm.contains(schema.header_name));
        }
        Ok(())
    }

    #[test]
    fn validate_schema_catches_duplicates_tlv_bits_and_size_mismatch() {
        let dup_ops: &[FfiCommandOp] = &[
            FfiCommandOp {
                name: "CMD_A",
                discriminant: 1,
                doc: "a",
            },
            FfiCommandOp {
                name: "CMD_B",
                discriminant: 1,
                doc: "b",
            },
        ];
        let mut s = BUILTIN_SCHEMAS[0];
        s.commands = dup_ops;
        assert!(validate_schema(&s).is_err());

        let bad_tlv: &[FfiTlvExtTag] = &[FfiTlvExtTag {
            name: "EXT_BAD",
            tag: 0x0002,
            must_understand: true,
            doc: "missing bit",
        }];
        let mut s2 = BUILTIN_SCHEMAS[0];
        s2.ext_tags = bad_tlv;
        assert!(validate_schema(&s2).is_err());

        let bad_pods: &[FfiPodStruct] = &[FfiPodStruct {
            name: "BadPod",
            doc: "wrong size",
            fields: ERROR_INFO_FIELDS,
            expected_size_bytes: 99,
        }];
        let mut s3 = BUILTIN_SCHEMAS[0];
        s3.pod_structs = bad_pods;
        assert!(validate_schema(&s3).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn emitted_c11_headers_pass_cc_strict_syntax_check() -> Result<(), String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let Ok(probe) = Command::new("cc").arg("--version").output() else {
            return Ok(());
        };
        if !probe.status.success() {
            return Ok(());
        }
        for schema in BUILTIN_SCHEMAS {
            let hdr = emit_c11_header(schema)?;
            let mut child = Command::new("cc")
                .args([
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsyntax-only",
                    "-x",
                    "c",
                    "-",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn cc: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(hdr.as_bytes())
                    .map_err(|e| format!("write header to cc: {e}"))?;
            }
            let output = child
                .wait_with_output()
                .map_err(|e| format!("wait cc: {e}"))?;
            assert!(
                output.status.success(),
                "cc failed for {}: {}",
                schema.id,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(())
    }
}
