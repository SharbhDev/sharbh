//! Scalar-only linear-memory C-ABI exports for [`WebEditorIsland`] and [`WebClientRuntime`].
//!
//! Matches the `srx-arcade-sys` scratch-buffer pattern: zero caller pointer dereferences,
//! zero `unsafe` blocks, and zero browser persistence APIs (`FF-185`).

use crate::wasm_client::{WEB_MAX_EDITABLE_BYTES, WebClientRuntime, WebEditorIsland};
use serde::Serialize;
use std::ptr;
use std::sync::Mutex;

/// Monotonic ABI version for `srx_web_editor_*` exports.
pub const WEB_EDITOR_ABI_VERSION: u32 = 1;

/// Maximum input scratch buffer allocation in bytes (`4 MiB`).
pub const MAX_WASM_IO_BYTES: usize = WEB_MAX_EDITABLE_BYTES as usize;

/// Operation succeeded.
pub const RC_OK: u32 = 0;
/// Host or editor island is not initialized.
pub const RC_UNINIT: u32 = 1;
/// Input slice is not valid UTF-8.
pub const RC_INVALID_UTF8: u32 = 2;
/// Requested buffer length exceeds [`MAX_WASM_IO_BYTES`].
pub const RC_TOO_LARGE: u32 = 3;
/// Requested slice length overflows or exceeds the prepared input buffer.
pub const RC_OUT_OF_RANGE: u32 = 4;
/// Buffer mutation, undo, or redo returned an error.
pub const RC_EDIT_FAILED: u32 = 5;
/// Regular expression compilation or replacement returned an error.
pub const RC_REGEX_ERROR: u32 = 6;
/// Host mutex is poisoned; call [`srx_web_editor_reset`] to recover.
pub const RC_POISONED: u32 = 7;
/// Operation completed with no state change.
pub const RC_NO_CHANGE: u32 = 8;
/// Output JSON serialization failed.
pub const RC_SERIALIZE_ERROR: u32 = 9;

/// Status bit: [`WebEditorIsland`] is initialized.
pub const STATUS_ISLAND_INIT: u32 = 1 << 0;
/// Status bit: active buffer has unsaved edits.
pub const STATUS_ISLAND_DIRTY: u32 = 1 << 1;
/// Status bit: active buffer exceeds editable/full-analysis thresholds.
pub const STATUS_LARGE_FILE_MODE: u32 = 1 << 2;
/// Status bit: distraction-free view mode is enabled.
pub const STATUS_DISTRACTION_FREE: u32 = 1 << 3;
/// Status bit: [`WebClientRuntime`] is initialized.
pub const STATUS_RUNTIME_INIT: u32 = 1 << 4;

#[derive(Default)]
struct WasmEditorHost {
    island: Option<WebEditorIsland>,
    runtime: Option<WebClientRuntime>,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    last_count: u32,
}

#[derive(Serialize)]
struct RuntimeInitJson {
    breakpoint: String,
    backend: String,
    tv_mode: bool,
    morph_profile: String,
}

#[derive(Serialize)]
struct GotoParsedJson {
    file_query: String,
    symbol: Option<String>,
    line: Option<u32>,
    col: Option<u32>,
    word: Option<String>,
    workspace_word: bool,
}

static HOST: Mutex<Option<WasmEditorHost>> = Mutex::new(None);

fn with_host<T>(fallback: T, f: impl FnOnce(&mut WasmEditorHost) -> T) -> T {
    match HOST.lock() {
        Ok(mut guard) => match guard.as_mut() {
            Some(host) => f(host),
            None => fallback,
        },
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = None;
            fallback
        }
    }
}

fn slice_checked_utf8(in_buf: &[u8], start: usize, len: u32) -> Result<&str, u32> {
    let len_usize = usize::try_from(len).map_err(|_| RC_OUT_OF_RANGE)?;
    let end = start.checked_add(len_usize).ok_or(RC_OUT_OF_RANGE)?;
    let slice = in_buf.get(start..end).ok_or(RC_OUT_OF_RANGE)?;
    std::str::from_utf8(slice).map_err(|_| RC_INVALID_UTF8)
}

fn write_error_out(host: &mut WasmEditorHost, msg: String) {
    host.out_buf = msg.into_bytes();
    host.last_count = 0;
}

/// Parses `in_buf` UTF-8 Markdown into a compact JSON `BlockTree` summary (`WEB_EDITOR_ABI_VERSION = 1`).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_outliner_parse() -> u32 {
    #[derive(Serialize)]
    struct ParseSummary {
        grammar: &'static str,
        raw_fallback: bool,
        block_count: usize,
        task_count: usize,
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(text) = std::str::from_utf8(&host.in_buf) else {
        return RC_INVALID_UTF8;
    };
    let tree = srx_editor::outliner::parse_outliner("journals/active.md", true, text);
    let grammar = match tree.grammar {
        srx_editor::outliner::DocumentGrammar::BulletOutliner => "bullet",
        srx_editor::outliner::DocumentGrammar::ProseSections => "prose",
        srx_editor::outliner::DocumentGrammar::OrgOutliner => "org",
    };
    let task_count = tree
        .blocks
        .iter()
        .filter(|b| b.task_state.is_some())
        .count();
    let summary = ParseSummary {
        grammar,
        raw_fallback: tree.raw_fallback,
        block_count: tree.blocks.len(),
        task_count,
    };
    match serde_json::to_vec(&summary) {
        Ok(bytes) => {
            host.last_count = u32::try_from(summary.block_count).unwrap_or(u32::MAX);
            host.out_buf = bytes;
            RC_OK
        }
        Err(_) => RC_SERIALIZE_ERROR,
    }
}

/// Applies one lossless outliner edit (`0` = indent, `1` = outdent, `2` = toggle task) to `in_buf`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_outliner_apply_edit(op_kind: u32, block_idx: u32) -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(text) = std::str::from_utf8(&host.in_buf) else {
        return RC_INVALID_UTF8;
    };
    let idx = block_idx as usize;
    let tree = srx_editor::outliner::parse_outliner("journals/active.md", true, text);
    if idx >= tree.blocks.len() {
        return RC_OUT_OF_RANGE;
    }
    let maybe_edit = match op_kind {
        0 => srx_editor::outliner::indent_block_edit(&tree, idx),
        1 => srx_editor::outliner::outdent_block_edit(text, &tree, idx),
        2 => srx_editor::outliner::toggle_task_edit(text, &tree, idx),
        _ => return RC_EDIT_FAILED,
    };
    let Some(edit) = maybe_edit else {
        return RC_NO_CHANGE;
    };
    let start = edit.range.start.0 as usize;
    let end = edit.range.end.0 as usize;
    if start > end
        || end > text.len()
        || !text.is_char_boundary(start)
        || !text.is_char_boundary(end)
    {
        return RC_OUT_OF_RANGE;
    }
    let mut next = text.to_owned();
    next.replace_range(start..end, &edit.replacement);
    host.last_count = u32::try_from(next.len()).unwrap_or(u32::MAX);
    host.out_buf = next.into_bytes();
    RC_OK
}

/// Renders `in_buf` blocks via `live_preview_for_block` into a compact JSON string array.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_outliner_render_spans(focused_block: u32, raw_mode: u32) -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(text) = std::str::from_utf8(&host.in_buf) else {
        return RC_INVALID_UTF8;
    };
    let tree = srx_editor::outliner::parse_outliner("journals/active.md", true, text);
    let focus_idx = focused_block as usize;
    let raw = raw_mode != 0;
    let lines: Vec<String> = tree
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| {
            match srx_editor::outliner::live_preview_for_block(text, b, i == focus_idx, raw) {
                srx_editor::outliner::BlockPreview::Raw(s) => s.to_owned(),
                srx_editor::outliner::BlockPreview::Rendered(spans) => {
                    let mut out = String::new();
                    for sp in spans {
                        match sp {
                            srx_editor::outliner::InlineSpan::Text(s)
                            | srx_editor::outliner::InlineSpan::Bold(s)
                            | srx_editor::outliner::InlineSpan::Italic(s)
                            | srx_editor::outliner::InlineSpan::Code(s)
                            | srx_editor::outliner::InlineSpan::Url(s)
                            | srx_editor::outliner::InlineSpan::WikiLink(s)
                            | srx_editor::outliner::InlineSpan::Tag(s)
                            | srx_editor::outliner::InlineSpan::BlockRef(s)
                            | srx_editor::outliner::InlineSpan::EmbedCode(s)
                            | srx_editor::outliner::InlineSpan::EmbedThread(s)
                            | srx_editor::outliner::InlineSpan::EmbedTerminal(s) => out.push_str(s),
                        }
                    }
                    out
                }
            }
        })
        .collect();
    match serde_json::to_vec(&lines) {
        Ok(bytes) => {
            host.last_count = u32::try_from(lines.len()).unwrap_or(u32::MAX);
            host.out_buf = bytes;
            RC_OK
        }
        Err(_) => RC_SERIALIZE_ERROR,
    }
}

/// Returns the ABI version of the `srx_web_editor_*` interface.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_abi_version() -> u32 {
    WEB_EDITOR_ABI_VERSION
}

/// Clears all host state and recovers from a poisoned mutex.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_reset() -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = None;
    HOST.clear_poison();
    RC_OK
}

/// Reserves `byte_len` bytes in the host input scratch buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_in_prepare(byte_len: u32) -> u32 {
    let Ok(len) = usize::try_from(byte_len) else {
        return RC_TOO_LARGE;
    };
    if len > MAX_WASM_IO_BYTES {
        return RC_TOO_LARGE;
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    host.in_buf.resize(len, 0);
    RC_OK
}

/// Returns a mutable pointer to the prepared input scratch buffer, or null when empty.
// SAFETY: Returns a pointer into `HOST.in_buf` linear memory valid until the next `in_prepare` or `reset`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_in_ptr() -> *mut u8 {
    with_host(ptr::null_mut(), |host| {
        if host.in_buf.is_empty() {
            ptr::null_mut()
        } else {
            host.in_buf.as_mut_ptr()
        }
    })
}

/// Returns the byte length of the prepared input scratch buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_in_len() -> u32 {
    with_host(0, |host| u32::try_from(host.in_buf.len()).unwrap_or(0))
}

/// Returns a const pointer to the output scratch buffer, or null when empty.
// SAFETY: Returns a pointer into `HOST.out_buf` linear memory valid until the next mutating ABI call.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_out_ptr() -> *const u8 {
    with_host(ptr::null(), |host| {
        if host.out_buf.is_empty() {
            ptr::null()
        } else {
            host.out_buf.as_ptr()
        }
    })
}

/// Returns the byte length of the output scratch buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_out_len() -> u32 {
    with_host(0, |host| u32::try_from(host.out_buf.len()).unwrap_or(0))
}

/// Returns the scalar count recorded by the most recent editor query or operation.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_last_count() -> u32 {
    with_host(0, |host| host.last_count)
}

/// Initializes [`WebClientRuntime`] and writes its JSON summary to the output buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_init_runtime(
    width_px: u32,
    height_px: u32,
    webgpu_available: u32,
    tv_mode: u32,
) -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let runtime = WebClientRuntime::new(width_px, height_px, webgpu_available != 0, tv_mode != 0);
    let summary = RuntimeInitJson {
        breakpoint: format!("{:?}", runtime.breakpoint),
        backend: format!("{:?}", runtime.failover.backend),
        tv_mode: runtime.tv_focus.is_some(),
        morph_profile: format!("{:?}", runtime.effect_intent.profile),
    };
    host.runtime = Some(runtime);
    match serde_json::to_vec(&summary) {
        Ok(json) => {
            host.last_count = u32::try_from(json.len()).unwrap_or(u32::MAX);
            host.out_buf = json;
            RC_OK
        }
        Err(err) => {
            write_error_out(host, err.to_string());
            RC_SERIALIZE_ERROR
        }
    }
}

/// Opens a UTF-8 buffer from `in_buf[..path_len]` and `in_buf[path_len..path_len + text_len]`.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_open(path_len: u32, text_len: u32) -> u32 {
    let Some(total) = path_len.checked_add(text_len) else {
        return RC_OUT_OF_RANGE;
    };
    with_host(RC_UNINIT, |host| {
        let Ok(total_usize) = usize::try_from(total) else {
            return RC_OUT_OF_RANGE;
        };
        if total_usize > host.in_buf.len() {
            return RC_OUT_OF_RANGE;
        }
        let path = match slice_checked_utf8(&host.in_buf, 0, path_len) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let path_usize = match usize::try_from(path_len) {
            Ok(n) => n,
            Err(_) => return RC_OUT_OF_RANGE,
        };
        let text = match slice_checked_utf8(&host.in_buf, path_usize, text_len) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        host.island = Some(WebEditorIsland::open_text(path, text));
        host.out_buf.clear();
        host.last_count = 0;
        RC_OK
    })
}

/// Inserts UTF-8 text from `in_buf[..text_len]` at the active caret.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_insert(text_len: u32) -> u32 {
    with_host(RC_UNINIT, |host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let text = match slice_checked_utf8(&host.in_buf, 0, text_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.insert_text(&text) {
            Ok(()) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(text.len()).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Expands a UTF-8 snippet template from `in_buf` at the active caret and stores tabstop count.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_expand_snippet() -> u32 {
    with_host(RC_UNINIT, |host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let template = match std::str::from_utf8(&host.in_buf) {
            Ok(s) => s.to_owned(),
            Err(_) => return RC_INVALID_UTF8,
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.expand_snippet_template(&template) {
            Ok(tabstops) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(tabstops).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Undoes the active edit transaction.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_undo() -> u32 {
    with_host(RC_UNINIT, |host| {
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.undo() {
            Ok(true) => RC_OK,
            Ok(false) => RC_NO_CHANGE,
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Redoes the active edit transaction.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_redo() -> u32 {
    with_host(RC_UNINIT, |host| {
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.redo() {
            Ok(true) => RC_OK,
            Ok(false) => RC_NO_CHANGE,
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Steps back one cursor selection snapshot without changing text.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_soft_undo() -> u32 {
    with_host(RC_UNINIT, |host| {
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        if island.soft_undo() {
            RC_OK
        } else {
            RC_NO_CHANGE
        }
    })
}

/// Steps forward one cursor selection snapshot without changing text.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_soft_redo() -> u32 {
    with_host(RC_UNINIT, |host| {
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        if island.soft_redo() {
            RC_OK
        } else {
            RC_NO_CHANGE
        }
    })
}

/// Toggles a bookmark on `line` and stores `1` (inserted) or `0` (removed) in `last_count`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_toggle_bookmark(line: u32) -> u32 {
    with_host(RC_UNINIT, |host| {
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        let inserted = island.toggle_bookmark(line);
        host.last_count = u32::from(inserted);
        RC_OK
    })
}

/// Runs linear-time regex find using `in_buf[..pattern_len]` and stores the match count.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_find_regex(pattern_len: u32, case_sensitive: u32) -> u32 {
    with_host(RC_UNINIT, |host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let pattern = match slice_checked_utf8(&host.in_buf, 0, pattern_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_ref() else {
            return RC_UNINIT;
        };
        match island.find_regex(&pattern, case_sensitive != 0) {
            Ok(count) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(count).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_REGEX_ERROR
            }
        }
    })
}

/// Runs linear-time regex replace-all from `in_buf` and stores the replacement count.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_replace_regex_all(
    pattern_len: u32,
    replacement_len: u32,
    case_sensitive: u32,
) -> u32 {
    let Some(total) = pattern_len.checked_add(replacement_len) else {
        return RC_OUT_OF_RANGE;
    };
    with_host(RC_UNINIT, |host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let Ok(total_usize) = usize::try_from(total) else {
            return RC_OUT_OF_RANGE;
        };
        if total_usize > host.in_buf.len() {
            return RC_OUT_OF_RANGE;
        }
        let pattern = match slice_checked_utf8(&host.in_buf, 0, pattern_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let pat_usize = match usize::try_from(pattern_len) {
            Ok(n) => n,
            Err(_) => return RC_OUT_OF_RANGE,
        };
        let replacement = match slice_checked_utf8(&host.in_buf, pat_usize, replacement_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.replace_regex_all(&pattern, &replacement, case_sensitive != 0) {
            Ok(count) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(count).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_REGEX_ERROR
            }
        }
    })
}

/// Parses a compound Goto Anything query from `in_buf[..query_len]` into JSON in `out_buf`.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_parse_goto(query_len: u32) -> u32 {
    with_host(RC_UNINIT, |host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let query = match slice_checked_utf8(&host.in_buf, 0, query_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_ref() else {
            return RC_UNINIT;
        };
        let parsed = island.parse_goto_anything(&query, |p| p == island.rel_path);
        let dto = GotoParsedJson {
            file_query: parsed.file_query,
            symbol: parsed.symbol,
            line: parsed.line,
            col: parsed.col,
            word: parsed.word,
            workspace_word: parsed.workspace_word,
        };
        match serde_json::to_vec(&dto) {
            Ok(json) => {
                host.last_count = u32::try_from(json.len()).unwrap_or(u32::MAX);
                host.out_buf = json;
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_SERIALIZE_ERROR
            }
        }
    })
}

/// Copies the active buffer UTF-8 bytes into `out_buf` and stores its length in `last_count`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_read_text() -> u32 {
    with_host(RC_UNINIT, |host| {
        let Some(island) = host.island.as_ref() else {
            return RC_UNINIT;
        };
        let bytes = island.text().into_bytes();
        host.last_count = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        host.out_buf = bytes;
        RC_OK
    })
}

/// Returns the 5-bit host status mask (`0` when uninitialized or poisoned).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_status_flags() -> u32 {
    with_host(0, |host| {
        let mut flags = 0_u32;
        if let Some(island) = host.island.as_ref() {
            flags |= STATUS_ISLAND_INIT;
            if island.dirty {
                flags |= STATUS_ISLAND_DIRTY;
            }
            if island.is_large_file_mode() {
                flags |= STATUS_LARGE_FILE_MODE;
            }
            if island.distraction_free {
                flags |= STATUS_DISTRACTION_FREE;
            }
        }
        if host.runtime.is_some() {
            flags |= STATUS_RUNTIME_INIT;
        }
        flags
    })
}

/// Safe Rust helper that writes `bytes` into the host input scratch buffer.
pub fn wasm_abi_write_input(bytes: &[u8]) -> u32 {
    if bytes.len() > MAX_WASM_IO_BYTES {
        return RC_TOO_LARGE;
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    host.in_buf.clear();
    host.in_buf.extend_from_slice(bytes);
    RC_OK
}

/// Safe Rust helper that clones the current host output scratch buffer.
pub fn wasm_abi_read_output() -> Vec<u8> {
    with_host(Vec::new(), |host| host.out_buf.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn uninit_fails_closed_and_bounds_are_enforced() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), WEB_EDITOR_ABI_VERSION);
        assert_eq!(srx_web_editor_status_flags(), 0);
        assert!(srx_web_editor_in_ptr().is_null());
        assert!(srx_web_editor_out_ptr().is_null());
        assert_eq!(srx_web_editor_in_len(), 0);
        assert_eq!(srx_web_editor_out_len(), 0);
        assert_eq!(srx_web_editor_open(0, 0), RC_UNINIT);
        assert_eq!(srx_web_editor_insert(0), RC_UNINIT);
        assert_eq!(srx_web_editor_expand_snippet(), RC_UNINIT);
        assert_eq!(srx_web_editor_undo(), RC_UNINIT);
        assert_eq!(srx_web_editor_redo(), RC_UNINIT);
        assert_eq!(srx_web_editor_soft_undo(), RC_UNINIT);
        assert_eq!(srx_web_editor_soft_redo(), RC_UNINIT);
        assert_eq!(srx_web_editor_toggle_bookmark(0), RC_UNINIT);
        assert_eq!(srx_web_editor_find_regex(0, 1), RC_UNINIT);
        assert_eq!(srx_web_editor_replace_regex_all(0, 0, 1), RC_UNINIT);
        assert_eq!(srx_web_editor_parse_goto(0), RC_UNINIT);
        assert_eq!(srx_web_editor_read_text(), RC_UNINIT);

        assert_eq!(
            srx_web_editor_in_prepare((MAX_WASM_IO_BYTES as u32).saturating_add(1)),
            RC_TOO_LARGE
        );
        assert_eq!(wasm_abi_write_input(&[0xFF, 0xFE]), RC_OK);
        assert_eq!(srx_web_editor_in_len(), 2);
        assert!(!srx_web_editor_in_ptr().is_null());
        assert_eq!(srx_web_editor_open(2, 0), RC_INVALID_UTF8);
        assert_eq!(srx_web_editor_open(3, 0), RC_OUT_OF_RANGE);
        assert_eq!(srx_web_editor_open(u32::MAX, 1), RC_OUT_OF_RANGE);
        assert_eq!(
            srx_web_editor_replace_regex_all(u32::MAX, 1, 0),
            RC_OUT_OF_RANGE
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn full_editor_and_runtime_abi_round_trip() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);

        assert_eq!(srx_web_editor_init_runtime(1440, 900, 1, 0), RC_OK);
        let rt_bytes = wasm_abi_read_output();
        let rt_json = String::from_utf8(rt_bytes).unwrap_or_default();
        assert!(rt_json.contains("\"tv_mode\":false"));
        assert_eq!(
            srx_web_editor_status_flags() & STATUS_RUNTIME_INIT,
            STATUS_RUNTIME_INIT
        );

        assert_eq!(srx_web_editor_init_runtime(1920, 1080, 0, 1), RC_OK);
        let tv_json = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(tv_json.contains("\"tv_mode\":true"));

        let path = "src/lib.rs";
        let body = "alpha beta alpha\nline two\n";
        let mut payload = Vec::new();
        payload.extend_from_slice(path.as_bytes());
        payload.extend_from_slice(body.as_bytes());
        assert_eq!(wasm_abi_write_input(&payload), RC_OK);
        assert_eq!(
            srx_web_editor_open(path.len() as u32, body.len() as u32),
            RC_OK
        );
        let flags_open = srx_web_editor_status_flags();
        assert_ne!(flags_open & STATUS_ISLAND_INIT, 0);
        assert_eq!(flags_open & STATUS_ISLAND_DIRTY, 0);
        assert_ne!(flags_open & STATUS_RUNTIME_INIT, 0);

        let ins = "hi ";
        assert_eq!(wasm_abi_write_input(ins.as_bytes()), RC_OK);
        assert_eq!(srx_web_editor_insert(ins.len() as u32), RC_OK);
        assert_ne!(srx_web_editor_status_flags() & STATUS_ISLAND_DIRTY, 0);
        assert_eq!(srx_web_editor_read_text(), RC_OK);
        assert_eq!(
            String::from_utf8(wasm_abi_read_output()).unwrap_or_default(),
            "hi alpha beta alpha\nline two\n"
        );

        assert_eq!(srx_web_editor_undo(), RC_OK);
        assert_eq!(srx_web_editor_status_flags() & STATUS_ISLAND_DIRTY, 0);
        assert_eq!(srx_web_editor_undo(), RC_NO_CHANGE);
        assert_eq!(srx_web_editor_redo(), RC_OK);
        assert_ne!(srx_web_editor_status_flags() & STATUS_ISLAND_DIRTY, 0);
        assert_eq!(srx_web_editor_redo(), RC_NO_CHANGE);

        // Soft undo/redo exercise cursor selection history without failing when empty.
        let su = srx_web_editor_soft_undo();
        assert!(su == RC_OK || su == RC_NO_CHANGE);
        let sr = srx_web_editor_soft_redo();
        assert!(sr == RC_OK || sr == RC_NO_CHANGE);

        assert_eq!(srx_web_editor_toggle_bookmark(1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(srx_web_editor_toggle_bookmark(1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 0);

        assert_eq!(wasm_abi_write_input(b"alpha"), RC_OK);
        assert_eq!(srx_web_editor_find_regex(5, 1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 2);

        assert_eq!(wasm_abi_write_input(b"[invalid"), RC_OK);
        assert_eq!(srx_web_editor_find_regex(8, 1), RC_REGEX_ERROR);
        assert!(!wasm_abi_read_output().is_empty());

        assert_eq!(wasm_abi_write_input(b"alphaomega"), RC_OK);
        assert_eq!(srx_web_editor_replace_regex_all(5, 5, 1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 2);
        assert_eq!(srx_web_editor_read_text(), RC_OK);
        assert_eq!(
            String::from_utf8(wasm_abi_read_output()).unwrap_or_default(),
            "hi omega beta omega\nline two\n"
        );

        let q1 = "src/lib.rs@main:42:5";
        assert_eq!(wasm_abi_write_input(q1.as_bytes()), RC_OK);
        assert_eq!(srx_web_editor_parse_goto(q1.len() as u32), RC_OK);
        let parsed1 = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(parsed1.contains("\"file_query\":\"src/lib.rs\""));
        assert!(parsed1.contains("\"symbol\":\"main\""));
        assert!(parsed1.contains("\"line\":42"));
        assert!(parsed1.contains("\"col\":5"));

        let q2 = "##needle";
        assert_eq!(wasm_abi_write_input(q2.as_bytes()), RC_OK);
        assert_eq!(srx_web_editor_parse_goto(q2.len() as u32), RC_OK);
        let parsed2 = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(parsed2.contains("\"word\":\"needle\""));
        assert!(parsed2.contains("\"workspace_word\":true"));

        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn poisoned_host_fails_closed_until_reset() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(wasm_abi_write_input(b"a.rsx"), RC_OK);
        assert_eq!(srx_web_editor_open(4, 1), RC_OK);

        let caught = std::panic::catch_unwind(|| {
            let mut guard = match HOST.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = Some(WasmEditorHost::default());
            panic!("simulated panic while holding HOST");
        });
        assert!(caught.is_err());
        assert!(HOST.is_poisoned());

        assert_eq!(srx_web_editor_in_prepare(4), RC_POISONED);
        assert_eq!(srx_web_editor_init_runtime(800, 600, 0, 0), RC_POISONED);
        assert_eq!(wasm_abi_write_input(b"test"), RC_POISONED);
        assert_eq!(srx_web_editor_status_flags(), 0);
        assert!(srx_web_editor_out_ptr().is_null());

        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert!(!HOST.is_poisoned());
        assert_eq!(wasm_abi_write_input(b"a.rsx"), RC_OK);
        assert_eq!(srx_web_editor_open(4, 1), RC_OK);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn outliner_wasm_abi_parse_edit_and_render_preserve_version_1() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        let src = b"- TODO Ship wasm outliner\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_outliner_parse(), RC_OK);
        let summary = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(summary.contains("\"grammar\":\"bullet\""));
        assert!(summary.contains("\"task_count\":1"));

        assert_eq!(srx_web_outliner_apply_edit(0, 0), RC_OK);
        let indented = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(indented.starts_with("  - "));

        assert_eq!(wasm_abi_write_input(indented.as_bytes()), RC_OK);
        assert_eq!(srx_web_outliner_apply_edit(1, 0), RC_OK);
        let outdented = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(outdented.starts_with("- "));

        assert_eq!(wasm_abi_write_input(outdented.as_bytes()), RC_OK);
        assert_eq!(srx_web_outliner_apply_edit(2, 0), RC_OK);
        let toggled = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(toggled.contains("DONE") || toggled.contains("DOING"));

        assert_eq!(srx_web_outliner_render_spans(0, 0), RC_OK);
        let spans_json = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(spans_json.starts_with('['));
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn expand_snippet_wasm_abi_preserves_version_1_and_updates_buffer() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        assert_eq!(wasm_abi_write_input(b"main.rs"), RC_OK);
        assert_eq!(srx_web_editor_open(7, 0), RC_OK);

        assert_eq!(wasm_abi_write_input(&[0xFF, 0xFE]), RC_OK);
        assert_eq!(srx_web_editor_expand_snippet(), RC_INVALID_UTF8);

        assert_eq!(wasm_abi_write_input(b"fn ${1:name}() {$0}"), RC_OK);
        assert_eq!(srx_web_editor_expand_snippet(), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 1);

        assert_eq!(srx_web_editor_read_text(), RC_OK);
        let text = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(text, "fn name() {}");
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }
}
