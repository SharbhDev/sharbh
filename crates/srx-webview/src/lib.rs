#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated out-of-process browser, visual PDF preview, trusted-chrome vault, and `@eN` worker.

pub mod image_preview;
pub mod ipc;
pub mod pdf;
pub mod plugin_frame;
pub mod preview;
pub mod profile;
pub mod svg_preview;
pub mod types;
pub mod vault;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const MAX_JSON_NESTING_DEPTH: usize = 64;

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
            | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub(crate) fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), WebviewError> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for &b in bytes {
        if b == 0 {
            return Err(WebviewError::Ipc(
                "JSON payload contains embedded NUL byte".to_owned(),
            ));
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(WebviewError::Ipc(format!(
                        "JSON nesting depth exceeds {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

pub use image_preview::{
    MAX_RASTER_DIM, MAX_RASTER_FILE_BYTES, MAX_RASTER_RGBA_BYTES, RasterPreviewOutput,
    decode_raster_preview,
};
pub use ipc::{
    BROWSER_IDLE_REAP_SECS, IPC_TAG_BINARY_MEDIA, IPC_TAG_JSON, IpcElementSeed,
    MAX_IPC_FRAME_BYTES, MAX_IPC_IO_TIMEOUT_SECS, MEDIA_IDLE_REAP_SECS, TaggedIpcFrame,
    WebviewIpcRequest, WebviewIpcResponse, WebviewRole, decode_tagged_frame, dispatch_ipc_json,
    dispatch_ipc_json_for_role, dispatch_ipc_request, dispatch_ipc_request_for_role,
    encode_tagged_frame,
};
#[cfg(unix)]
pub use ipc::{WebviewIpcClient, WebviewIpcServer};
pub use pdf::{
    MAX_PDF_BYTES, MAX_PDF_EXCERPT_BYTES, MAX_PDF_PAGES, MAX_PDF_RENDER_DIM, PdfPageVisual,
    PdfPreviewOutput, render_pdf_visual_preview,
};
pub use plugin_frame::{
    MAX_PLUGIN_UI_TITLE_BYTES, MAX_PLUGIN_UI_URI_BYTES, PLUGIN_UI_FRAME_CSP,
    PLUGIN_UI_IFRAME_SANDBOX, PluginUiFrameGrant, PluginUiFrameSpec,
    validate_plugin_ui_frame_mount,
};
pub use preview::{
    LinkPreviewCard, LinkPreviewRequest, MAX_PREVIEW_DESC_BYTES, MAX_PREVIEW_TITLE_BYTES,
    MAX_RESOLVED_IPS, MAX_URL_BYTES, PinnedPreviewTarget, PreviewRedirectHop, extract_url_host,
    extract_url_origin, is_loopback_host_or_ip, sanitize_link_preview_card,
    validate_link_preview_request,
};
pub use profile::{
    FrameElementSpec, IsolatedWebviewEngine, MAX_PROFILE_KV_BYTES, MAX_PROFILE_KV_ENTRIES,
    MAX_SNAPSHOT_REFS, MAX_WEBVIEW_PROFILES, ProfileStorageLayout,
};
pub use svg_preview::{
    MAX_SVG_INPUT_BYTES, MAX_SVG_RENDER_DIM, MAX_SVG_RGBA_BYTES, render_svg_preview,
};
pub use types::{
    AddToChatSelection, BrowserLogsSnapshot, BrowserProfileId, ConsoleLogEntry, ElementRef,
    MAX_ACCESSIBLE_NAME_BYTES, MAX_LOG_ENTRIES, MAX_PROFILE_ID_BYTES, MAX_USER_AGENT_BYTES,
    NetworkRequestSummary, WebviewAction, WebviewError, WebviewHost, WebviewPolicy,
    parse_element_handle_index,
};
pub use vault::{
    AutofillLease, DEFAULT_VAULT_BLOCKED_DOMAINS, FrameContext, HumanGestureToken,
    MAX_CONSUMED_GESTURES, MAX_GESTURE_TTL_MS, MAX_VAULT_CREDENTIAL_BYTES, MAX_VAULT_ENTRIES,
    MAX_VAULT_ORIGIN_BYTES, TrustedChromeVault, VaultOrigin, is_vault_domain_blocked,
};

#[cfg(test)]
mod invisible_format_tests {
    use super::is_invisible_format;

    #[test]
    fn blocks_hangul_filler_and_invisible_format_chars() {
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{115F}'));
        assert!(is_invisible_format('\u{1160}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(is_invisible_format('\u{200B}'));
        assert!(is_invisible_format('\u{202E}'));
        assert!(!is_invisible_format('a'));
        assert!(!is_invisible_format(' '));
    }
}
