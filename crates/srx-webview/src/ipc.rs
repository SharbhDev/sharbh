//! Bounded out-of-process IPC protocol for `srx-webview` (zero password-vault opcodes).

use crate::image_preview::decode_raster_preview;
use crate::pdf::render_pdf_visual_preview;
use crate::plugin_frame::{PluginUiFrameSpec, validate_plugin_ui_frame_mount};
use crate::preview::{LinkPreviewRequest, validate_link_preview_request};
use crate::profile::{FrameElementSpec, IsolatedWebviewEngine};
use crate::svg_preview::render_svg_preview;
use crate::types::{BrowserProfileId, ElementRef, WebviewError, WebviewPolicy};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard maximum byte size for one IPC request or response frame (`1 MiB`).
pub const MAX_IPC_FRAME_BYTES: usize = 1_048_576;
/// Maximum read/write timeout in seconds for Unix domain socket IPC calls.
pub const MAX_IPC_IO_TIMEOUT_SECS: u64 = 30;
/// Idle reap timeout for stateless `--mode media` workers (`30 s`).
pub const MEDIA_IDLE_REAP_SECS: u64 = 30;
/// Idle reap timeout for stateful `--mode browser` workers (`60 s`).
pub const BROWSER_IDLE_REAP_SECS: u64 = 60;
/// Binary frame tag for UTF-8 JSON control/metadata payloads (`0x01`).
pub const IPC_TAG_JSON: u8 = 0x01;
/// Binary frame tag for raw PNG/WebP media payloads (`0x02`).
pub const IPC_TAG_BINARY_MEDIA: u8 = 0x02;

/// Isolated OS process role for `srx-webview` (`design/workbench.md` Wave 3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebviewRole {
    /// Stateful browser profile host with network policy and independent lifecycle.
    #[default]
    Browser,
    /// Stateless, zero-network, zero-vault rasterizer for PDF and local media.
    Media,
}

impl WebviewRole {
    /// Returns the canonical lowercase CLI/wire name for this role.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Media => "media",
        }
    }

    /// Returns the idle-reap deadline in seconds for this role.
    pub const fn idle_reap_secs(&self) -> u64 {
        match self {
            Self::Browser => BROWSER_IDLE_REAP_SECS,
            Self::Media => MEDIA_IDLE_REAP_SECS,
        }
    }

    /// Returns `true` when `req` is permitted inside this process role.
    pub const fn allows_request(&self, req: &WebviewIpcRequest) -> bool {
        match self {
            Self::Browser => true,
            Self::Media => matches!(
                req,
                WebviewIpcRequest::Ping
                    | WebviewIpcRequest::RenderPdfPreview { .. }
                    | WebviewIpcRequest::DecodeRasterPreview { .. }
                    | WebviewIpcRequest::RenderSvgPreview { .. }
            ),
        }
    }
}

/// Tagged IPC frame separating JSON metadata (`0x01`) from binary media (`0x02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaggedIpcFrame {
    Json(Vec<u8>),
    BinaryMedia(Vec<u8>),
}

/// Encodes one [`TaggedIpcFrame`] as `[tag: u8][len: u32 BE][payload]`.
pub fn encode_tagged_frame(frame: &TaggedIpcFrame) -> Result<Vec<u8>, WebviewError> {
    let (tag, payload) = match frame {
        TaggedIpcFrame::Json(bytes) => {
            if bytes.contains(&0) {
                return Err(WebviewError::Ipc(
                    "JSON tagged frame must not contain NUL bytes".to_owned(),
                ));
            }
            crate::precheck_json_depth(bytes, crate::MAX_JSON_NESTING_DEPTH)?;
            (IPC_TAG_JSON, bytes.as_slice())
        }
        TaggedIpcFrame::BinaryMedia(bytes) => {
            if bytes.is_empty() {
                return Err(WebviewError::Ipc(
                    "binary media tagged frame must not be empty".to_owned(),
                ));
            }
            (IPC_TAG_BINARY_MEDIA, bytes.as_slice())
        }
    };
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(WebviewError::Ipc(format!(
            "tagged frame exceeds {MAX_IPC_FRAME_BYTES} bytes"
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| WebviewError::Ipc("tagged frame length overflow".to_owned()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes one `[tag: u8][len: u32 BE][payload]` frame with strict bounds checks.
pub fn decode_tagged_frame(bytes: &[u8]) -> Result<TaggedIpcFrame, WebviewError> {
    if bytes.len() < 5 {
        return Err(WebviewError::Ipc(
            "tagged frame shorter than 5-byte header".to_owned(),
        ));
    }
    let tag = bytes[0];
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(WebviewError::Ipc(format!(
            "tagged frame length {len} exceeds {MAX_IPC_FRAME_BYTES} bytes"
        )));
    }
    let expected = 5usize
        .checked_add(len)
        .ok_or_else(|| WebviewError::Ipc("tagged frame length overflow".to_owned()))?;
    if bytes.len() != expected {
        return Err(WebviewError::Ipc(format!(
            "tagged frame size mismatch: expected {expected} bytes, got {}",
            bytes.len()
        )));
    }
    let payload = &bytes[5..];
    match tag {
        IPC_TAG_JSON => {
            if payload.contains(&0) {
                return Err(WebviewError::Ipc(
                    "JSON tagged frame must not contain NUL bytes".to_owned(),
                ));
            }
            crate::precheck_json_depth(payload, crate::MAX_JSON_NESTING_DEPTH)?;
            Ok(TaggedIpcFrame::Json(payload.to_vec()))
        }
        IPC_TAG_BINARY_MEDIA => {
            if payload.is_empty() {
                return Err(WebviewError::Ipc(
                    "binary media tagged frame must not be empty".to_owned(),
                ));
            }
            Ok(TaggedIpcFrame::BinaryMedia(payload.to_vec()))
        }
        other => Err(WebviewError::Ipc(format!(
            "unknown tagged frame tag: 0x{other:02x}"
        ))),
    }
}

/// Tagged IPC request envelope accepted by `srx-webview`.
///
/// Uses `#[serde(deny_unknown_fields)]` and intentionally exposes zero vault operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum WebviewIpcRequest {
    Ping,
    OpenProfile {
        policy: WebviewPolicy,
    },
    Navigate {
        profile: BrowserProfileId,
        url: String,
        #[serde(default)]
        resolved_ips: Vec<IpAddr>,
        #[serde(default)]
        elements: Vec<IpcElementSeed>,
    },
    SnapshotRefs {
        profile: BrowserProfileId,
        max_tokens: u32,
    },
    InvokeRef {
        profile: BrowserProfileId,
        target: ElementRef,
        action_json: String,
    },
    RenderPdfPreview {
        pdf_bytes: Vec<u8>,
        page_index: usize,
        width: u32,
        height: u32,
    },
    DecodeRasterPreview {
        image_bytes: Vec<u8>,
    },
    RenderSvgPreview {
        svg_bytes: Vec<u8>,
        max_width: u32,
        max_height: u32,
    },
    ValidateLinkPreview {
        request: LinkPreviewRequest,
    },
    AddToChat {
        profile: BrowserProfileId,
        handle: String,
        frame_epoch: u64,
    },
    InspectLogs {
        profile: BrowserProfileId,
    },
    ValidatePluginUiFrame {
        spec: PluginUiFrameSpec,
    },
}

/// Seeded DOM element transmitted over IPC for headless tests and preview mounts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcElementSeed {
    pub role: String,
    pub accessible_name: String,
}

/// IPC response envelope returned by `srx-webview`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewIpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl WebviewIpcResponse {
    fn success(payload: serde_json::Value) -> Self {
        Self {
            ok: true,
            payload: Some(payload),
            error: None,
        }
    }

    fn failure(err: WebviewError) -> Self {
        Self {
            ok: false,
            payload: None,
            error: Some(err.to_string()),
        }
    }
}

fn now_ns() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX)
}

impl WebviewIpcRequest {
    /// Returns a stable operation label for policy and error reporting.
    pub const fn op_name(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::OpenProfile { .. } => "open_profile",
            Self::Navigate { .. } => "navigate",
            Self::SnapshotRefs { .. } => "snapshot_refs",
            Self::InvokeRef { .. } => "invoke_ref",
            Self::RenderPdfPreview { .. } => "render_pdf_preview",
            Self::DecodeRasterPreview { .. } => "decode_raster_preview",
            Self::RenderSvgPreview { .. } => "render_svg_preview",
            Self::ValidateLinkPreview { .. } => "validate_link_preview",
            Self::AddToChat { .. } => "add_to_chat",
            Self::InspectLogs { .. } => "inspect_logs",
            Self::ValidatePluginUiFrame { .. } => "validate_plugin_ui_frame",
        }
    }
}

/// Dispatches one bounded JSON IPC request against `engine` under the default `Browser` role.
pub fn dispatch_ipc_json(engine: &IsolatedWebviewEngine, raw_json: &[u8]) -> WebviewIpcResponse {
    dispatch_ipc_json_for_role(engine, WebviewRole::Browser, raw_json)
}

/// Dispatches one bounded JSON IPC request against `engine` enforcing `role`.
pub fn dispatch_ipc_json_for_role(
    engine: &IsolatedWebviewEngine,
    role: WebviewRole,
    raw_json: &[u8],
) -> WebviewIpcResponse {
    if raw_json.len() > MAX_IPC_FRAME_BYTES {
        return WebviewIpcResponse::failure(WebviewError::Ipc(format!(
            "request frame exceeds {MAX_IPC_FRAME_BYTES} bytes"
        )));
    }
    if raw_json.contains(&0) {
        return WebviewIpcResponse::failure(WebviewError::Ipc(
            "IPC request frame must not contain NUL bytes".to_owned(),
        ));
    }
    if let Err(err) = crate::precheck_json_depth(raw_json, crate::MAX_JSON_NESTING_DEPTH) {
        return WebviewIpcResponse::failure(err);
    }
    let req: WebviewIpcRequest = match serde_json::from_slice(raw_json) {
        Ok(r) => r,
        Err(e) => {
            return WebviewIpcResponse::failure(WebviewError::Ipc(format!(
                "invalid webview IPC request: {e}"
            )));
        }
    };
    dispatch_ipc_request_for_role(engine, role, req)
}

/// Dispatches one typed [`WebviewIpcRequest`] against `engine` under the default `Browser` role.
pub fn dispatch_ipc_request(
    engine: &IsolatedWebviewEngine,
    req: WebviewIpcRequest,
) -> WebviewIpcResponse {
    dispatch_ipc_request_for_role(engine, WebviewRole::Browser, req)
}

/// Dispatches one typed [`WebviewIpcRequest`] against `engine` enforcing `role`.
pub fn dispatch_ipc_request_for_role(
    engine: &IsolatedWebviewEngine,
    role: WebviewRole,
    req: WebviewIpcRequest,
) -> WebviewIpcResponse {
    if !role.allows_request(&req) {
        return WebviewIpcResponse::failure(WebviewError::RoleDenied {
            role: role.as_str(),
            op: req.op_name(),
        });
    }
    match req {
        WebviewIpcRequest::Ping => WebviewIpcResponse::success(serde_json::json!({
            "service": "srx-webview",
            "version": env!("CARGO_PKG_VERSION"),
            "role": role.as_str(),
            "idle_reap_secs": role.idle_reap_secs(),
            "vault_ipc_exposed": false,
        })),
        WebviewIpcRequest::OpenProfile { policy } => match engine.open_profile_sync(policy) {
            Ok(()) => WebviewIpcResponse::success(serde_json::json!({ "opened": true })),
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::Navigate {
            profile,
            url,
            resolved_ips,
            elements,
        } => {
            if resolved_ips.len() > crate::preview::MAX_RESOLVED_IPS {
                return WebviewIpcResponse::failure(WebviewError::SsrfDenied {
                    target: url,
                    rule: format!(
                        "resolved_ips_exceeded_max_{}",
                        crate::preview::MAX_RESOLVED_IPS
                    ),
                });
            }
            if url.len() > crate::preview::MAX_URL_BYTES {
                return WebviewIpcResponse::failure(WebviewError::SsrfDenied {
                    target: url.chars().take(128).collect(),
                    rule: format!("url_exceeded_max_{}", crate::preview::MAX_URL_BYTES),
                });
            }
            if elements.len() > crate::profile::MAX_SNAPSHOT_REFS {
                return WebviewIpcResponse::failure(WebviewError::Ipc(format!(
                    "navigate element seed count exceeds {}",
                    crate::profile::MAX_SNAPSHOT_REFS
                )));
            }
            for seed in &elements {
                if seed.role.len() > 256
                    || seed.accessible_name.len() > 512
                    || seed
                        .role
                        .chars()
                        .any(|c| c.is_control() || crate::is_invisible_format(c))
                    || seed
                        .accessible_name
                        .chars()
                        .any(|c| c.is_control() || crate::is_invisible_format(c))
                {
                    return WebviewIpcResponse::failure(WebviewError::Ipc(
                        "navigate element seed contains control/invisible chars or exceeds bounds"
                            .to_owned(),
                    ));
                }
            }
            let specs: Vec<FrameElementSpec> = elements
                .into_iter()
                .map(|s| FrameElementSpec {
                    role: s.role,
                    accessible_name: s.accessible_name,
                })
                .collect();
            match engine.navigate(&profile, &url, &resolved_ips, &specs, now_ns()) {
                Ok(epoch) => {
                    WebviewIpcResponse::success(serde_json::json!({ "frame_epoch": epoch }))
                }
                Err(e) => WebviewIpcResponse::failure(e),
            }
        }
        WebviewIpcRequest::SnapshotRefs {
            profile,
            max_tokens,
        } => match engine.snapshot_refs_sync(&profile, max_tokens) {
            Ok(refs) => match serde_json::to_value(refs) {
                Ok(val) => WebviewIpcResponse::success(val),
                Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
            },
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::InvokeRef {
            profile,
            target,
            action_json,
        } => match engine.invoke_ref_sync(&profile, &target, &action_json) {
            Ok(msg) => WebviewIpcResponse::success(serde_json::json!({ "result": msg })),
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::RenderPdfPreview {
            pdf_bytes,
            page_index,
            width,
            height,
        } => match render_pdf_visual_preview(&pdf_bytes, page_index, width, height) {
            Ok(out) => match serde_json::to_value(out) {
                Ok(val) => WebviewIpcResponse::success(val),
                Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
            },
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::DecodeRasterPreview { image_bytes } => {
            match decode_raster_preview(&image_bytes) {
                Ok(out) => match serde_json::to_value(out) {
                    Ok(val) => WebviewIpcResponse::success(val),
                    Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
                },
                Err(e) => WebviewIpcResponse::failure(e),
            }
        }
        WebviewIpcRequest::RenderSvgPreview {
            svg_bytes,
            max_width,
            max_height,
        } => match render_svg_preview(&svg_bytes, max_width, max_height) {
            Ok(out) => match serde_json::to_value(out) {
                Ok(val) => WebviewIpcResponse::success(val),
                Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
            },
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::ValidateLinkPreview { request } => {
            match validate_link_preview_request(&request, None, now_ns()) {
                Ok(target) => match serde_json::to_value(target) {
                    Ok(val) => WebviewIpcResponse::success(val),
                    Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
                },
                Err(e) => WebviewIpcResponse::failure(e),
            }
        }
        WebviewIpcRequest::AddToChat {
            profile,
            handle,
            frame_epoch,
        } => match engine.pick_element_for_chat(&profile, &handle, frame_epoch) {
            Ok(selection) => match serde_json::to_value(selection) {
                Ok(val) => WebviewIpcResponse::success(val),
                Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
            },
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::InspectLogs { profile } => match engine.inspect_logs(&profile) {
            Ok(snapshot) => match serde_json::to_value(snapshot) {
                Ok(val) => WebviewIpcResponse::success(val),
                Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
            },
            Err(e) => WebviewIpcResponse::failure(e),
        },
        WebviewIpcRequest::ValidatePluginUiFrame { spec } => {
            match validate_plugin_ui_frame_mount(&spec) {
                Ok(grant) => match serde_json::to_value(grant) {
                    Ok(val) => WebviewIpcResponse::success(val),
                    Err(e) => WebviewIpcResponse::failure(WebviewError::Ipc(e.to_string())),
                },
                Err(e) => WebviewIpcResponse::failure(e),
            }
        }
    }
}

#[cfg(unix)]
mod unix_uds {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Component, Path, PathBuf};
    use std::time::Duration;

    fn is_system_root_symlink(path: &Path) -> bool {
        #[cfg(target_os = "macos")]
        {
            matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = path;
            false
        }
    }

    fn validate_sock_path(path: &Path) -> Result<(), WebviewError> {
        if path.as_os_str().is_empty()
            || path.components().any(|c| matches!(c, Component::ParentDir))
            || path
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(format!(
                "invalid IPC socket path: {}",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            for ancestor in parent.ancestors() {
                if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(ancestor)
                    && meta.file_type().is_symlink()
                {
                    return Err(WebviewError::Ipc(format!(
                        "refusing symlink ancestor in IPC socket path: {}",
                        ancestor.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn read_bounded_line(
        reader: &mut BufReader<UnixStream>,
        max_bytes: usize,
    ) -> Result<String, WebviewError> {
        let mut buf = Vec::new();
        let limit = (max_bytes as u64).saturating_add(2);
        let read = reader
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut buf)
            .map_err(|e| WebviewError::Ipc(format!("read IPC frame failed: {e}")))?;
        if read == 0 || buf.is_empty() {
            return Err(WebviewError::Ipc("empty IPC frame".to_owned()));
        }
        if buf.len() as u64 == limit && !buf.ends_with(b"\n") {
            return Err(WebviewError::Ipc(format!(
                "IPC frame exceeds {max_bytes} bytes"
            )));
        }
        let mut trimmed = buf.as_slice();
        if let Some(rest) = trimmed.strip_suffix(b"\n") {
            trimmed = rest;
        }
        if let Some(rest) = trimmed.strip_suffix(b"\r") {
            trimmed = rest;
        }
        if trimmed.len() > max_bytes {
            return Err(WebviewError::Ipc(format!(
                "IPC frame exceeds {max_bytes} bytes"
            )));
        }
        String::from_utf8(trimmed.to_vec())
            .map_err(|e| WebviewError::Ipc(format!("invalid UTF-8 IPC frame: {e}")))
    }

    /// Owner-only (`0600`) Unix domain socket server for out-of-process `srx-webview`.
    pub struct WebviewIpcServer {
        listener: UnixListener,
        sock_path: PathBuf,
    }

    impl WebviewIpcServer {
        /// Binds a `0600` UDS socket at `path`, refusing symlinks and non-socket regular files.
        pub fn bind(path: &Path) -> Result<Self, WebviewError> {
            validate_sock_path(path)?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
                WebviewError::Ipc(format!(
                    "stat socket parent dir {} failed: {e}",
                    parent.display()
                ))
            })?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(WebviewError::Ipc(format!(
                    "refusing symlink or non-directory socket parent: {}",
                    parent.display()
                )));
            }
            let parent_mode = parent_meta.permissions().mode();
            if (parent_mode & 0o002) != 0 && (parent_mode & 0o1000) == 0 {
                return Err(WebviewError::Ipc(format!(
                    "refusing world-writable unsticky socket parent: {}",
                    parent.display()
                )));
            }
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                        return Err(WebviewError::Ipc(format!(
                            "refusing to replace non-socket path: {}",
                            path.display()
                        )));
                    }
                    fs::remove_file(path).map_err(|e| {
                        WebviewError::Ipc(format!(
                            "remove stale socket {} failed: {e}",
                            path.display()
                        ))
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(WebviewError::Ipc(format!(
                        "stat socket {} failed: {e}",
                        path.display()
                    )));
                }
            }
            let listener = UnixListener::bind(path).map_err(|e| {
                WebviewError::Ipc(format!(
                    "bind webview socket {} failed: {e}",
                    path.display()
                ))
            })?;
            let bound_meta = fs::symlink_metadata(path).map_err(|e| {
                WebviewError::Ipc(format!("stat bound socket {} failed: {e}", path.display()))
            })?;
            if bound_meta.file_type().is_symlink() || !bound_meta.file_type().is_socket() {
                return Err(WebviewError::Ipc(format!(
                    "bound path is not a socket: {}",
                    path.display()
                )));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                WebviewError::Ipc(format!("chmod 0600 {} failed: {e}", path.display()))
            })?;
            Ok(Self {
                listener,
                sock_path: path.to_path_buf(),
            })
        }

        /// Serves one NDJSON request-response cycle against `engine` under the default `Browser` role.
        pub fn serve_one(&self, engine: &IsolatedWebviewEngine) -> Result<(), WebviewError> {
            self.serve_one_for_role(engine, WebviewRole::Browser)
        }

        /// Serves one tagged (`0x01`/`0x02`) or legacy NDJSON request-response cycle against `engine`.
        pub fn serve_one_for_role(
            &self,
            engine: &IsolatedWebviewEngine,
            role: WebviewRole,
        ) -> Result<(), WebviewError> {
            let (mut stream, _) = self
                .listener
                .accept()
                .map_err(|e| WebviewError::Ipc(format!("accept failed: {e}")))?;
            let io_timeout = Some(Duration::from_secs(MAX_IPC_IO_TIMEOUT_SECS));
            stream
                .set_read_timeout(io_timeout)
                .map_err(|e| WebviewError::Ipc(format!("set read timeout failed: {e}")))?;
            stream
                .set_write_timeout(io_timeout)
                .map_err(|e| WebviewError::Ipc(format!("set write timeout failed: {e}")))?;
            let mut first = [0u8; 1];
            stream
                .read_exact(&mut first)
                .map_err(|e| WebviewError::Ipc(format!("read IPC leading byte failed: {e}")))?;
            if first[0] == IPC_TAG_JSON {
                return serve_tagged_connection(&mut stream, first[0], engine, role);
            }
            if first[0] == b'{' || first[0].is_ascii_whitespace() {
                let mut reader = BufReader::new(
                    stream
                        .try_clone()
                        .map_err(|e| WebviewError::Ipc(format!("clone stream failed: {e}")))?,
                );
                let rest = read_bounded_line(&mut reader, MAX_IPC_FRAME_BYTES)?;
                let mut raw = Vec::with_capacity(1 + rest.len());
                raw.push(first[0]);
                raw.extend_from_slice(rest.as_bytes());
                if raw.len() > MAX_IPC_FRAME_BYTES {
                    return Err(WebviewError::Ipc(format!(
                        "IPC frame exceeds {MAX_IPC_FRAME_BYTES} bytes"
                    )));
                }
                let resp = dispatch_ipc_json_for_role(engine, role, &raw);
                let mut encoded = serde_json::to_vec(&resp)
                    .map_err(|e| WebviewError::Ipc(format!("encode IPC response failed: {e}")))?;
                if encoded.len() > MAX_IPC_FRAME_BYTES {
                    let overflow = WebviewIpcResponse::failure(WebviewError::Ipc(format!(
                        "IPC response exceeds {MAX_IPC_FRAME_BYTES} bytes"
                    )));
                    encoded = serde_json::to_vec(&overflow).map_err(|e| {
                        WebviewError::Ipc(format!("encode overflow error failed: {e}"))
                    })?;
                }
                encoded.push(b'\n');
                stream
                    .write_all(&encoded)
                    .map_err(|e| WebviewError::Ipc(format!("write IPC response failed: {e}")))?;
                stream
                    .flush()
                    .map_err(|e| WebviewError::Ipc(format!("flush IPC response failed: {e}")))?;
                return Ok(());
            }
            Err(WebviewError::Ipc(format!(
                "unexpected IPC framing byte: 0x{:02x}",
                first[0]
            )))
        }
    }

    fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, WebviewError> {
        use image::ImageEncoder;
        use image::codecs::png::PngEncoder;

        let mut png_buf = Vec::new();
        PngEncoder::new(&mut png_buf)
            .write_image(rgba, width, height, image::ExtendedColorType::Rgba8)
            .map_err(|e| WebviewError::ImageRejected(format!("PNG encode failed: {e}")))?;
        if png_buf.is_empty() || png_buf.len() > MAX_IPC_FRAME_BYTES {
            return Err(WebviewError::Ipc(format!(
                "encoded PNG frame size {} exceeds 1..={MAX_IPC_FRAME_BYTES}",
                png_buf.len()
            )));
        }
        Ok(png_buf)
    }

    fn read_tagged_frame_from_stream(
        stream: &mut impl Read,
        first_byte: Option<u8>,
    ) -> Result<TaggedIpcFrame, WebviewError> {
        let mut header = [0u8; 5];
        if let Some(b0) = first_byte {
            header[0] = b0;
            stream
                .read_exact(&mut header[1..])
                .map_err(|e| WebviewError::Ipc(format!("read tagged frame header failed: {e}")))?;
        } else {
            stream
                .read_exact(&mut header)
                .map_err(|e| WebviewError::Ipc(format!("read tagged frame header failed: {e}")))?;
        }
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len > MAX_IPC_FRAME_BYTES {
            return Err(WebviewError::Ipc(format!(
                "tagged frame length {len} exceeds {MAX_IPC_FRAME_BYTES} bytes"
            )));
        }
        let mut full = Vec::with_capacity(5 + len);
        full.extend_from_slice(&header);
        full.resize(5 + len, 0);
        if len > 0 {
            stream
                .read_exact(&mut full[5..])
                .map_err(|e| WebviewError::Ipc(format!("read tagged frame payload failed: {e}")))?;
        }
        decode_tagged_frame(&full)
    }

    fn write_tagged_frame_to_stream(
        stream: &mut impl Write,
        frame: &TaggedIpcFrame,
    ) -> Result<(), WebviewError> {
        let encoded = encode_tagged_frame(frame)?;
        stream
            .write_all(&encoded)
            .map_err(|e| WebviewError::Ipc(format!("write tagged frame failed: {e}")))?;
        stream
            .flush()
            .map_err(|e| WebviewError::Ipc(format!("flush tagged frame failed: {e}")))
    }

    fn serve_tagged_connection(
        stream: &mut UnixStream,
        first_byte: u8,
        engine: &IsolatedWebviewEngine,
        role: WebviewRole,
    ) -> Result<(), WebviewError> {
        let frame = read_tagged_frame_from_stream(stream, Some(first_byte))?;
        let raw_json = match frame {
            TaggedIpcFrame::Json(bytes) => bytes,
            TaggedIpcFrame::BinaryMedia(_) => {
                let err = WebviewIpcResponse::failure(WebviewError::Ipc(
                    "request must start with JSON tag 0x01".to_owned(),
                ));
                let body = serde_json::to_vec(&err)
                    .map_err(|e| WebviewError::Ipc(format!("encode IPC error failed: {e}")))?;
                return write_tagged_frame_to_stream(stream, &TaggedIpcFrame::Json(body));
            }
        };
        let req: WebviewIpcRequest = match serde_json::from_slice(&raw_json) {
            Ok(r) => r,
            Err(e) => {
                let err = WebviewIpcResponse::failure(WebviewError::Ipc(format!(
                    "invalid webview IPC request: {e}"
                )));
                let body = serde_json::to_vec(&err)
                    .map_err(|err| WebviewError::Ipc(format!("encode IPC error failed: {err}")))?;
                return write_tagged_frame_to_stream(stream, &TaggedIpcFrame::Json(body));
            }
        };
        if !role.allows_request(&req) {
            let err = WebviewIpcResponse::failure(WebviewError::RoleDenied {
                role: role.as_str(),
                op: req.op_name(),
            });
            let body = serde_json::to_vec(&err)
                .map_err(|e| WebviewError::Ipc(format!("encode IPC error failed: {e}")))?;
            return write_tagged_frame_to_stream(stream, &TaggedIpcFrame::Json(body));
        }

        let raster_result = match req {
            WebviewIpcRequest::RenderSvgPreview {
                svg_bytes,
                max_width,
                max_height,
            } => Some(render_svg_preview(&svg_bytes, max_width, max_height)),
            WebviewIpcRequest::DecodeRasterPreview { image_bytes } => {
                Some(decode_raster_preview(&image_bytes))
            }
            other => {
                let resp = dispatch_ipc_request_for_role(engine, role, other);
                let mut body = serde_json::to_vec(&resp)
                    .map_err(|e| WebviewError::Ipc(format!("encode IPC response failed: {e}")))?;
                if body.len() > MAX_IPC_FRAME_BYTES {
                    let overflow = WebviewIpcResponse::failure(WebviewError::Ipc(format!(
                        "IPC response exceeds {MAX_IPC_FRAME_BYTES} bytes"
                    )));
                    body = serde_json::to_vec(&overflow).map_err(|e| {
                        WebviewError::Ipc(format!("encode overflow error failed: {e}"))
                    })?;
                }
                return write_tagged_frame_to_stream(stream, &TaggedIpcFrame::Json(body));
            }
        };

        if let Some(res) = raster_result {
            match res.and_then(|out| {
                let png = encode_rgba_to_png(out.width, out.height, &out.rgba_pixels)?;
                Ok((out.format, out.width, out.height, png))
            }) {
                Ok((format, width, height, png)) => {
                    let meta = WebviewIpcResponse::success(serde_json::json!({
                        "format": format,
                        "width": width,
                        "height": height,
                        "binary_media_following": true,
                        "png_bytes": png.len(),
                    }));
                    let body = serde_json::to_vec(&meta).map_err(|e| {
                        WebviewError::Ipc(format!("encode media header failed: {e}"))
                    })?;
                    write_tagged_frame_to_stream(stream, &TaggedIpcFrame::Json(body))?;
                    write_tagged_frame_to_stream(stream, &TaggedIpcFrame::BinaryMedia(png))?;
                }
                Err(err) => {
                    let resp = WebviewIpcResponse::failure(err);
                    let body = serde_json::to_vec(&resp).map_err(|e| {
                        WebviewError::Ipc(format!("encode media error failed: {e}"))
                    })?;
                    write_tagged_frame_to_stream(stream, &TaggedIpcFrame::Json(body))?;
                }
            }
        }
        Ok(())
    }

    impl Drop for WebviewIpcServer {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.sock_path);
        }
    }

    fn connect_verified_uds(sock_path: &Path) -> Result<UnixStream, WebviewError> {
        validate_sock_path(sock_path)?;
        let meta = fs::symlink_metadata(sock_path).map_err(|e| {
            WebviewError::Ipc(format!("stat socket {} failed: {e}", sock_path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(WebviewError::Ipc(format!(
                "refusing non-socket IPC path: {}",
                sock_path.display()
            )));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(WebviewError::Ipc(format!(
                "refusing group/world-accessible IPC socket: {}",
                sock_path.display()
            )));
        }
        let stream = UnixStream::connect(sock_path).map_err(|e| {
            WebviewError::Ipc(format!(
                "connect socket {} failed: {e}",
                sock_path.display()
            ))
        })?;
        let io_timeout = Some(Duration::from_secs(MAX_IPC_IO_TIMEOUT_SECS));
        stream
            .set_read_timeout(io_timeout)
            .map_err(|e| WebviewError::Ipc(format!("set read timeout failed: {e}")))?;
        stream
            .set_write_timeout(io_timeout)
            .map_err(|e| WebviewError::Ipc(format!("set write timeout failed: {e}")))?;
        Ok(stream)
    }

    /// Client helper sending one bounded NDJSON or tagged (`0x01`/`0x02`) request to a `0600` UDS socket.
    pub struct WebviewIpcClient;

    impl WebviewIpcClient {
        pub fn send(
            sock_path: &Path,
            req: &WebviewIpcRequest,
        ) -> Result<WebviewIpcResponse, WebviewError> {
            let mut stream = connect_verified_uds(sock_path)?;
            let mut encoded = serde_json::to_vec(req)
                .map_err(|e| WebviewError::Ipc(format!("encode request failed: {e}")))?;
            if encoded.len() > MAX_IPC_FRAME_BYTES {
                return Err(WebviewError::Ipc(format!(
                    "encoded request exceeds {MAX_IPC_FRAME_BYTES} bytes"
                )));
            }
            encoded.push(b'\n');
            stream
                .write_all(&encoded)
                .map_err(|e| WebviewError::Ipc(format!("write request failed: {e}")))?;
            stream
                .flush()
                .map_err(|e| WebviewError::Ipc(format!("flush request failed: {e}")))?;
            let mut reader = BufReader::new(stream);
            let line = read_bounded_line(&mut reader, MAX_IPC_FRAME_BYTES)?;
            crate::precheck_json_depth(line.as_bytes(), crate::MAX_JSON_NESTING_DEPTH)?;
            serde_json::from_str::<WebviewIpcResponse>(&line)
                .map_err(|e| WebviewError::Ipc(format!("decode response failed: {e}")))
        }

        /// Sends one tagged `0x01` JSON request and optionally reads a follow-up `0x02` PNG frame.
        pub fn send_tagged(
            sock_path: &Path,
            req: &WebviewIpcRequest,
        ) -> Result<(WebviewIpcResponse, Option<Vec<u8>>), WebviewError> {
            let mut stream = connect_verified_uds(sock_path)?;
            let encoded = serde_json::to_vec(req)
                .map_err(|e| WebviewError::Ipc(format!("encode request failed: {e}")))?;
            write_tagged_frame_to_stream(&mut stream, &TaggedIpcFrame::Json(encoded))?;
            let resp_frame = read_tagged_frame_from_stream(&mut stream, None)?;
            let resp_json = match resp_frame {
                TaggedIpcFrame::Json(bytes) => bytes,
                TaggedIpcFrame::BinaryMedia(_) => {
                    return Err(WebviewError::Ipc(
                        "expected JSON tag 0x01 response frame".to_owned(),
                    ));
                }
            };
            let resp = serde_json::from_slice::<WebviewIpcResponse>(&resp_json)
                .map_err(|e| WebviewError::Ipc(format!("decode response failed: {e}")))?;
            let expects_media = resp.ok
                && resp
                    .payload
                    .as_ref()
                    .and_then(|p| p.get("binary_media_following"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            if expects_media {
                let media_frame = read_tagged_frame_from_stream(&mut stream, None)?;
                match media_frame {
                    TaggedIpcFrame::BinaryMedia(png) => Ok((resp, Some(png))),
                    TaggedIpcFrame::Json(_) => Err(WebviewError::Ipc(
                        "expected binary media tag 0x02 frame".to_owned(),
                    )),
                }
            } else {
                Ok((resp, None))
            }
        }
    }
}

#[cfg(unix)]
pub use unix_uds::{WebviewIpcClient, WebviewIpcServer};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_rejects_nul_frames_and_control_chars_in_element_seeds() {
        let engine = IsolatedWebviewEngine::default();
        let nul_resp = dispatch_ipc_json(&engine, b"{\"op\":\"Ping\"}\0");
        assert!(!nul_resp.ok);

        let prof =
            BrowserProfileId::parse("ipc-test").unwrap_or_else(|e| panic!("profile id: {e}"));
        let bad_seed_resp = dispatch_ipc_request(
            &engine,
            WebviewIpcRequest::Navigate {
                profile: prof,
                url: "https://example.org".to_owned(),
                resolved_ips: Vec::new(),
                elements: vec![IpcElementSeed {
                    role: "button\u{202E}".to_owned(),
                    accessible_name: "Save".to_owned(),
                }],
            },
        );
        assert!(!bad_seed_resp.ok);
    }

    #[cfg(unix)]
    #[test]
    fn client_rejects_group_or_world_accessible_socket() {
        use std::os::unix::fs::PermissionsExt;
        use uuid::Uuid;

        let sock = std::env::temp_dir().join(format!("srx-ipc-mode-{}.sock", Uuid::now_v7()));
        let _server = WebviewIpcServer::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
        assert!(matches!(
            WebviewIpcClient::send(&sock, &WebviewIpcRequest::Ping),
            Err(WebviewError::Ipc(_))
        ));
    }
}
