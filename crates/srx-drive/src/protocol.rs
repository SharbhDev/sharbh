//! Isolated dev/CI drive protocol (`0x0E00..=0x0EFF`) and transport guards (`INV-GUI-10`).

use crate::pixeldiff::{
    ALL_THEME_IDS, PixelDiffConfig, RgbaImage, diff_images, render_swatch_sheet,
};
use serde::{Deserialize, Serialize};
use srx_icons::theme::{ThemeId, spec_for};
use srx_kit::SurfaceError;
use srx_ui::{DesktopShell, HeadlessDesktopBackend};
use std::time::Instant;
use thiserror::Error;

/// Inclusive lower bound for `srx-drive` opcodes.
pub const DRIVE_OPCODE_MIN: u16 = 0x0E00;
/// Inclusive upper bound for `srx-drive` opcodes.
pub const DRIVE_OPCODE_MAX: u16 = 0x0EFF;
/// Expected Unix socket permission bits (`0o600`).
pub const REQUIRED_UNIX_SOCKET_MODE: u32 = 0o600;
/// Maximum serialized `DriveRequest` size (`64 KiB`).
pub const MAX_DRIVE_REQUEST_BYTES: usize = 64 * 1024;
/// Maximum byte length of `DriveResponse.error`.
pub const MAX_DRIVE_ERROR_BYTES: usize = 4_096;

pub(crate) fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) fn is_invisible_format(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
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

pub(crate) fn sanitize_drive_error(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            _ => {
                if c.is_control() || is_invisible_format(c) {
                    continue;
                }
                if out.len() + c.len_utf8() > MAX_DRIVE_ERROR_BYTES {
                    break;
                }
                out.push(c);
            }
        }
    }
    out
}
/// Maximum frame count accepted by `DriveRunner::run_bench`.
pub const MAX_DRIVE_FRAMES: u64 = 1_000_000;
/// Maximum morph cycle count accepted by `DriveRunner::run_morph_stability`.
pub const MAX_DRIVE_MORPH_CYCLES: usize = 10_000;

/// Errors returned by `srx-drive` protocol validation and execution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DriveError {
    #[error("opcode {0:#06x} is outside the 0x0E00..=0x0EFF drive range")]
    InvalidOpcode(u16),
    #[error("forbidden drive transport endpoint: {0}")]
    ForbiddenTransport(String),
    #[error("insecure Unix socket mode {0:#o}; expected 0o600")]
    InsecureSocketMode(u32),
    #[error("synthetic Cedar ApprovalReceipt signing is forbidden (INV-GUI-10)")]
    SyntheticReceiptForbidden,
    #[error("image dimension mismatch: {lhs_w}x{lhs_h} vs {rhs_w}x{rhs_h}")]
    DimensionMismatch {
        lhs_w: u32,
        lhs_h: u32,
        rhs_w: u32,
        rhs_h: u32,
    },
    #[error("surface error: {0}")]
    Surface(String),
    #[error("codec error: {0}")]
    Codec(String),
}

impl From<SurfaceError> for DriveError {
    fn from(value: SurfaceError) -> Self {
        Self::Surface(value.to_string())
    }
}

/// Canonical `srx-drive` opcode space (`0x0E00..=0x0EFF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum DriveOpcode {
    Ping = 0x0E00,
    RenderFrame = 0x0E01,
    MorphWorkspace = 0x0E02,
    DiffFrames = 0x0E03,
    SwatchAudit = 0x0E04,
    Benchmark = 0x0E05,
    RunWorkloads = 0x0E06,
    QueryTelemetry = 0x0E07,
    /// Explicitly rejected by [`DriveTransportGuard`] (`INV-GUI-10`).
    SubmitSyntheticReceipt = 0x0E0F,
}

impl DriveOpcode {
    /// Returns the raw `u16` opcode value.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses a raw opcode, rejecting values outside `0x0E00..=0x0EFF`.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0x0E00 => Some(Self::Ping),
            0x0E01 => Some(Self::RenderFrame),
            0x0E02 => Some(Self::MorphWorkspace),
            0x0E03 => Some(Self::DiffFrames),
            0x0E04 => Some(Self::SwatchAudit),
            0x0E05 => Some(Self::Benchmark),
            0x0E06 => Some(Self::RunWorkloads),
            0x0E07 => Some(Self::QueryTelemetry),
            0x0E0F => Some(Self::SubmitSyntheticReceipt),
            _ => None,
        }
    }
}

/// Serializable drive request envelope encoded with `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveRequest {
    pub opcode: u16,
    pub payload: Vec<u8>,
}

impl DriveRequest {
    /// Encodes the request into `postcard` bytes after checking the payload and frame size ceiling.
    pub fn encode(&self) -> Result<Vec<u8>, DriveError> {
        if self.payload.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive payload exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        let bytes = postcard::to_stdvec(self).map_err(|e| DriveError::Codec(e.to_string()))?;
        if bytes.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive frame exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        Ok(bytes)
    }

    /// Decodes a request from `postcard` bytes and verifies size, trailing bytes, opcode, and security bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, DriveError> {
        if bytes.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive frame exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        let (req, rem): (Self, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|e| DriveError::Codec(e.to_string()))?;
        if !rem.is_empty() {
            return Err(DriveError::Codec(format!(
                "drive request has {} trailing byte(s)",
                rem.len()
            )));
        }
        let Some(opcode) = DriveOpcode::from_u16(req.opcode) else {
            return Err(DriveError::InvalidOpcode(req.opcode));
        };
        if opcode == DriveOpcode::SubmitSyntheticReceipt {
            return Err(DriveError::SyntheticReceiptForbidden);
        }
        if req.payload.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive payload exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        Ok(req)
    }
}

/// Transport and security boundary validator for `srx-drive` (`INV-GUI-10`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DriveTransportGuard;

impl DriveTransportGuard {
    /// Creates a new transport guard.
    pub const fn new() -> Self {
        Self
    }

    /// Blocks network transports and accepts only local absolute Unix domain socket paths.
    pub fn validate_endpoint(&self, endpoint: &str) -> Result<(), DriveError> {
        if endpoint.is_empty()
            || endpoint
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c) || c.is_whitespace())
        {
            return Err(DriveError::ForbiddenTransport(sanitize_drive_error(
                endpoint,
            )));
        }
        let path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
        if path.contains("://")
            || path.contains('\\')
            || !path.starts_with('/')
            || path.contains("//")
            || path.ends_with('/')
            || path.ends_with('.')
            || path.len() < 2
            || path.len() > 104
            || path.split('/').any(|seg| seg == ".." || seg == ".")
        {
            return Err(DriveError::ForbiddenTransport(sanitize_drive_error(
                endpoint,
            )));
        }
        Ok(())
    }

    /// Verifies that a Unix socket uses strict owner-only `0o600` permissions with no special bits.
    pub fn validate_unix_mode(&self, mode: u32) -> Result<(), DriveError> {
        let perms = mode & 0o7777;
        if perms != REQUIRED_UNIX_SOCKET_MODE {
            return Err(DriveError::InsecureSocketMode(perms));
        }
        Ok(())
    }

    /// Enforces `0x0E00..=0x0EFF` bounds and forbids synthetic `Cedar` `ApprovalReceipt` opcodes.
    pub fn authorize_opcode(&self, raw: u16) -> Result<DriveOpcode, DriveError> {
        if !(DRIVE_OPCODE_MIN..=DRIVE_OPCODE_MAX).contains(&raw) {
            return Err(DriveError::InvalidOpcode(raw));
        }
        let opcode = DriveOpcode::from_u16(raw).ok_or(DriveError::InvalidOpcode(raw))?;
        if opcode == DriveOpcode::SubmitSyntheticReceipt {
            return Err(DriveError::SyntheticReceiptForbidden);
        }
        Ok(opcode)
    }
}

/// Result of running repeated workspace morph cycles (`VER-SURF-26`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MorphStabilityReport {
    pub cycles: usize,
    pub mode_diff_ratio: f64,
    pub webviews: usize,
}

/// Result after the runner renders and compares swatch sheets for all 22 themes (`VER-SURF-66`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwatchAuditReport {
    pub theme_count: usize,
    pub distinct_sheets: usize,
    pub slugs: Vec<&'static str>,
}

/// Result of a headless frame benchmark run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchReport {
    pub frames: u64,
    pub elapsed_ms: u128,
    pub theme_slug: &'static str,
}

/// Headless driver orchestrating smoke, swatch, and benchmark runs without network sockets.
#[derive(Debug, Default, Clone, Copy)]
pub struct DriveRunner;

impl DriveRunner {
    /// Creates a new headless drive runner.
    pub const fn new() -> Self {
        Self
    }

    /// Executes `cycles` morph transitions and verifies `ThreadFirst` and `IdeFull` frames differ.
    pub fn run_morph_stability(
        &self,
        shell: &mut DesktopShell,
        cycles: usize,
    ) -> Result<MorphStabilityReport, DriveError> {
        if cycles == 0 || cycles > MAX_DRIVE_MORPH_CYCLES {
            return Err(DriveError::Surface(format!(
                "morph cycles must be between 1 and {MAX_DRIVE_MORPH_CYCLES}"
            )));
        }
        let initial_mode = shell.layout.mode;
        let before = RgbaImage::from_frame(shell.render_frame(0)?);
        let mut expected_mode = initial_mode;
        for _ in 0..cycles {
            let next = shell.morph_workspace();
            if next == expected_mode {
                return Err(DriveError::Surface("morph did not toggle mode".to_owned()));
            }
            expected_mode = next;
        }
        // Toggle once more if cycles returned to the initial mode so we compare distinct modes.
        if shell.layout.mode == initial_mode {
            let _ = shell.morph_workspace();
        }
        let after = RgbaImage::from_frame(shell.render_frame(0)?);
        let diff = diff_images(&before, &after, PixelDiffConfig::default())?;
        if diff.changed_pixels == 0 {
            return Err(DriveError::Surface(
                "morph produced identical frames for ThreadFirst and IdeFull".to_owned(),
            ));
        }
        Ok(MorphStabilityReport {
            cycles,
            mode_diff_ratio: diff.changed_ratio,
            webviews: shell.webview_count(),
        })
    }

    /// Renders swatch sheets for all 22 Trinity schema v2 themes (`cvd_safe = false`).
    pub fn run_swatch_audit(&self) -> Result<SwatchAuditReport, DriveError> {
        self.run_swatch_audit_cvd(false)
    }

    /// Renders swatch sheets for all 22 Trinity schema v2 themes with optional CVD-safe tokens.
    pub fn run_swatch_audit_cvd(&self, cvd_safe: bool) -> Result<SwatchAuditReport, DriveError> {
        let mut sheets = Vec::with_capacity(ALL_THEME_IDS.len());
        let mut slugs = Vec::with_capacity(ALL_THEME_IDS.len());
        for theme_id in ALL_THEME_IDS {
            let spec = spec_for(theme_id, cvd_safe);
            sheets.push(render_swatch_sheet(spec));
            slugs.push(theme_id.slug());
        }
        let mut distinct = 0usize;
        for (i, sheet) in sheets.iter().enumerate() {
            let duplicate = sheets[..i].iter().any(|prev| prev.pixels == sheet.pixels);
            if !duplicate {
                distinct += 1;
            }
        }
        Ok(SwatchAuditReport {
            theme_count: sheets.len(),
            distinct_sheets: distinct,
            slugs,
        })
    }

    /// Executes a deterministic headless render benchmark.
    pub fn run_bench(&self, frames: u64, theme_id: ThemeId) -> Result<BenchReport, DriveError> {
        if frames == 0 || frames > MAX_DRIVE_FRAMES {
            return Err(DriveError::Surface(format!(
                "bench frames must be between 1 and {MAX_DRIVE_FRAMES}"
            )));
        }
        let mut shell =
            DesktopShell::new(Box::new(HeadlessDesktopBackend::default()), false, theme_id);
        let start = Instant::now();
        for idx in 0..frames {
            let _frame = shell.render_frame(idx)?;
        }
        Ok(BenchReport {
            frames,
            elapsed_ms: start.elapsed().as_millis(),
            theme_slug: theme_id.slug(),
        })
    }
}

/// Serializable response envelope returned by `srx-drive` transport servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveResponse {
    pub opcode: u16,
    pub ok: bool,
    pub payload: Vec<u8>,
    pub error: Option<String>,
}

impl DriveResponse {
    /// Encodes the response into bounded `postcard` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, DriveError> {
        if self.payload.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive response payload exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        if self
            .error
            .as_deref()
            .is_some_and(|e| e.len() > MAX_DRIVE_ERROR_BYTES)
        {
            return Err(DriveError::Codec(format!(
                "drive response error exceeds {MAX_DRIVE_ERROR_BYTES} B cap"
            )));
        }
        let bytes = postcard::to_stdvec(self).map_err(|e| DriveError::Codec(e.to_string()))?;
        if bytes.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive response exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        Ok(bytes)
    }

    /// Decodes a bounded `postcard` response envelope and rejects trailing bytes or invalid opcodes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DriveError> {
        if bytes.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive response exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        let (resp, rem): (Self, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|e| DriveError::Codec(e.to_string()))?;
        if !rem.is_empty() {
            return Err(DriveError::Codec(format!(
                "drive response has {} trailing byte(s)",
                rem.len()
            )));
        }
        if resp.payload.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive response payload exceeds {MAX_DRIVE_REQUEST_BYTES} B cap"
            )));
        }
        if resp.ok && resp.error.is_some() {
            return Err(DriveError::Codec(
                "successful drive response must not carry an error".to_owned(),
            ));
        }
        if resp.error.as_deref().is_some_and(|e| {
            e.len() > MAX_DRIVE_ERROR_BYTES
                || e.chars().any(|c| c.is_control() || is_invisible_format(c))
        }) {
            return Err(DriveError::Codec(
                "drive response error exceeds cap or contains control/BiDi/invisible chars"
                    .to_owned(),
            ));
        }
        if resp.opcode == 0 {
            if resp.ok {
                return Err(DriveError::InvalidOpcode(0));
            }
        } else {
            let parsed =
                DriveOpcode::from_u16(resp.opcode).ok_or(DriveError::InvalidOpcode(resp.opcode))?;
            if parsed == DriveOpcode::SubmitSyntheticReceipt {
                return Err(DriveError::SyntheticReceiptForbidden);
            }
        }
        Ok(resp)
    }
}

#[cfg(unix)]
mod uds {
    use super::{
        DriveError, DriveOpcode, DriveRequest, DriveResponse, DriveRunner, DriveTransportGuard,
        MAX_DRIVE_REQUEST_BYTES, REQUIRED_UNIX_SOCKET_MODE, sanitize_drive_error,
    };
    use srx_icons::theme::ThemeId;
    use srx_kit::{IntentEffect, UiIntent};
    use srx_proto::{LocalIpcTransport, PeerEvidence, UnixUdsTransport};
    use srx_ui::DesktopShell;
    use std::fs::{self, Permissions};
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const IO_TIMEOUT: Duration = Duration::from_secs(30);

    fn write_framed(stream: &mut UnixStream, bytes: &[u8]) -> Result<(), DriveError> {
        if bytes.is_empty() || bytes.len() > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive frame length {} outside 1..={MAX_DRIVE_REQUEST_BYTES}",
                bytes.len()
            )));
        }
        let len_prefix = (bytes.len() as u32).to_be_bytes();
        stream
            .write_all(&len_prefix)
            .and_then(|()| stream.write_all(bytes))
            .and_then(|()| stream.flush())
            .map_err(|e| DriveError::Surface(format!("UDS write failed: {e}")))
    }

    fn read_framed(stream: &mut UnixStream) -> Result<Vec<u8>, DriveError> {
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .map_err(|e| DriveError::Surface(format!("UDS header read failed: {e}")))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_DRIVE_REQUEST_BYTES {
            return Err(DriveError::Codec(format!(
                "drive frame length {len} outside 1..={MAX_DRIVE_REQUEST_BYTES}"
            )));
        }
        let mut buf = vec![0u8; len];
        stream
            .read_exact(&mut buf)
            .map_err(|e| DriveError::Surface(format!("UDS payload read failed: {e}")))?;
        Ok(buf)
    }

    /// Synchronous pure-Rust `0600` Unix domain socket server for `srx-drive` (`INV-GUI-10`).
    #[derive(Debug)]
    pub struct DriveUdsServer {
        listener: UnixListener,
        path: PathBuf,
        owner_uid: u32,
        dev: u64,
        ino: u64,
    }

    impl DriveUdsServer {
        /// Validates parent dir, refuses non-socket overwrite, binds, enforces `0o600`, and records owner UID.
        pub fn bind(endpoint: &str) -> Result<Self, DriveError> {
            let guard = DriveTransportGuard::new();
            guard.validate_endpoint(endpoint)?;
            let raw_path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
            let path = PathBuf::from(raw_path);
            let parent = path
                .parent()
                .ok_or_else(|| DriveError::ForbiddenTransport(sanitize_drive_error(endpoint)))?;
            UnixUdsTransport::verify_private_dir(parent).map_err(|e| {
                DriveError::ForbiddenTransport(sanitize_drive_error(&e.to_string()))
            })?;
            let parent_meta = fs::symlink_metadata(parent)
                .map_err(|e| DriveError::Surface(format!("UDS parent stat failed: {e}")))?;

            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink()
                        || !meta.file_type().is_socket()
                        || meta.uid() != parent_meta.uid()
                    {
                        return Err(DriveError::ForbiddenTransport(format!(
                            "refusing to unlink non-socket or foreign path {}",
                            sanitize_drive_error(&path.display().to_string())
                        )));
                    }
                    fs::remove_file(&path).map_err(|e| {
                        DriveError::Surface(format!("stale UDS remove failed: {e}"))
                    })?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(DriveError::Surface(format!("UDS stat failed: {e}")));
                }
            }

            let listener = UnixListener::bind(&path)
                .map_err(|e| DriveError::Surface(format!("UDS bind failed: {e}")))?;
            if let Err(err) =
                fs::set_permissions(&path, Permissions::from_mode(REQUIRED_UNIX_SOCKET_MODE))
            {
                drop(listener);
                let _ = fs::remove_file(&path);
                return Err(DriveError::Surface(format!("UDS chmod 0600 failed: {err}")));
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    drop(listener);
                    let _ = fs::remove_file(&path);
                    return Err(DriveError::Surface(format!("UDS stat failed: {err}")));
                }
            };
            if meta.file_type().is_symlink()
                || !meta.file_type().is_socket()
                || meta.uid() != parent_meta.uid()
            {
                drop(listener);
                let _ = fs::remove_file(&path);
                return Err(DriveError::ForbiddenTransport(sanitize_drive_error(
                    endpoint,
                )));
            }
            if let Err(err) = guard.validate_unix_mode(meta.mode()) {
                drop(listener);
                let _ = fs::remove_file(&path);
                return Err(err);
            }
            Ok(Self {
                listener,
                path,
                owner_uid: meta.uid(),
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }

        /// Returns the bound filesystem socket path.
        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Accepts and handles exactly one `srx-drive` request frame from the owning UID.
        pub fn serve_one(&self, shell: &mut DesktopShell) -> Result<DriveOpcode, DriveError> {
            let (mut stream, _addr) = self
                .listener
                .accept()
                .map_err(|e| DriveError::Surface(format!("UDS accept failed: {e}")))?;
            let peer = UnixUdsTransport
                .query_peer_evidence(&stream)
                .map_err(|e| DriveError::ForbiddenTransport(e.to_string()))?;
            match peer {
                PeerEvidence::Linux { uid, .. } | PeerEvidence::MacOs { uid, .. }
                    if uid == self.owner_uid => {}
                _ => {
                    return Err(DriveError::ForbiddenTransport(
                        "UDS peer UID does not match socket owner".to_owned(),
                    ));
                }
            }
            stream
                .set_read_timeout(Some(IO_TIMEOUT))
                .map_err(|e| DriveError::Surface(format!("UDS read timeout setup failed: {e}")))?;
            stream
                .set_write_timeout(Some(IO_TIMEOUT))
                .map_err(|e| DriveError::Surface(format!("UDS write timeout setup failed: {e}")))?;

            let raw = read_framed(&mut stream)?;
            let request = match DriveRequest::decode(&raw) {
                Ok(req) => req,
                Err(err) => {
                    let resp = DriveResponse {
                        opcode: 0,
                        ok: false,
                        payload: Vec::new(),
                        error: Some(sanitize_drive_error(&err.to_string())),
                    };
                    if let Ok(encoded) = resp.encode() {
                        let _ = write_framed(&mut stream, &encoded);
                    }
                    return Err(err);
                }
            };

            let guard = DriveTransportGuard::new();
            let opcode = guard.authorize_opcode(request.opcode)?;
            let runner = DriveRunner::new();
            let response = match opcode {
                DriveOpcode::Ping => DriveResponse {
                    opcode: opcode.as_u16(),
                    ok: true,
                    payload: b"pong".to_vec(),
                    error: None,
                },
                DriveOpcode::RenderFrame => {
                    let frame = shell.render_frame(0)?;
                    let info = format!("{}x{}", frame.width, frame.height);
                    DriveResponse {
                        opcode: opcode.as_u16(),
                        ok: true,
                        payload: info.into_bytes(),
                        error: None,
                    }
                }
                DriveOpcode::MorphWorkspace => {
                    match shell.dispatch_intent(UiIntent::MorphWorkspace) {
                        Ok(IntentEffect::WorkspaceMorphed(mode)) => DriveResponse {
                            opcode: opcode.as_u16(),
                            ok: true,
                            payload: format!("{mode:?}").into_bytes(),
                            error: None,
                        },
                        Ok(other) => DriveResponse {
                            opcode: opcode.as_u16(),
                            ok: false,
                            payload: Vec::new(),
                            error: Some(sanitize_drive_error(&format!(
                                "unexpected morph effect: {other:?}"
                            ))),
                        },
                        Err(err) => DriveResponse {
                            opcode: opcode.as_u16(),
                            ok: false,
                            payload: Vec::new(),
                            error: Some(sanitize_drive_error(&err.to_string())),
                        },
                    }
                }
                DriveOpcode::DiffFrames => DriveResponse {
                    opcode: opcode.as_u16(),
                    ok: false,
                    payload: Vec::new(),
                    error: Some("DiffFrames requires offline RGBA inputs".to_owned()),
                },
                DriveOpcode::SwatchAudit => {
                    let report = runner.run_swatch_audit()?;
                    let info = format!("{}/{}", report.distinct_sheets, report.theme_count);
                    DriveResponse {
                        opcode: opcode.as_u16(),
                        ok: true,
                        payload: info.into_bytes(),
                        error: None,
                    }
                }
                DriveOpcode::Benchmark => {
                    let report = runner.run_bench(10, ThemeId::SharbhDark)?;
                    let info = format!("{}:{}", report.frames, report.elapsed_ms);
                    DriveResponse {
                        opcode: opcode.as_u16(),
                        ok: true,
                        payload: info.into_bytes(),
                        error: None,
                    }
                }
                DriveOpcode::RunWorkloads => {
                    let suite = runner.run_workloads_all()?;
                    let payload =
                        serde_json::to_vec(&suite).map_err(|e| DriveError::Codec(e.to_string()))?;
                    DriveResponse {
                        opcode: opcode.as_u16(),
                        ok: suite.all_passed,
                        payload,
                        error: (!suite.all_passed)
                            .then(|| "one or more workloads failed".to_owned()),
                    }
                }
                DriveOpcode::QueryTelemetry => {
                    let lines = shell.telemetry.export_lines()?;
                    DriveResponse {
                        opcode: opcode.as_u16(),
                        ok: true,
                        payload: lines.join("\n").into_bytes(),
                        error: None,
                    }
                }
                DriveOpcode::SubmitSyntheticReceipt => {
                    return Err(DriveError::SyntheticReceiptForbidden);
                }
            };
            let encoded = response.encode()?;
            write_framed(&mut stream, &encoded)?;
            Ok(opcode)
        }
    }

    impl Drop for DriveUdsServer {
        fn drop(&mut self) {
            if fs::symlink_metadata(&self.path).is_ok_and(|m| {
                m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino
            }) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    /// Synchronous pure-Rust `0600` Unix domain socket client for `srx-drive` (`INV-GUI-10`).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct DriveUdsClient;

    impl DriveUdsClient {
        /// Verifies private parent dir, non-symlink socket, `0o600` mode, and matching owner UID.
        pub fn send(endpoint: &str, request: &DriveRequest) -> Result<DriveResponse, DriveError> {
            let guard = DriveTransportGuard::new();
            guard.validate_endpoint(endpoint)?;
            let raw_path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
            let path = Path::new(raw_path);
            let parent = path
                .parent()
                .ok_or_else(|| DriveError::ForbiddenTransport(sanitize_drive_error(endpoint)))?;
            UnixUdsTransport::verify_private_dir(parent).map_err(|e| {
                DriveError::ForbiddenTransport(sanitize_drive_error(&e.to_string()))
            })?;
            let parent_meta = fs::symlink_metadata(parent)
                .map_err(|e| DriveError::Surface(format!("UDS parent stat failed: {e}")))?;
            let meta = fs::symlink_metadata(path)
                .map_err(|e| DriveError::Surface(format!("UDS stat failed: {e}")))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(DriveError::ForbiddenTransport(sanitize_drive_error(
                    endpoint,
                )));
            }
            guard.validate_unix_mode(meta.mode())?;
            if meta.uid() != parent_meta.uid() {
                return Err(DriveError::ForbiddenTransport(
                    "UDS socket owner UID does not match parent directory".to_owned(),
                ));
            }

            let mut stream = UnixStream::connect(path)
                .map_err(|e| DriveError::Surface(format!("UDS connect failed: {e}")))?;
            let peer = UnixUdsTransport
                .query_peer_evidence(&stream)
                .map_err(|e| DriveError::ForbiddenTransport(e.to_string()))?;
            match peer {
                PeerEvidence::Linux { uid, .. } | PeerEvidence::MacOs { uid, .. }
                    if uid == parent_meta.uid() => {}
                _ => {
                    return Err(DriveError::ForbiddenTransport(
                        "UDS server peer UID does not match socket owner".to_owned(),
                    ));
                }
            }
            stream
                .set_read_timeout(Some(IO_TIMEOUT))
                .map_err(|e| DriveError::Surface(format!("UDS read timeout setup failed: {e}")))?;
            stream
                .set_write_timeout(Some(IO_TIMEOUT))
                .map_err(|e| DriveError::Surface(format!("UDS write timeout setup failed: {e}")))?;

            let req_bytes = request.encode()?;
            write_framed(&mut stream, &req_bytes)?;
            let resp_bytes = read_framed(&mut stream)?;
            let resp = DriveResponse::decode(&resp_bytes)?;
            if resp.opcode != request.opcode && !(!resp.ok && resp.opcode == 0) {
                return Err(DriveError::Codec(format!(
                    "mismatched response opcode {:#06x} for request {:#06x}",
                    resp.opcode, request.opcode
                )));
            }
            Ok(resp)
        }
    }
}

#[cfg(unix)]
pub use uds::{DriveUdsClient, DriveUdsServer};

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::WorkspaceMode;

    #[test]
    fn endpoint_and_error_guards_block_double_slash_trailing_dot_and_line_separators() {
        let guard = DriveTransportGuard::new();
        for bad in [
            "/tmp//srx-drive.sock",
            "/tmp/srx-drive.sock.",
            "/tmp/srx\u{2028}drive.sock",
            "/tmp/srx\u{2029}drive.sock",
            "/tmp/srx\u{206A}drive.sock",
        ] {
            assert!(
                matches!(
                    guard.validate_endpoint(bad),
                    Err(DriveError::ForbiddenTransport(_))
                ),
                "expected ForbiddenTransport for {bad:?}"
            );
        }

        let cleaned = sanitize_drive_error("err\u{2028}line\u{206A}end");
        assert_eq!(cleaned, "errlineend");

        let resp = DriveResponse {
            opcode: DriveOpcode::Ping.as_u16(),
            ok: false,
            payload: Vec::new(),
            error: Some("bad\u{2028}sep".to_owned()),
        };
        if let Ok(encoded) = resp.encode() {
            assert!(matches!(
                DriveResponse::decode(&encoded),
                Err(DriveError::Codec(_))
            ));
        }
    }

    #[test]
    fn morph_stability_succeeds_for_even_cycles_starting_in_ide_full() -> Result<(), DriveError> {
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        if shell.layout.mode == WorkspaceMode::ThreadFirst {
            let _ = shell.morph_workspace();
        }
        assert_eq!(shell.layout.mode, WorkspaceMode::IdeFull);
        let report = DriveRunner::new().run_morph_stability(&mut shell, 2)?;
        assert_eq!(report.cycles, 2);
        assert!(report.mode_diff_ratio > 0.0);
        Ok(())
    }
}
