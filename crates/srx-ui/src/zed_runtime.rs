//! Clean-room `K-INV-15`-compliant headless workbench models for Wave 3 Zed parity:
//! DAP debugger, trust-gated REPL, SSH/WSL 2/DevContainer remote sessions, and signed WASI
//! extensions (`FF-110`, `FF-111`, `FF-113`, `FF-162`, `FF-164`, `FF-166`).

use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use std::collections::VecDeque;

/// Maximum scrubbed lines retained in the DAP debug console ring.
pub const MAX_DEBUG_CONSOLE_LINES: usize = 500;
/// Maximum sanitized output bytes retained per REPL cell.
pub const MAX_REPL_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum breakpoints tracked in [`DapWorkbenchModel`].
pub const MAX_DAP_BREAKPOINTS: usize = 1_024;
/// Maximum watch expressions tracked in [`DapWorkbenchModel`].
pub const MAX_DAP_WATCHES: usize = 256;
/// Maximum executed cells retained in [`ReplWorkbenchModel`].
pub const MAX_REPL_CELLS: usize = 1_024;
/// Maximum remote sessions tracked in [`RemoteWorkbenchModel`].
pub const MAX_REMOTE_SESSIONS: usize = 128;
/// Maximum forwarded ports per remote session.
pub const MAX_FORWARDED_PORTS: usize = 64;
/// Maximum installed WASI extensions tracked in [`ExtensionWorkbenchModel`].
pub const MAX_WASI_EXTENSIONS: usize = 256;

const fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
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

fn has_unsafe_control_or_invisible(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn is_safe_ident(s: &str, max_bytes: usize) -> bool {
    !s.is_empty() && s.len() <= max_bytes && s.trim() == s && !has_unsafe_control_or_invisible(s)
}

fn is_safe_rel_path(path: &str) -> bool {
    is_safe_ident(path, 1_024) && !path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Strips ANSI escape sequences, C0/C1 control chars (except `\n`), and invisible/BiDi/Tag chars.
pub fn sanitize_runtime_output(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.peek() == Some(&']');
                    let _ = chars.next();
                    while let Some(ch) = chars.next() {
                        if is_osc && ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_invisible_or_bidi(c) || (c.is_control() && c != '\n') {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

fn is_sensitive_or_mutating_expr(expr: &str) -> bool {
    let mut normalized = String::with_capacity(expr.len());
    let mut prev_space = false;
    for c in expr.chars() {
        if is_invisible_or_bidi(c) || c.is_control() {
            continue;
        }
        if c.is_whitespace() {
            if !prev_space {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            normalized.push(c.to_ascii_lowercase());
            prev_space = false;
        }
    }
    normalized.contains("std::fs::remove")
        || normalized.contains("std::process::command")
        || normalized.contains("os.system")
        || normalized.contains("subprocess")
        || normalized.contains("exec(")
        || normalized.contains("eval(")
        || normalized.contains("rm -rf")
        || normalized.contains("secret")
        || normalized.contains("token")
}

/// Breakpoint trigger variant inside [`DapWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DapBreakpointKind {
    Line,
    Conditional(String),
    HitCount(u32),
    Logpoint(String),
}

/// One editor breakpoint entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapBreakpoint {
    pub id: u64,
    pub rel_path: String,
    pub line_1based: usize,
    pub kind: DapBreakpointKind,
    pub enabled: bool,
}

/// One stack frame in the DAP Call Stack view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapStackFrame {
    pub id: u64,
    pub name: String,
    pub rel_path: String,
    pub line_1based: usize,
}

/// One variable entry in the DAP Variables view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapVariable {
    pub name: String,
    pub value: String,
    pub ty: String,
}

/// One Watch panel entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEntry {
    pub expression: String,
    pub last_value: Option<String>,
}

/// Stepping control actions supported by [`DapWorkbenchModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DapStepAction {
    Continue,
    Pause,
    StepOver,
    StepInto,
    StepOut,
    Restart,
    Stop,
}

/// Headless DAP debugger workbench state.
#[derive(Debug, Default)]
pub struct DapWorkbenchModel {
    pub active: bool,
    pub paused: bool,
    pub last_action: Option<DapStepAction>,
    next_bp_id: u64,
    breakpoints: Vec<DapBreakpoint>,
    pub call_stack: Vec<DapStackFrame>,
    pub variables: Vec<DapVariable>,
    watch: Vec<WatchEntry>,
    console: VecDeque<String>,
}

impl DapWorkbenchModel {
    pub fn breakpoints(&self) -> &[DapBreakpoint] {
        &self.breakpoints
    }

    pub fn watch(&self) -> &[WatchEntry] {
        &self.watch
    }

    pub fn console(&self) -> &VecDeque<String> {
        &self.console
    }

    pub fn add_breakpoint(
        &mut self,
        rel_path: impl Into<String>,
        line_1based: usize,
        kind: DapBreakpointKind,
        kiosk_tv: bool,
    ) -> Result<u64, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let rel_path = rel_path.into();
        if line_1based == 0 || !is_safe_rel_path(&rel_path) {
            return Err(SurfaceError::Platform("invalid breakpoint".to_owned()));
        }
        if self.breakpoints.len() >= MAX_DAP_BREAKPOINTS {
            return Err(SurfaceError::Platform(
                "breakpoint limit exceeded".to_owned(),
            ));
        }
        self.next_bp_id = self.next_bp_id.saturating_add(1);
        let id = self.next_bp_id;
        self.breakpoints.push(DapBreakpoint {
            id,
            rel_path,
            line_1based,
            kind,
            enabled: true,
        });
        Ok(id)
    }

    pub fn toggle_breakpoint(&mut self, id: u64, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(bp) = self.breakpoints.iter_mut().find(|b| b.id == id) {
            bp.enabled = !bp.enabled;
            return Ok(bp.enabled);
        }
        Err(SurfaceError::Platform("breakpoint not found".to_owned()))
    }

    pub fn add_watch(
        &mut self,
        expr: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let expr = expr.into();
        if !is_safe_ident(&expr, 1_024) || is_sensitive_or_mutating_expr(&expr) {
            return Err(SurfaceError::Platform(
                "mutating or sensitive watch expression blocked".to_owned(),
            ));
        }
        if self.watch.len() >= MAX_DAP_WATCHES {
            return Err(SurfaceError::Platform("watch limit exceeded".to_owned()));
        }
        self.watch.push(WatchEntry {
            expression: expr,
            last_value: None,
        });
        Ok(())
    }

    pub fn step(&mut self, action: DapStepAction, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.last_action = Some(action);
        match action {
            DapStepAction::Stop => {
                self.active = false;
                self.paused = false;
            }
            DapStepAction::Pause => {
                self.active = true;
                self.paused = true;
            }
            DapStepAction::Continue => {
                self.active = true;
                self.paused = false;
            }
            DapStepAction::StepOver
            | DapStepAction::StepInto
            | DapStepAction::StepOut
            | DapStepAction::Restart => {
                self.active = true;
                self.paused = true;
            }
        }
        Ok(())
    }

    pub fn push_console_line(&mut self, raw: &str) {
        if self.console.len() >= MAX_DEBUG_CONSOLE_LINES {
            self.console.pop_front();
        }
        self.console.push_back(sanitize_runtime_output(raw, 4_096));
    }
}

/// Trust state gating interactive REPL code execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplTrustState {
    #[default]
    Untrusted,
    Trusted {
        granted_by: String,
    },
}

/// One executed or queued cell inside [`ReplWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplCell {
    pub id: u64,
    pub code: String,
    pub output: String,
    pub completed: bool,
}

/// Trust-gated interactive REPL model.
#[derive(Debug, Default)]
pub struct ReplWorkbenchModel {
    pub trust: ReplTrustState,
    next_cell_id: u64,
    cells: Vec<ReplCell>,
    pub interrupted: bool,
}

impl ReplWorkbenchModel {
    pub fn cells(&self) -> &[ReplCell] {
        &self.cells
    }

    pub fn grant_trust(
        &mut self,
        granted_by: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let who = granted_by.into();
        if !is_safe_ident(&who, 256) {
            return Err(SurfaceError::Platform("invalid trust grantor".to_owned()));
        }
        self.trust = ReplTrustState::Trusted { granted_by: who };
        Ok(())
    }

    pub fn queue_cell(
        &mut self,
        code: impl Into<String>,
        simulated_output: &str,
        kiosk_tv: bool,
    ) -> Result<u64, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !matches!(self.trust, ReplTrustState::Trusted { .. }) {
            return Err(SurfaceError::Platform(
                "REPL execution denied: workspace untrusted".to_owned(),
            ));
        }
        let code = code.into();
        if code.len() > MAX_REPL_OUTPUT_BYTES {
            return Err(SurfaceError::Platform(
                "REPL cell code exceeds size cap".to_owned(),
            ));
        }
        if self.cells.len() >= MAX_REPL_CELLS {
            return Err(SurfaceError::Platform(
                "REPL cell limit exceeded".to_owned(),
            ));
        }
        self.next_cell_id = self.next_cell_id.saturating_add(1);
        let id = self.next_cell_id;
        self.cells.push(ReplCell {
            id,
            code,
            output: sanitize_runtime_output(simulated_output, MAX_REPL_OUTPUT_BYTES),
            completed: true,
        });
        self.interrupted = false;
        Ok(id)
    }

    pub fn interrupt(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.interrupted = true;
        Ok(())
    }

    pub fn restart(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.cells.clear();
        self.interrupted = false;
        Ok(())
    }
}

/// Remote workspace transport kind (`FF-110`, `FF-111`, `FF-113`, `FF-164`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteTargetKind {
    Ssh,
    Wsl2Vsock,
    DevContainer,
}

/// One remote session entry tracked in [`RemoteWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSessionEntry {
    pub id: String,
    pub label: String,
    pub kind: RemoteTargetKind,
    pub transport: String,
    pub trusted: bool,
    pub connected: bool,
    pub forwarded_ports: Vec<u16>,
}

/// Headless SSH / WSL 2 (`vsock`-only) / DevContainer remote sessions workbench.
#[derive(Debug, Default)]
pub struct RemoteWorkbenchModel {
    sessions: Vec<RemoteSessionEntry>,
}

impl RemoteWorkbenchModel {
    pub fn sessions(&self) -> &[RemoteSessionEntry] {
        &self.sessions
    }

    pub fn connect(
        &mut self,
        entry: RemoteSessionEntry,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !is_safe_ident(&entry.id, 128)
            || !is_safe_ident(&entry.label, 256)
            || !is_safe_ident(&entry.transport, 64)
        {
            return Err(SurfaceError::Platform(
                "invalid remote session metadata".to_owned(),
            ));
        }
        if entry.forwarded_ports.len() > MAX_FORWARDED_PORTS || entry.forwarded_ports.contains(&0) {
            return Err(SurfaceError::Platform("invalid forwarded ports".to_owned()));
        }
        if entry.kind == RemoteTargetKind::Wsl2Vsock && entry.transport != "vsock" {
            return Err(SurfaceError::Platform(
                "WSL 2 remote sessions require vsock transport".to_owned(),
            ));
        }
        if entry.kind == RemoteTargetKind::DevContainer && !entry.trusted {
            return Err(SurfaceError::Platform(
                "DevContainer requires explicit trust grant before connecting".to_owned(),
            ));
        }
        let mut connected = entry;
        connected.connected = true;
        if let Some(existing) = self.sessions.iter_mut().find(|s| s.id == connected.id) {
            *existing = connected;
        } else {
            if self.sessions.len() >= MAX_REMOTE_SESSIONS {
                return Err(SurfaceError::Platform(
                    "remote session limit exceeded".to_owned(),
                ));
            }
            self.sessions.push(connected);
        }
        Ok(())
    }

    pub fn disconnect(&mut self, id: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) {
            s.connected = false;
            return Ok(());
        }
        Err(SurfaceError::Platform(
            "remote session not found".to_owned(),
        ))
    }

    pub fn forward_port(
        &mut self,
        id: &str,
        port: u16,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if port == 0 {
            return Err(SurfaceError::Platform("port 0 rejected".to_owned()));
        }
        let s = self
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| SurfaceError::Platform("remote session not found".to_owned()))?;
        if !s.forwarded_ports.contains(&port) {
            if s.forwarded_ports.len() >= MAX_FORWARDED_PORTS {
                return Err(SurfaceError::Platform(
                    "forwarded port limit exceeded".to_owned(),
                ));
            }
            s.forwarded_ports.push(port);
        }
        Ok(())
    }
}

/// Installed or candidate signed `WASI 0.3` extension metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasiExtensionEntry {
    pub id: String,
    pub version: String,
    pub verified_signature: bool,
    pub capabilities: Vec<String>,
    pub enabled: bool,
}

/// Headless signed `WASI 0.3` extension manager workbench.
#[derive(Debug, Default)]
pub struct ExtensionWorkbenchModel {
    extensions: Vec<WasiExtensionEntry>,
}

impl ExtensionWorkbenchModel {
    pub fn extensions(&self) -> &[WasiExtensionEntry] {
        &self.extensions
    }

    pub fn install(
        &mut self,
        entry: WasiExtensionEntry,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !entry.verified_signature {
            return Err(SurfaceError::Platform(
                "unsigned WASI extension refused".to_owned(),
            ));
        }
        if !is_safe_rel_path(&entry.id)
            || entry.id.len() > 128
            || !is_safe_ident(&entry.version, 64)
            || entry.capabilities.iter().any(|c| !is_safe_ident(c, 128))
        {
            return Err(SurfaceError::Platform(
                "invalid extension metadata".to_owned(),
            ));
        }
        self.extensions.retain(|e| e.id != entry.id);
        if self.extensions.len() >= MAX_WASI_EXTENSIONS {
            return Err(SurfaceError::Platform(
                "extension limit exceeded".to_owned(),
            ));
        }
        self.extensions.push(entry);
        Ok(())
    }

    pub fn toggle_enabled(&mut self, id: &str, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let ext = self
            .extensions
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| SurfaceError::Platform("extension not found".to_owned()))?;
        ext.enabled = !ext.enabled;
        Ok(ext.enabled)
    }

    pub fn uninstall(&mut self, id: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.extensions.retain(|e| e.id != id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_dcs_apc_two_byte_esc_and_invisible_tag_chars() {
        let raw = "ok\x1bPdcs\x1b\\\x1b_apc\x1b\\\x1bc\u{200B}\u{E0001}end";
        assert_eq!(sanitize_runtime_output(raw, 128), "okend");
    }

    #[test]
    fn watch_expr_blocks_invisible_and_whitespace_obfuscation() {
        let mut dap = DapWorkbenchModel::default();
        assert!(dap.add_watch("se\u{200B}cret", false).is_err());
        assert!(dap.add_watch("rm   -rf /", false).is_err());
        assert!(
            dap.add_breakpoint("../escape.rs", 1, DapBreakpointKind::Line, false)
                .is_err()
        );
    }

    #[test]
    fn remote_and_extension_reject_invalid_metadata_and_port_zero() {
        let mut remote = RemoteWorkbenchModel::default();
        assert!(
            remote
                .connect(
                    RemoteSessionEntry {
                        id: "ssh1".to_owned(),
                        label: "dev".to_owned(),
                        kind: RemoteTargetKind::Ssh,
                        transport: "ssh".to_owned(),
                        trusted: true,
                        connected: false,
                        forwarded_ports: vec![0],
                    },
                    false,
                )
                .is_err()
        );
        let mut ext = ExtensionWorkbenchModel::default();
        assert!(
            ext.install(
                WasiExtensionEntry {
                    id: "../evil".to_owned(),
                    version: "1.0.0".to_owned(),
                    verified_signature: true,
                    capabilities: vec![],
                    enabled: true,
                },
                false,
            )
            .is_err()
        );
    }
}
