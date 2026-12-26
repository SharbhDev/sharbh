//! Clean-room `K-INV-15`-compliant headless workbench models for Wave 3 Zed parity:
//! DAP debugger, trust-gated REPL, SSH/WSL 2/DevContainer remote sessions, and signed WASI
//! extensions (`FF-110`, `FF-111`, `FF-113`, `FF-162`, `FF-164`, `FF-166`).

use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use srx_policy::{LinearSecretMatcher, SecretMatcher, is_invisible_format};
use std::collections::VecDeque;

/// Maximum scrubbed lines retained in the DAP debug console ring.
pub const MAX_DEBUG_CONSOLE_LINES: usize = 500;
/// Maximum sanitized output bytes retained per REPL cell.
pub const MAX_REPL_OUTPUT_BYTES: usize = 64 * 1024;

/// Strips ANSI CSI/OSC sequences, C0/C1 control chars (except `\n`), and Unicode BiDi controls.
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
                Some(']') => {
                    let _ = chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if is_invisible_format(c) || (c.is_control() && c != '\n') {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    let (redacted, _) = LinearSecretMatcher::new().redact(&out);
    redacted
}

fn is_sensitive_or_mutating_expr(expr: &str) -> bool {
    let lower = expr.to_ascii_lowercase();
    lower.contains("std::fs::remove")
        || lower.contains("std::process::command")
        || lower.contains("os.system")
        || lower.contains("subprocess")
        || lower.contains("exec(")
        || lower.contains("eval(")
        || lower.contains("rm -rf")
        || lower.contains("secret")
        || lower.contains("token")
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
        if line_1based == 0
            || rel_path.trim().is_empty()
            || rel_path.chars().any(is_invisible_format)
        {
            return Err(SurfaceError::Platform("invalid breakpoint".to_owned()));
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
        if expr.trim().is_empty() || is_sensitive_or_mutating_expr(&expr) {
            return Err(SurfaceError::Platform(
                "mutating or sensitive watch expression blocked".to_owned(),
            ));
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
        if who.trim().is_empty() || who.chars().any(is_invisible_format) {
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
        self.next_cell_id = self.next_cell_id.saturating_add(1);
        let id = self.next_cell_id;
        self.cells.push(ReplCell {
            id,
            code: code.into(),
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
        if entry.id.trim().is_empty() || entry.id.chars().any(is_invisible_format) {
            return Err(SurfaceError::Platform("invalid extension id".to_owned()));
        }
        self.extensions.retain(|e| e.id != entry.id);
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
    fn runtime_output_strips_ansi_invisible_and_redacts_secrets() {
        let raw = "\x1b[31mhi\u{200B}\u{202E}\x1b[0m Authorization: Bearer my-secret-jwt sk-test-secret-123";
        let clean = sanitize_runtime_output(raw, 4_096);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("my-secret-jwt"));
        assert!(!clean.contains("sk-test-secret-123"));
        assert!(clean.contains("[REDACTED:SRX]"));
    }

    #[test]
    fn dap_and_repl_redact_secrets_and_reject_invisible_chars() {
        let mut dap = DapWorkbenchModel::default();
        assert!(
            dap.add_breakpoint("src/\u{200B}main.rs", 1, DapBreakpointKind::Line, false)
                .is_err()
        );
        dap.push_console_line("token=sk-test-secret-456");
        assert!(
            dap.console
                .back()
                .is_some_and(|l| !l.contains("sk-test-secret-456") && l.contains("[REDACTED:SRX]"))
        );

        let mut repl = ReplWorkbenchModel::default();
        assert!(repl.grant_trust("alice\u{202E}", false).is_err());
        assert!(repl.grant_trust("alice", false).is_ok());
        assert!(repl.queue_cell("1+1", "Bearer my-repl-token", false).is_ok());
        assert!(
            repl.cells
                .last()
                .is_some_and(|c| !c.output.contains("my-repl-token")
                    && c.output.contains("[REDACTED:SRX]"))
        );
    }
}
