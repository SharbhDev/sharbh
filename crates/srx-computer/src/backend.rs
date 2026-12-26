//! Three-OS accessibility backend trait, dry-run harness, and fail-closed native adapter.

use crate::types::{ComputerError, InputEvent, MAX_CAPTURE_FRAME_BYTES, OsPlatform, WindowInfo};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Minimal PNG signature header emitted by [`DryRunAccessibilityBackend`].
const DRY_RUN_PNG_HEADER: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
/// Maximum synthetic windows retained by [`DryRunAccessibilityBackend`].
pub const MAX_DRY_RUN_WINDOWS: usize = 1_024;
/// Maximum dispatched events retained by [`DryRunAccessibilityBackend`].
pub const MAX_DRY_RUN_EVENTS: usize = 16_384;

/// Platform-neutral adapter over macOS AX, Windows UIAutomation, and Linux AT-SPI.
pub trait AccessibilityBackend: Send + Sync {
    fn platform(&self) -> OsPlatform;
    fn lookup_window(&self, window_id: u64) -> Result<WindowInfo, ComputerError>;
    fn dispatch_input(&self, window_id: u64, event: &InputEvent) -> Result<(), ComputerError>;
    fn capture_png(&self, max_bytes: u32) -> Result<Vec<u8>, ComputerError>;
}

/// In-memory dry-run backend used for headless verification and policy testing.
pub struct DryRunAccessibilityBackend {
    platform: OsPlatform,
    windows: Mutex<BTreeMap<u64, WindowInfo>>,
    dispatched: Mutex<Vec<(u64, InputEvent)>>,
}

impl DryRunAccessibilityBackend {
    /// Creates an empty dry-run backend tagged with `platform`.
    pub fn new(platform: OsPlatform) -> Self {
        Self {
            platform,
            windows: Mutex::new(BTreeMap::new()),
            dispatched: Mutex::new(Vec::new()),
        }
    }

    /// Registers one synthetic window descriptor.
    pub fn register_window(&self, info: WindowInfo) -> Result<(), ComputerError> {
        let mut guard = self.windows.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("window map lock poisoned".to_owned())
        })?;
        if !guard.contains_key(&info.window_id) && guard.len() >= MAX_DRY_RUN_WINDOWS {
            return Err(ComputerError::PlatformUnavailable(format!(
                "dry-run window registry capacity exceeded ({MAX_DRY_RUN_WINDOWS})"
            )));
        }
        guard.insert(info.window_id, info);
        Ok(())
    }

    /// Returns a snapshot of every dispatched `(window_id, InputEvent)` pair.
    pub fn dispatched_events(&self) -> Result<Vec<(u64, InputEvent)>, ComputerError> {
        let guard = self.dispatched.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("event log lock poisoned".to_owned())
        })?;
        Ok(guard.clone())
    }
}

impl AccessibilityBackend for DryRunAccessibilityBackend {
    fn platform(&self) -> OsPlatform {
        self.platform
    }

    fn lookup_window(&self, window_id: u64) -> Result<WindowInfo, ComputerError> {
        let guard = self.windows.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("window map lock poisoned".to_owned())
        })?;
        guard
            .get(&window_id)
            .cloned()
            .ok_or(ComputerError::WindowNotAllowlisted(window_id))
    }

    fn dispatch_input(&self, window_id: u64, event: &InputEvent) -> Result<(), ComputerError> {
        let windows = self.windows.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("window map lock poisoned".to_owned())
        })?;
        if !windows.contains_key(&window_id) {
            return Err(ComputerError::WindowNotAllowlisted(window_id));
        }
        drop(windows);
        let mut guard = self.dispatched.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("event log lock poisoned".to_owned())
        })?;
        if guard.len() >= MAX_DRY_RUN_EVENTS {
            return Err(ComputerError::PlatformUnavailable(format!(
                "dry-run event log capacity exceeded ({MAX_DRY_RUN_EVENTS})"
            )));
        }
        guard.push((window_id, event.clone()));
        Ok(())
    }

    fn capture_png(&self, max_bytes: u32) -> Result<Vec<u8>, ComputerError> {
        if max_bytes == 0 || max_bytes > MAX_CAPTURE_FRAME_BYTES {
            return Err(ComputerError::CaptureBudgetExceeded {
                requested: max_bytes,
                max: MAX_CAPTURE_FRAME_BYTES,
            });
        }
        let len = (max_bytes as usize).min(DRY_RUN_PNG_HEADER.len());
        Ok(DRY_RUN_PNG_HEADER[..len].to_vec())
    }
}

/// Fail-closed native OS accessibility adapter reporting honest permission status.
#[derive(Clone, Debug)]
pub struct NativeOsAccessibilityBackend {
    platform: OsPlatform,
    permission_granted: bool,
}

impl NativeOsAccessibilityBackend {
    /// Creates a native adapter for the current host OS with explicit permission flag.
    pub fn new(permission_granted: bool) -> Self {
        Self {
            platform: OsPlatform::current(),
            permission_granted,
        }
    }

    /// Returns whether OS accessibility permission is currently recorded as granted.
    pub fn permission_granted(&self) -> bool {
        self.permission_granted
    }

    fn unavailable(&self) -> ComputerError {
        let name = match self.platform {
            OsPlatform::MacOsAx => "macOS AX",
            OsPlatform::WindowsUiAutomation => "Windows UIAutomation",
            OsPlatform::LinuxAtSpi => "Linux AT-SPI",
        };
        if !self.permission_granted {
            ComputerError::PlatformUnavailable(format!(
                "{name} accessibility permission not granted"
            ))
        } else {
            ComputerError::PlatformUnavailable(format!(
                "{name} live OS bridge requires desktop worker session"
            ))
        }
    }
}

impl AccessibilityBackend for NativeOsAccessibilityBackend {
    fn platform(&self) -> OsPlatform {
        self.platform
    }

    fn lookup_window(&self, _window_id: u64) -> Result<WindowInfo, ComputerError> {
        Err(self.unavailable())
    }

    fn dispatch_input(&self, _window_id: u64, _event: &InputEvent) -> Result<(), ComputerError> {
        Err(self.unavailable())
    }

    fn capture_png(&self, max_bytes: u32) -> Result<Vec<u8>, ComputerError> {
        if max_bytes == 0 || max_bytes > MAX_CAPTURE_FRAME_BYTES {
            return Err(ComputerError::CaptureBudgetExceeded {
                requested: max_bytes,
                max: MAX_CAPTURE_FRAME_BYTES,
            });
        }
        Err(self.unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_window(id: u64) -> WindowInfo {
        WindowInfo {
            window_id: id,
            owner_app: "App".to_owned(),
            bundle_or_class_id: "org.example.App".to_owned(),
            title: "Main".to_owned(),
            is_sharbh_window: false,
            is_os_security_or_tcc_dialog: false,
            is_cedar_approval_modal: false,
        }
    }

    #[test]
    fn dry_run_dispatch_rejects_unregistered_window() {
        let backend = DryRunAccessibilityBackend::new(OsPlatform::LinuxAtSpi);
        assert_eq!(
            backend.dispatch_input(99, &InputEvent::PointerClick { button: 1 }),
            Err(ComputerError::WindowNotAllowlisted(99))
        );
    }

    #[test]
    fn dry_run_register_window_enforces_capacity_and_allows_updates() -> Result<(), ComputerError> {
        let backend = DryRunAccessibilityBackend::new(OsPlatform::LinuxAtSpi);
        for id in 0..MAX_DRY_RUN_WINDOWS {
            backend.register_window(sample_window(id as u64))?;
        }
        // Updating an existing window ID succeeds at capacity.
        backend.register_window(sample_window(0))?;
        // Inserting a brand-new window ID past capacity fails closed.
        assert!(matches!(
            backend.register_window(sample_window(MAX_DRY_RUN_WINDOWS as u64)),
            Err(ComputerError::PlatformUnavailable(_))
        ));
        Ok(())
    }
}
