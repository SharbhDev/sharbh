//! Isolated OS proximity leaf seam (`ADR-0018`, `--features proximity-os`).
//!
//! Keeps `srx-collab` strictly `#![forbid(unsafe_code)]` and keeps `srxd` / `srx-ui` free
//! of any BLE backend dependencies.

use crate::SandboxSysError;
use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Maximum BLE GATT ATT attribute value size enforced across OS leaves (`512 B`).
pub const PROXIMITY_GATT_ATT_MAX_BYTES: usize = 512;
/// Sharbh proximity GATT service UUID (`ADR-0018`).
pub const PROXIMITY_SERVICE_UUID: &str = "6E400001-B5A3-F393-E0A9-E50E24DCCA9E";
/// Sharbh proximity TX characteristic UUID (`ADR-0018`).
pub const PROXIMITY_TX_CHAR_UUID: &str = "6E400002-B5A3-F393-E0A9-E50E24DCCA9E";
/// Sharbh proximity RX characteristic UUID (`ADR-0018`).
pub const PROXIMITY_RX_CHAR_UUID: &str = "6E400003-B5A3-F393-E0A9-E50E24DCCA9E";
/// Wire prefix length (`u16` little-endian ATT payload byte count) on foreground session streams.
pub const ATT_STREAM_LEN_PREFIX_BYTES: usize = 2;

/// Host OS backend selected for the isolated proximity leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProximityOsBackend {
    LinuxBluezProfile1,
    MacOsCoreBluetoothLeaf,
    WindowsWinrtGattLeaf,
    Unsupported,
}

/// Platform Bluetooth authorization status queried without triggering permission dialogs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProximityOsAuthorization {
    NotDetermined,
    Restricted,
    Denied,
    Allowed,
    #[default]
    Unavailable,
}

/// Static capability probe emitted by `srx-proximity --probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProximityOsProbe {
    pub backend: ProximityOsBackend,
    pub max_att_bytes: usize,
    pub requires_tcc_usage_description: bool,
    pub controller_stays_powered_on_stop: bool,
    pub live_session_ready: bool,
    #[serde(default)]
    pub framework_available: bool,
    #[serde(default)]
    pub authorization: ProximityOsAuthorization,
}

/// Validates UUIDs and ATT size shared across macOS and Windows proximity leaf configs.
fn validate_gatt_identity(
    service_uuid: &str,
    tx_char_uuid: &str,
    rx_char_uuid: &str,
    max_att_bytes: usize,
) -> Result<(), SandboxSysError> {
    if service_uuid != PROXIMITY_SERVICE_UUID {
        return Err(SandboxSysError::Unsupported(format!(
            "invalid proximity service UUID `{service_uuid}`; expected {PROXIMITY_SERVICE_UUID}"
        )));
    }
    if tx_char_uuid != PROXIMITY_TX_CHAR_UUID {
        return Err(SandboxSysError::Unsupported(format!(
            "invalid proximity TX characteristic UUID `{tx_char_uuid}`; expected {PROXIMITY_TX_CHAR_UUID}"
        )));
    }
    if rx_char_uuid != PROXIMITY_RX_CHAR_UUID {
        return Err(SandboxSysError::Unsupported(format!(
            "invalid proximity RX characteristic UUID `{rx_char_uuid}`; expected {PROXIMITY_RX_CHAR_UUID}"
        )));
    }
    if max_att_bytes != PROXIMITY_GATT_ATT_MAX_BYTES {
        return Err(SandboxSysError::Unsupported(format!(
            "max_att_bytes {max_att_bytes} must equal {PROXIMITY_GATT_ATT_MAX_BYTES}"
        )));
    }
    Ok(())
}

/// Writes one length-prefixed bounded ATT payload (`1..=512` bytes) to `stream`.
fn write_framed_att<W: Write>(stream: &mut W, payload: &[u8]) -> Result<(), SandboxSysError> {
    if payload.is_empty() || payload.len() > PROXIMITY_GATT_ATT_MAX_BYTES {
        return Err(SandboxSysError::Unsupported(format!(
            "ATT frame length {} outside 1..={PROXIMITY_GATT_ATT_MAX_BYTES}",
            payload.len()
        )));
    }
    let len_u16 = u16::try_from(payload.len())
        .map_err(|_| SandboxSysError::Unsupported("ATT frame length exceeds u16".to_owned()))?;
    stream
        .write_all(&len_u16.to_le_bytes())
        .map_err(|e| SandboxSysError::Unsupported(format!("write ATT frame header: {e}")))?;
    stream
        .write_all(payload)
        .map_err(|e| SandboxSysError::Unsupported(format!("write ATT frame payload: {e}")))?;
    stream
        .flush()
        .map_err(|e| SandboxSysError::Unsupported(format!("flush ATT frame stream: {e}")))
}

/// Reads one length-prefixed bounded ATT payload (`1..=512` bytes) from `stream`.
fn read_framed_att<R: Read>(stream: &mut R) -> Result<Option<Vec<u8>>, SandboxSysError> {
    let mut header = [0u8; ATT_STREAM_LEN_PREFIX_BYTES];
    let mut filled = 0usize;
    while filled < header.len() {
        match stream.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(SandboxSysError::Unsupported(
                    "truncated ATT frame length header".to_owned(),
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock && filled == 0 => return Ok(None),
            Err(e) => {
                return Err(SandboxSysError::Unsupported(format!(
                    "read ATT frame header: {e}"
                )));
            }
        }
    }
    let payload_len = usize::from(u16::from_le_bytes(header));
    if payload_len == 0 || payload_len > PROXIMITY_GATT_ATT_MAX_BYTES {
        return Err(SandboxSysError::Unsupported(format!(
            "received ATT frame length {payload_len} outside 1..={PROXIMITY_GATT_ATT_MAX_BYTES}"
        )));
    }
    let mut payload = vec![0u8; payload_len];
    let mut read_bytes = 0usize;
    while read_bytes < payload_len {
        match stream.read(&mut payload[read_bytes..]) {
            Ok(0) => {
                return Err(SandboxSysError::Unsupported(
                    "truncated ATT frame payload".to_owned(),
                ));
            }
            Ok(n) => read_bytes += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(SandboxSysError::Unsupported(format!(
                    "read ATT frame payload: {e}"
                )));
            }
        }
    }
    Ok(Some(payload))
}

/// Hardened configuration for the macOS `CoreBluetooth` foreground leaf (`ADR-0018`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsCoreBluetoothConfig {
    pub service_uuid: String,
    pub tx_char_uuid: String,
    pub rx_char_uuid: String,
    pub max_att_bytes: usize,
    pub foreground_manual_only: bool,
    pub require_tcc_usage_description: bool,
}

impl Default for MacOsCoreBluetoothConfig {
    fn default() -> Self {
        Self {
            service_uuid: PROXIMITY_SERVICE_UUID.to_owned(),
            tx_char_uuid: PROXIMITY_TX_CHAR_UUID.to_owned(),
            rx_char_uuid: PROXIMITY_RX_CHAR_UUID.to_owned(),
            max_att_bytes: PROXIMITY_GATT_ATT_MAX_BYTES,
            foreground_manual_only: true,
            require_tcc_usage_description: true,
        }
    }
}

impl MacOsCoreBluetoothConfig {
    /// Validates fail-closed macOS `CoreBluetooth` foreground session invariants.
    pub fn validate(&self) -> Result<(), SandboxSysError> {
        validate_gatt_identity(
            &self.service_uuid,
            &self.tx_char_uuid,
            &self.rx_char_uuid,
            self.max_att_bytes,
        )?;
        if !self.foreground_manual_only {
            return Err(SandboxSysError::Unsupported(
                "macOS CoreBluetooth leaf requires foreground_manual_only = true".to_owned(),
            ));
        }
        if !self.require_tcc_usage_description {
            return Err(SandboxSysError::Unsupported(
                "macOS CoreBluetooth leaf requires require_tcc_usage_description = true".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Probes macOS `CoreBluetooth.framework` availability and `+[CBManager authorization]`.
///
/// Never instantiates `CBCentralManager` or `CBPeripheralManager`, so zero TCC prompt fires.
#[cfg(target_os = "macos")]
pub fn probe_macos_corebluetooth() -> (bool, ProximityOsAuthorization) {
    use core::ffi::{c_char, c_void};
    use std::ffi::CStr;

    const FW_PATH: &CStr = c"/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth";
    const SYM_GET_CLASS: &CStr = c"objc_getClass";
    const SYM_SEL_REG: &CStr = c"sel_registerName";
    const SYM_MSG_SEND: &CStr = c"objc_msgSend";
    const CLS_CB_MANAGER: &CStr = c"CBManager";
    const SEL_RESPONDS: &CStr = c"respondsToSelector:";
    const SEL_AUTH: &CStr = c"authorization";

    #[allow(unsafe_code)]
    // SAFETY: Dynamically opens the system CoreBluetooth framework with RTLD_LAZY|RTLD_LOCAL and
    // calls only the class method +[CBManager authorization] after confirming respondsToSelector:.
    // No manager instance is allocated, preventing any TCC prompt or radio activation.
    unsafe {
        let handle = libc::dlopen(FW_PATH.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if handle.is_null() {
            return (false, ProximityOsAuthorization::Unavailable);
        }

        let get_class_ptr = libc::dlsym(libc::RTLD_DEFAULT, SYM_GET_CLASS.as_ptr());
        let sel_reg_ptr = libc::dlsym(libc::RTLD_DEFAULT, SYM_SEL_REG.as_ptr());
        let msg_send_ptr = libc::dlsym(libc::RTLD_DEFAULT, SYM_MSG_SEND.as_ptr());
        if get_class_ptr.is_null() || sel_reg_ptr.is_null() || msg_send_ptr.is_null() {
            let _ = libc::dlclose(handle);
            return (true, ProximityOsAuthorization::Unavailable);
        }

        let get_class: unsafe extern "C" fn(*const c_char) -> *mut c_void =
            core::mem::transmute(get_class_ptr);
        let sel_reg: unsafe extern "C" fn(*const c_char) -> *mut c_void =
            core::mem::transmute(sel_reg_ptr);
        let msg_responds: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> u8 =
            core::mem::transmute(msg_send_ptr);
        let msg_auth: unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize =
            core::mem::transmute(msg_send_ptr);

        let cls = get_class(CLS_CB_MANAGER.as_ptr());
        let sel_responds = sel_reg(SEL_RESPONDS.as_ptr());
        let sel_auth = sel_reg(SEL_AUTH.as_ptr());

        let auth = if !cls.is_null()
            && !sel_responds.is_null()
            && !sel_auth.is_null()
            && msg_responds(cls, sel_responds, sel_auth) != 0
        {
            match msg_auth(cls, sel_auth) {
                0 => ProximityOsAuthorization::NotDetermined,
                1 => ProximityOsAuthorization::Restricted,
                2 => ProximityOsAuthorization::Denied,
                3 => ProximityOsAuthorization::Allowed,
                _ => ProximityOsAuthorization::Unavailable,
            }
        } else {
            ProximityOsAuthorization::Unavailable
        };

        let _ = libc::dlclose(handle);
        (true, auth)
    }
}

/// Off-macOS probe returning unavailable without touching OS radios.
#[cfg(not(target_os = "macos"))]
pub fn probe_macos_corebluetooth() -> (bool, ProximityOsAuthorization) {
    (false, ProximityOsAuthorization::Unavailable)
}

/// Windows WinRT GATT characteristic protection requirement (`ADR-0018`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GattProtectionLevel {
    Plain,
    EncryptionRequired,
    AuthenticationRequired,
    EncryptionAndAuthenticationRequired,
}

/// Hardened configuration for the Windows WinRT GATT foreground leaf (`ADR-0018`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsWinrtGattConfig {
    pub service_uuid: String,
    pub tx_char_uuid: String,
    pub rx_char_uuid: String,
    pub max_att_bytes: usize,
    pub protection_level: GattProtectionLevel,
    pub foreground_manual_only: bool,
}

impl Default for WindowsWinrtGattConfig {
    fn default() -> Self {
        Self {
            service_uuid: PROXIMITY_SERVICE_UUID.to_owned(),
            tx_char_uuid: PROXIMITY_TX_CHAR_UUID.to_owned(),
            rx_char_uuid: PROXIMITY_RX_CHAR_UUID.to_owned(),
            max_att_bytes: PROXIMITY_GATT_ATT_MAX_BYTES,
            protection_level: GattProtectionLevel::EncryptionAndAuthenticationRequired,
            foreground_manual_only: true,
        }
    }
}

impl WindowsWinrtGattConfig {
    /// Validates fail-closed Windows WinRT GATT foreground session invariants.
    pub fn validate(&self) -> Result<(), SandboxSysError> {
        validate_gatt_identity(
            &self.service_uuid,
            &self.tx_char_uuid,
            &self.rx_char_uuid,
            self.max_att_bytes,
        )?;
        if self.protection_level != GattProtectionLevel::EncryptionAndAuthenticationRequired {
            return Err(SandboxSysError::Unsupported(
                "Windows WinRT GATT leaf requires EncryptionAndAuthenticationRequired".to_owned(),
            ));
        }
        if !self.foreground_manual_only {
            return Err(SandboxSysError::Unsupported(
                "Windows WinRT GATT leaf requires foreground_manual_only = true".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Probes availability of `Windows.Devices.Bluetooth.dll` without initializing a radio.
#[cfg(target_os = "windows")]
pub fn probe_windows_winrt_gatt() -> (bool, ProximityOsAuthorization) {
    let sys_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let dll = std::path::PathBuf::from(sys_root)
        .join("System32")
        .join("Windows.Devices.Bluetooth.dll");
    if dll.is_file() {
        (true, ProximityOsAuthorization::NotDetermined)
    } else {
        (false, ProximityOsAuthorization::Unavailable)
    }
}

/// Off-Windows probe returning unavailable without touching OS radios.
#[cfg(not(target_os = "windows"))]
pub fn probe_windows_winrt_gatt() -> (bool, ProximityOsAuthorization) {
    (false, ProximityOsAuthorization::Unavailable)
}

/// Reports the compiled OS proximity leaf contract without initializing OS Bluetooth radios.
pub fn probe_proximity_os_leaf() -> ProximityOsProbe {
    let backend = if cfg!(target_os = "linux") {
        ProximityOsBackend::LinuxBluezProfile1
    } else if cfg!(target_os = "macos") {
        ProximityOsBackend::MacOsCoreBluetoothLeaf
    } else if cfg!(target_os = "windows") {
        ProximityOsBackend::WindowsWinrtGattLeaf
    } else {
        ProximityOsBackend::Unsupported
    };
    let (framework_available, authorization) = if cfg!(target_os = "macos") {
        probe_macos_corebluetooth()
    } else if cfg!(target_os = "windows") {
        probe_windows_winrt_gatt()
    } else {
        (false, ProximityOsAuthorization::Unavailable)
    };
    ProximityOsProbe {
        backend,
        max_att_bytes: PROXIMITY_GATT_ATT_MAX_BYTES,
        requires_tcc_usage_description: cfg!(target_os = "macos"),
        controller_stays_powered_on_stop: true,
        live_session_ready: false,
        framework_available,
        authorization,
    }
}

/// Narrow OS leaf interface implemented by platform Bluetooth adapters.
pub trait OsProximityLeaf: Send {
    /// Returns the maximum permitted ATT payload size in bytes (`<= 512`).
    fn max_att_bytes(&self) -> usize;
    /// Sends one bounded ATT payload (`1..=512` bytes).
    fn send_att_frame(&mut self, payload: &[u8]) -> Result<(), SandboxSysError>;
    /// Receives one bounded ATT payload if available.
    fn recv_att_frame(&mut self) -> Result<Option<Vec<u8>>, SandboxSysError>;
}

/// Fail-closed placeholder leaf enforcing ATT size bounds when no live OS session is bound.
#[derive(Debug, Default)]
pub struct FailClosedOsProximityLeaf;

impl OsProximityLeaf for FailClosedOsProximityLeaf {
    fn max_att_bytes(&self) -> usize {
        PROXIMITY_GATT_ATT_MAX_BYTES
    }

    fn send_att_frame(&mut self, payload: &[u8]) -> Result<(), SandboxSysError> {
        if payload.is_empty() || payload.len() > PROXIMITY_GATT_ATT_MAX_BYTES {
            return Err(SandboxSysError::Unsupported(format!(
                "ATT frame length {} outside 1..={PROXIMITY_GATT_ATT_MAX_BYTES}",
                payload.len()
            )));
        }
        Err(SandboxSysError::Unsupported(
            "no live OS Bluetooth session bound to proximity-os leaf".to_owned(),
        ))
    }

    fn recv_att_frame(&mut self) -> Result<Option<Vec<u8>>, SandboxSysError> {
        Err(SandboxSysError::Unsupported(
            "no live OS Bluetooth session bound to proximity-os leaf".to_owned(),
        ))
    }
}

/// Isolated macOS `CoreBluetooth` foreground leaf using bounded ATT framing over a session stream.
#[cfg(unix)]
#[derive(Debug)]
pub struct MacOsCoreBluetoothLeaf {
    config: MacOsCoreBluetoothConfig,
    stream: Option<UnixStream>,
}

#[cfg(unix)]
impl MacOsCoreBluetoothLeaf {
    /// Creates a fail-closed unbound leaf after validating `config`.
    pub fn unbound(config: MacOsCoreBluetoothConfig) -> Result<Self, SandboxSysError> {
        config.validate()?;
        Ok(Self {
            config,
            stream: None,
        })
    }

    /// Wraps a connected foreground `CoreBluetooth` session stream after checking host TCC auth.
    pub fn from_session_stream(
        config: MacOsCoreBluetoothConfig,
        stream: UnixStream,
    ) -> Result<Self, SandboxSysError> {
        let (_avail, auth) = probe_macos_corebluetooth();
        Self::from_session_stream_with_auth(config, auth, stream)
    }

    /// Wraps a connected session stream enforcing explicit authorization status checks.
    pub fn from_session_stream_with_auth(
        config: MacOsCoreBluetoothConfig,
        auth: ProximityOsAuthorization,
        stream: UnixStream,
    ) -> Result<Self, SandboxSysError> {
        config.validate()?;
        if auth != ProximityOsAuthorization::Allowed {
            return Err(SandboxSysError::Unsupported(format!(
                "macOS CoreBluetooth authorization must be Allowed (got {auth:?})"
            )));
        }
        Ok(Self {
            config,
            stream: Some(stream),
        })
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &MacOsCoreBluetoothConfig {
        &self.config
    }
}

#[cfg(unix)]
impl OsProximityLeaf for MacOsCoreBluetoothLeaf {
    fn max_att_bytes(&self) -> usize {
        self.config.max_att_bytes
    }

    fn send_att_frame(&mut self, payload: &[u8]) -> Result<(), SandboxSysError> {
        let Some(ref mut stream) = self.stream else {
            return FailClosedOsProximityLeaf.send_att_frame(payload);
        };
        write_framed_att(stream, payload)
    }

    fn recv_att_frame(&mut self) -> Result<Option<Vec<u8>>, SandboxSysError> {
        let Some(ref mut stream) = self.stream else {
            return FailClosedOsProximityLeaf.recv_att_frame();
        };
        read_framed_att(stream)
    }
}

/// Combined read/write stream trait for cross-platform WinRT GATT session leaf transports.
pub trait WinrtGattTransport: Read + Write + Send {}

impl<T: Read + Write + Send> WinrtGattTransport for T {}

/// Isolated Windows WinRT GATT foreground leaf enforcing `EncryptionAndAuthenticationRequired`.
pub struct WindowsWinrtGattLeaf {
    config: WindowsWinrtGattConfig,
    transport: Option<Box<dyn WinrtGattTransport>>,
}

impl WindowsWinrtGattLeaf {
    /// Creates a fail-closed unbound WinRT GATT leaf after validating `config`.
    pub fn unbound(config: WindowsWinrtGattConfig) -> Result<Self, SandboxSysError> {
        config.validate()?;
        Ok(Self {
            config,
            transport: None,
        })
    }

    /// Wraps a connected foreground WinRT GATT session transport after validating `config`.
    pub fn from_transport(
        config: WindowsWinrtGattConfig,
        transport: Box<dyn WinrtGattTransport>,
    ) -> Result<Self, SandboxSysError> {
        config.validate()?;
        Ok(Self {
            config,
            transport: Some(transport),
        })
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &WindowsWinrtGattConfig {
        &self.config
    }
}

impl OsProximityLeaf for WindowsWinrtGattLeaf {
    fn max_att_bytes(&self) -> usize {
        self.config.max_att_bytes
    }

    fn send_att_frame(&mut self, payload: &[u8]) -> Result<(), SandboxSysError> {
        let Some(ref mut tx) = self.transport else {
            return FailClosedOsProximityLeaf.send_att_frame(payload);
        };
        write_framed_att(tx, payload)
    }

    fn recv_att_frame(&mut self) -> Result<Option<Vec<u8>>, SandboxSysError> {
        let Some(ref mut rx) = self.transport else {
            return FailClosedOsProximityLeaf.recv_att_frame();
        };
        read_framed_att(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn probe_reports_platform_contract_without_live_radio() {
        let probe = probe_proximity_os_leaf();
        assert_eq!(probe.max_att_bytes, PROXIMITY_GATT_ATT_MAX_BYTES);
        assert!(probe.controller_stays_powered_on_stop);
        assert!(!probe.live_session_ready);
        assert_eq!(
            probe.requires_tcc_usage_description,
            cfg!(target_os = "macos")
        );
        #[cfg(target_os = "macos")]
        {
            assert_eq!(probe.backend, ProximityOsBackend::MacOsCoreBluetoothLeaf);
            assert!(probe.framework_available);
        }
    }

    #[test]
    fn fail_closed_leaf_validates_att_bounds_and_rejects_unbound_io() {
        let mut leaf = FailClosedOsProximityLeaf;
        assert_eq!(leaf.max_att_bytes(), 512);

        let err_empty = leaf.send_att_frame(&[]);
        assert!(
            matches!(err_empty, Err(SandboxSysError::Unsupported(ref m)) if m.contains("outside 1..=512"))
        );

        let oversized = vec![0x42u8; PROXIMITY_GATT_ATT_MAX_BYTES + 1];
        let err_big = leaf.send_att_frame(&oversized);
        assert!(
            matches!(err_big, Err(SandboxSysError::Unsupported(ref m)) if m.contains("outside 1..=512"))
        );

        let err_valid = leaf.send_att_frame(&[0x01, 0x02]);
        assert!(
            matches!(err_valid, Err(SandboxSysError::Unsupported(ref m)) if m.contains("no live OS Bluetooth session"))
        );

        assert!(matches!(
            leaf.recv_att_frame(),
            Err(SandboxSysError::Unsupported(_))
        ));
    }

    #[test]
    fn macos_config_validates_invariants() {
        assert!(MacOsCoreBluetoothConfig::default().validate().is_ok());
        assert!(
            MacOsCoreBluetoothConfig {
                foreground_manual_only: false,
                ..MacOsCoreBluetoothConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            MacOsCoreBluetoothConfig {
                require_tcc_usage_description: false,
                ..MacOsCoreBluetoothConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            MacOsCoreBluetoothConfig {
                service_uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
                ..MacOsCoreBluetoothConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            MacOsCoreBluetoothConfig {
                max_att_bytes: 1024,
                ..MacOsCoreBluetoothConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn macos_corebluetooth_leaf_roundtrips_and_blocks_denied_auth() -> Result<(), SandboxSysError> {
        let (a, b) =
            UnixStream::pair().map_err(|e| SandboxSysError::Unsupported(format!("pair: {e}")))?;
        assert!(
            MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
                MacOsCoreBluetoothConfig::default(),
                ProximityOsAuthorization::Denied,
                a,
            )
            .is_err()
        );
        drop(b);

        let (a2, b2) =
            UnixStream::pair().map_err(|e| SandboxSysError::Unsupported(format!("pair: {e}")))?;
        assert!(
            MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
                MacOsCoreBluetoothConfig::default(),
                ProximityOsAuthorization::Restricted,
                a2,
            )
            .is_err()
        );
        drop(b2);

        for blocked in [
            ProximityOsAuthorization::NotDetermined,
            ProximityOsAuthorization::Unavailable,
        ] {
            let (s_a, s_b) = UnixStream::pair()
                .map_err(|e| SandboxSysError::Unsupported(format!("pair: {e}")))?;
            assert!(
                MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
                    MacOsCoreBluetoothConfig::default(),
                    blocked,
                    s_a,
                )
                .is_err()
            );
            drop(s_b);
        }

        let (tx_s, rx_s) =
            UnixStream::pair().map_err(|e| SandboxSysError::Unsupported(format!("pair: {e}")))?;
        let mut tx = MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
            MacOsCoreBluetoothConfig::default(),
            ProximityOsAuthorization::Allowed,
            tx_s,
        )?;
        let mut rx = MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
            MacOsCoreBluetoothConfig::default(),
            ProximityOsAuthorization::Allowed,
            rx_s,
        )?;

        assert!(tx.send_att_frame(&[]).is_err());
        assert!(
            tx.send_att_frame(&vec![0xAAu8; PROXIMITY_GATT_ATT_MAX_BYTES + 1])
                .is_err()
        );

        let frame = vec![0x5Au8; 128];
        tx.send_att_frame(&frame)?;
        assert_eq!(rx.recv_att_frame()?, Some(frame));
        drop(tx);
        assert_eq!(rx.recv_att_frame()?, None);

        let mut unbound = MacOsCoreBluetoothLeaf::unbound(MacOsCoreBluetoothConfig::default())?;
        assert!(unbound.send_att_frame(&[1, 2, 3]).is_err());
        assert!(unbound.recv_att_frame().is_err());
        Ok(())
    }

    struct DuplexCursor {
        data: Cursor<Vec<u8>>,
    }

    impl Read for DuplexCursor {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.data.read(buf)
        }
    }

    impl Write for DuplexCursor {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let pos = self.data.position();
            let inner = self.data.get_mut();
            inner.extend_from_slice(buf);
            self.data.set_position(pos);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn windows_winrt_gatt_config_and_leaf_roundtrip_and_bounds() -> Result<(), SandboxSysError> {
        assert!(WindowsWinrtGattConfig::default().validate().is_ok());
        assert!(
            WindowsWinrtGattConfig {
                protection_level: GattProtectionLevel::Plain,
                ..WindowsWinrtGattConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            WindowsWinrtGattConfig {
                foreground_manual_only: false,
                ..WindowsWinrtGattConfig::default()
            }
            .validate()
            .is_err()
        );

        let mut unbound = WindowsWinrtGattLeaf::unbound(WindowsWinrtGattConfig::default())?;
        assert!(unbound.send_att_frame(&[0x01]).is_err());
        assert!(unbound.recv_att_frame().is_err());

        let mut leaf = WindowsWinrtGattLeaf::from_transport(
            WindowsWinrtGattConfig::default(),
            Box::new(DuplexCursor {
                data: Cursor::new(Vec::new()),
            }),
        )?;
        assert!(leaf.send_att_frame(&[]).is_err());
        assert!(
            leaf.send_att_frame(&vec![0xCCu8; PROXIMITY_GATT_ATT_MAX_BYTES + 1])
                .is_err()
        );
        let payload = vec![0x33u8; 64];
        leaf.send_att_frame(&payload)?;
        assert_eq!(leaf.recv_att_frame()?, Some(payload));
        assert_eq!(leaf.recv_att_frame()?, None);
        Ok(())
    }
}
