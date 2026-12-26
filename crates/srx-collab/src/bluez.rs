#![forbid(unsafe_code)]

//! Pure-safe Linux `zbus` `BlueZ` `Profile1` adapter and framed FD transport (`ADR-0018`).
//!
//! Zero `libdbus-sys`, zero `btleplug`, zero `bluer`, zero `AF_BLUETOOTH`.

use crate::CollabError;
use crate::dtn::{
    BleAttFragment, L2capPeerCaps, PROXIMITY_HARD_MAX_BYTES, PROXIMITY_L2CAP_MAX_BYTES,
    PROXIMITY_L2CAP_MAX_MTU, PROXIMITY_L2CAP_MIN_MTU, PROXIMITY_L2CAP_PSM_MAX,
    PROXIMITY_L2CAP_PSM_MIN, PROXIMITY_MAX_LEAF_BYTES, PROXIMITY_MAX_LEAVES, RadioAdapter,
};
use srx_sandbox_sys::proximity::{PROXIMITY_GATT_ATT_MAX_BYTES, PROXIMITY_SERVICE_UUID};
#[cfg(unix)]
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// BlueZ D-Bus well-known bus name.
pub const BLUEZ_BUS_NAME: &str = "org.bluez";
/// BlueZ ProfileManager1 object path.
pub const BLUEZ_PROFILE_MANAGER_PATH: &str = "/org/bluez";
/// BlueZ ProfileManager1 D-Bus interface.
pub const BLUEZ_PROFILE_MANAGER_IFACE: &str = "org.bluez.ProfileManager1";
/// BlueZ Profile1 D-Bus interface.
pub const BLUEZ_PROFILE_IFACE: &str = "org.bluez.Profile1";
/// Sharbh default D-Bus object path for the foreground `Profile1` endpoint.
pub const SHARBH_PROFILE_OBJECT_PATH: &str = "/dev/sharbh/proximity/profile1";
/// Client role string for `RegisterProfile`.
pub const BLUEZ_PROFILE_ROLE_CLIENT: &str = "client";
/// Server role string for `RegisterProfile`.
pub const BLUEZ_PROFILE_ROLE_SERVER: &str = "server";
/// Wire header length for framed `Profile1` FD streams (`leaf_index`, `offset`, `payload_len`).
pub const PROFILE1_FRAME_HEADER_BYTES: usize = 6;

/// Hardened configuration passed to `org.bluez.ProfileManager1::RegisterProfile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BluezProfileConfig {
    pub service_uuid: String,
    pub object_path: String,
    pub role: String,
    pub require_authentication: bool,
    pub require_authorization: bool,
    pub auto_connect: bool,
    pub max_att_bytes: usize,
    pub l2cap_psm: Option<u16>,
    pub l2cap_mtu: Option<u16>,
}

impl Default for BluezProfileConfig {
    fn default() -> Self {
        Self {
            service_uuid: PROXIMITY_SERVICE_UUID.to_owned(),
            object_path: SHARBH_PROFILE_OBJECT_PATH.to_owned(),
            role: BLUEZ_PROFILE_ROLE_CLIENT.to_owned(),
            require_authentication: true,
            require_authorization: true,
            auto_connect: false,
            max_att_bytes: PROXIMITY_GATT_ATT_MAX_BYTES,
            l2cap_psm: None,
            l2cap_mtu: None,
        }
    }
}

const MAX_BLUEZ_ERROR_TOKEN_BYTES: usize = 64;

fn is_bluez_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_bluez_error_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_BLUEZ_ERROR_TOKEN_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() || is_bluez_invisible_or_bidi(ch) {
            continue;
        }
        let ch_len = ch.len_utf8();
        if out.len() + ch_len > MAX_BLUEZ_ERROR_TOKEN_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

impl BluezProfileConfig {
    /// Validates fail-closed `BlueZ` `Profile1` registration constraints (`ADR-0018`).
    pub fn validate(&self) -> Result<(), CollabError> {
        if self.service_uuid != PROXIMITY_SERVICE_UUID {
            return Err(CollabError::Transport(format!(
                "invalid BlueZ service UUID `{}`; expected {PROXIMITY_SERVICE_UUID}",
                sanitize_bluez_error_token(&self.service_uuid)
            )));
        }
        let suffix = self.object_path.strip_prefix("/dev/sharbh/");
        let valid_path = suffix.is_some_and(|rest| {
            !rest.is_empty()
                && !rest.ends_with('/')
                && self.object_path.len() <= 128
                && rest.split('/').all(|seg| {
                    !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
        });
        if !valid_path {
            return Err(CollabError::Transport(format!(
                "invalid BlueZ object path `{}`",
                sanitize_bluez_error_token(&self.object_path)
            )));
        }
        if !matches!(
            self.role.as_str(),
            BLUEZ_PROFILE_ROLE_CLIENT | BLUEZ_PROFILE_ROLE_SERVER
        ) {
            return Err(CollabError::Transport(format!(
                "invalid BlueZ role `{}`",
                sanitize_bluez_error_token(&self.role)
            )));
        }
        if self.auto_connect {
            return Err(CollabError::Transport(
                "BlueZ auto_connect must remain false (foreground manual pairing only)".to_owned(),
            ));
        }
        if !self.require_authentication || !self.require_authorization {
            return Err(CollabError::Transport(
                "BlueZ Profile1 requires both authentication and authorization".to_owned(),
            ));
        }
        if self.max_att_bytes != PROXIMITY_GATT_ATT_MAX_BYTES {
            return Err(CollabError::Transport(format!(
                "BlueZ max_att_bytes {} must equal {PROXIMITY_GATT_ATT_MAX_BYTES}",
                self.max_att_bytes
            )));
        }
        match (self.l2cap_psm, self.l2cap_mtu) {
            (None, None) => {}
            (Some(psm), Some(mtu)) => {
                if !(PROXIMITY_L2CAP_PSM_MIN..=PROXIMITY_L2CAP_PSM_MAX).contains(&psm) {
                    return Err(CollabError::Transport(format!(
                        "BlueZ l2cap_psm 0x{psm:04x} outside 0x{PROXIMITY_L2CAP_PSM_MIN:04x}..=0x{PROXIMITY_L2CAP_PSM_MAX:04x}"
                    )));
                }
                if !(PROXIMITY_L2CAP_MIN_MTU..=PROXIMITY_L2CAP_MAX_MTU).contains(&mtu) {
                    return Err(CollabError::Transport(format!(
                        "BlueZ l2cap_mtu {mtu} outside {PROXIMITY_L2CAP_MIN_MTU}..={PROXIMITY_L2CAP_MAX_MTU}"
                    )));
                }
            }
            _ => {
                return Err(CollabError::Transport(
                    "BlueZ l2cap_psm and l2cap_mtu must both be set together".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Derives validated [`L2capPeerCaps`] for `negotiate_proximity_transport`.
    pub fn to_l2cap_caps(&self) -> Result<L2capPeerCaps, CollabError> {
        self.validate()?;
        if let (Some(psm), Some(mtu)) = (self.l2cap_psm, self.l2cap_mtu) {
            Ok(L2capPeerCaps {
                supports_l2cap_coc: true,
                psm,
                mtu,
                max_payload_bytes: PROXIMITY_L2CAP_MAX_BYTES,
            })
        } else {
            Ok(L2capPeerCaps {
                supports_l2cap_coc: false,
                psm: 0,
                mtu: self.max_att_bytes as u16,
                max_payload_bytes: PROXIMITY_HARD_MAX_BYTES,
            })
        }
    }
}

/// Probes whether `org.bluez` has an active owner on the Linux system D-Bus via pure-safe `zbus`.
#[cfg(target_os = "linux")]
pub fn probe_system_bluez_service() -> Result<bool, CollabError> {
    let conn = zbus::blocking::Connection::system()
        .map_err(|e| CollabError::Transport(format!("connect system D-Bus via zbus: {e}")))?;
    let reply = conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &(BLUEZ_BUS_NAME,),
        )
        .map_err(|e| CollabError::Transport(format!("query org.bluez owner: {e}")))?;
    reply
        .body()
        .deserialize::<bool>()
        .map_err(|e| CollabError::Transport(format!("decode NameHasOwner reply: {e}")))
}

/// Non-Linux stub failing closed without silent fallback.
#[cfg(not(target_os = "linux"))]
pub fn probe_system_bluez_service() -> Result<bool, CollabError> {
    Err(CollabError::Transport(
        "BlueZ Profile1 adapter is Linux-only".to_owned(),
    ))
}

/// Registers the validated `Profile1` endpoint with `org.bluez.ProfileManager1` over pure-safe `zbus`.
#[cfg(target_os = "linux")]
pub fn register_profile_with_bluez(
    config: &BluezProfileConfig,
) -> Result<zbus::blocking::Connection, CollabError> {
    use std::collections::HashMap;
    use zbus::zvariant::{ObjectPath, Value};

    config.validate()?;
    let conn = zbus::blocking::Connection::system()
        .map_err(|e| CollabError::Transport(format!("connect system D-Bus via zbus: {e}")))?;
    let obj_path = ObjectPath::try_from(config.object_path.as_str())
        .map_err(|e| CollabError::Transport(format!("invalid object path: {e}")))?;
    let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
    opts.insert("Role", Value::from(config.role.as_str()));
    opts.insert(
        "RequireAuthentication",
        Value::from(config.require_authentication),
    );
    opts.insert(
        "RequireAuthorization",
        Value::from(config.require_authorization),
    );
    opts.insert("AutoConnect", Value::from(config.auto_connect));
    conn.call_method(
        Some(BLUEZ_BUS_NAME),
        BLUEZ_PROFILE_MANAGER_PATH,
        Some(BLUEZ_PROFILE_MANAGER_IFACE),
        "RegisterProfile",
        &(obj_path, config.service_uuid.as_str(), opts),
    )
    .map_err(|e| CollabError::Transport(format!("BlueZ RegisterProfile failed: {e}")))?;
    Ok(conn)
}

/// Framed `BlueZ` `Profile1` FD adapter implementing [`RadioAdapter`] over a connected `UnixStream`.
#[cfg(unix)]
pub struct BluezProfile1Adapter {
    config: BluezProfileConfig,
    stream: UnixStream,
}

#[cfg(unix)]
impl BluezProfile1Adapter {
    /// Wraps a connected `BlueZ` `Profile1` FD stream after validating `config`.
    pub fn from_connected_stream(
        config: BluezProfileConfig,
        stream: UnixStream,
    ) -> Result<Self, CollabError> {
        config.validate()?;
        Ok(Self { config, stream })
    }

    /// Returns the validated profile configuration.
    pub fn config(&self) -> &BluezProfileConfig {
        &self.config
    }
}

#[cfg(unix)]
fn read_exact_retry(
    stream: &mut UnixStream,
    buf: &mut [u8],
    label: &str,
) -> Result<(), CollabError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(CollabError::Transport(format!("truncated {label}")));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CollabError::Transport(format!("read {label}: {e}")));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
impl RadioAdapter for BluezProfile1Adapter {
    fn send_fragment(&mut self, fragment: BleAttFragment) -> Result<(), CollabError> {
        if fragment.payload.is_empty() || fragment.payload.len() > self.config.max_att_bytes {
            return Err(CollabError::Transport(format!(
                "Profile1 ATT payload {} outside 1..={}",
                fragment.payload.len(),
                self.config.max_att_bytes
            )));
        }
        if usize::from(fragment.leaf_index) >= PROXIMITY_MAX_LEAVES {
            return Err(CollabError::Transport(
                "Profile1 leaf_index exceeds PROXIMITY_MAX_LEAVES".to_owned(),
            ));
        }
        if usize::from(fragment.offset).saturating_add(fragment.payload.len())
            > PROXIMITY_MAX_LEAF_BYTES
        {
            return Err(CollabError::Transport(
                "Profile1 offset + payload exceeds PROXIMITY_MAX_LEAF_BYTES".to_owned(),
            ));
        }
        let len_u16 = u16::try_from(fragment.payload.len()).map_err(|_| {
            CollabError::Transport("Profile1 ATT payload exceeds u16 length".to_owned())
        })?;
        let mut header = [0u8; PROFILE1_FRAME_HEADER_BYTES];
        header[0..2].copy_from_slice(&fragment.leaf_index.to_le_bytes());
        header[2..4].copy_from_slice(&fragment.offset.to_le_bytes());
        header[4..6].copy_from_slice(&len_u16.to_le_bytes());
        self.stream
            .write_all(&header)
            .map_err(|e| CollabError::Transport(format!("write Profile1 header: {e}")))?;
        self.stream
            .write_all(&fragment.payload)
            .map_err(|e| CollabError::Transport(format!("write Profile1 payload: {e}")))?;
        self.stream
            .flush()
            .map_err(|e| CollabError::Transport(format!("flush Profile1 stream: {e}")))
    }

    fn recv_fragment(&mut self) -> Result<Option<BleAttFragment>, CollabError> {
        let mut header = [0u8; PROFILE1_FRAME_HEADER_BYTES];
        let mut filled = 0usize;
        while filled < header.len() {
            match self.stream.read(&mut header[filled..]) {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => {
                    return Err(CollabError::Transport(
                        "truncated Profile1 header".to_owned(),
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock && filled == 0 => return Ok(None),
                Err(e) => {
                    return Err(CollabError::Transport(format!("read Profile1 header: {e}")));
                }
            }
        }
        let leaf_index = u16::from_le_bytes([header[0], header[1]]);
        let offset = u16::from_le_bytes([header[2], header[3]]);
        let payload_len = usize::from(u16::from_le_bytes([header[4], header[5]]));
        if payload_len == 0 || payload_len > self.config.max_att_bytes {
            return Err(CollabError::Transport(format!(
                "received Profile1 ATT payload {payload_len} outside 1..={}",
                self.config.max_att_bytes
            )));
        }
        if usize::from(leaf_index) >= PROXIMITY_MAX_LEAVES {
            return Err(CollabError::Transport(
                "received Profile1 leaf_index exceeds PROXIMITY_MAX_LEAVES".to_owned(),
            ));
        }
        if usize::from(offset).saturating_add(payload_len) > PROXIMITY_MAX_LEAF_BYTES {
            return Err(CollabError::Transport(
                "received Profile1 offset + payload exceeds PROXIMITY_MAX_LEAF_BYTES".to_owned(),
            ));
        }
        let mut payload = vec![0u8; payload_len];
        read_exact_retry(&mut self.stream, &mut payload, "Profile1 payload")?;
        Ok(Some(BleAttFragment {
            leaf_index,
            offset,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_config_rejects_unsafe_options() {
        assert!(BluezProfileConfig::default().validate().is_ok());

        let auto = BluezProfileConfig {
            auto_connect: true,
            ..BluezProfileConfig::default()
        };
        assert!(auto.validate().is_err());

        let no_auth = BluezProfileConfig {
            require_authentication: false,
            ..BluezProfileConfig::default()
        };
        assert!(no_auth.validate().is_err());

        let no_authz = BluezProfileConfig {
            require_authorization: false,
            ..BluezProfileConfig::default()
        };
        assert!(no_authz.validate().is_err());

        let bad_uuid = BluezProfileConfig {
            service_uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
            ..BluezProfileConfig::default()
        };
        assert!(bad_uuid.validate().is_err());

        let bad_path = BluezProfileConfig {
            object_path: "/org/evil/profile".to_owned(),
            ..BluezProfileConfig::default()
        };
        assert!(bad_path.validate().is_err());

        let bad_role = BluezProfileConfig {
            role: "relay".to_owned(),
            ..BluezProfileConfig::default()
        };
        assert!(bad_role.validate().is_err());

        let bad_att = BluezProfileConfig {
            max_att_bytes: 1024,
            ..BluezProfileConfig::default()
        };
        assert!(bad_att.validate().is_err());

        for bad_obj in ["/dev/sharbh/", "/dev/sharbh/p/", "/dev/sharbh//p"] {
            let cfg = BluezProfileConfig {
                object_path: bad_obj.to_owned(),
                ..BluezProfileConfig::default()
            };
            assert!(cfg.validate().is_err(), "expected {bad_obj} rejected");
        }
    }

    #[cfg(unix)]
    #[test]
    fn profile1_adapter_enforces_att_bounds_over_unix_pair() -> Result<(), CollabError> {
        let (a, b) =
            UnixStream::pair().map_err(|e| CollabError::Transport(format!("pair: {e}")))?;
        let mut tx = BluezProfile1Adapter::from_connected_stream(BluezProfileConfig::default(), a)?;
        let mut rx = BluezProfile1Adapter::from_connected_stream(BluezProfileConfig::default(), b)?;

        assert!(
            tx.send_fragment(BleAttFragment {
                leaf_index: 0,
                offset: 0,
                payload: Vec::new(),
            })
            .is_err()
        );
        assert!(
            tx.send_fragment(BleAttFragment {
                leaf_index: 0,
                offset: 0,
                payload: vec![0xAA; PROXIMITY_GATT_ATT_MAX_BYTES + 1],
            })
            .is_err()
        );
        assert!(
            tx.send_fragment(BleAttFragment {
                leaf_index: PROXIMITY_MAX_LEAVES as u16,
                offset: 0,
                payload: vec![0xAA; 4],
            })
            .is_err()
        );
        assert!(
            tx.send_fragment(BleAttFragment {
                leaf_index: 0,
                offset: PROXIMITY_MAX_LEAF_BYTES as u16,
                payload: vec![0xAA; 1],
            })
            .is_err()
        );

        let sample = BleAttFragment {
            leaf_index: 7,
            offset: 128,
            payload: vec![0x5Au8; 64],
        };
        tx.send_fragment(sample.clone())?;
        let got = rx.recv_fragment()?;
        assert_eq!(got, Some(sample));
        drop(tx);
        assert_eq!(rx.recv_fragment()?, None);

        // Raw wire recv rejects out-of-range leaf_index and offset + len.
        let (mut raw_tx, raw_rx) =
            UnixStream::pair().map_err(|e| CollabError::Transport(format!("pair: {e}")))?;
        let mut rx2 =
            BluezProfile1Adapter::from_connected_stream(BluezProfileConfig::default(), raw_rx)?;
        let mut bad_hdr = [0u8; PROFILE1_FRAME_HEADER_BYTES];
        bad_hdr[0..2].copy_from_slice(&(PROXIMITY_MAX_LEAVES as u16).to_le_bytes());
        bad_hdr[4..6].copy_from_slice(&4u16.to_le_bytes());
        raw_tx
            .write_all(&bad_hdr)
            .map_err(|e| CollabError::Transport(format!("write bad hdr: {e}")))?;
        assert!(rx2.recv_fragment().is_err());

        // Truncated 3-byte header followed by EOF must return Err, not Ok(None).
        let (mut trunc_tx, trunc_rx) =
            UnixStream::pair().map_err(|e| CollabError::Transport(format!("pair: {e}")))?;
        let mut rx3 =
            BluezProfile1Adapter::from_connected_stream(BluezProfileConfig::default(), trunc_rx)?;
        trunc_tx
            .write_all(&[1u8, 2, 3])
            .map_err(|e| CollabError::Transport(format!("write trunc: {e}")))?;
        drop(trunc_tx);
        assert!(rx3.recv_fragment().is_err());
        Ok(())
    }

    #[test]
    fn profile_config_sanitizes_untrusted_error_tokens() {
        let dirty_uuid = BluezProfileConfig {
            service_uuid: "\x1b[31mbad\r\n\u{202E}\u{3164}uuid".to_owned(),
            ..BluezProfileConfig::default()
        };
        let err = match dirty_uuid.validate() {
            Ok(()) => panic!("expected invalid UUID error"),
            Err(e) => e.to_string(),
        };
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\n'));
        assert!(!err.contains('\u{202E}'));
        assert!(!err.contains('\u{3164}'));
        assert!(err.contains("`baduuid`"));

        let long_role = BluezProfileConfig {
            role: "x".repeat(256),
            ..BluezProfileConfig::default()
        };
        let role_err = match long_role.validate() {
            Ok(()) => panic!("expected invalid role error"),
            Err(e) => e.to_string(),
        };
        assert!(role_err.len() < 128);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn bluez_probe_fails_closed_off_linux() {
        assert!(probe_system_bluez_service().is_err());
    }
}
