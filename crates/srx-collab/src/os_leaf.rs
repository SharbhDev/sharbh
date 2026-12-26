#![forbid(unsafe_code)]

//! Pure-safe [`RadioAdapter`] wrapper over [`srx_sandbox_sys::proximity::OsProximityLeaf`]
//! for macOS `CoreBluetooth` and Windows WinRT GATT foreground sessions (`ADR-0018`).

use crate::CollabError;
use crate::dtn::{
    BleAttFragment, L2capPeerCaps, PROXIMITY_HARD_MAX_BYTES, PROXIMITY_MAX_ATT_PAYLOAD_BYTES,
    PROXIMITY_MAX_LEAF_BYTES, PROXIMITY_MAX_LEAVES, RadioAdapter,
};
use srx_sandbox_sys::proximity::{OsProximityLeaf, PROXIMITY_GATT_ATT_MAX_BYTES};

/// Fixed fragment header length (`leaf_index: u16` LE + `offset: u16` LE) carried inside ATT frames.
pub const OS_LEAF_FRAGMENT_HEADER_BYTES: usize = 4;
/// Maximum fragment payload bytes inside one `512 B` ATT attribute value (`512 - 4 = 508 B`).
pub const OS_LEAF_MAX_CHUNK_BYTES: usize =
    PROXIMITY_GATT_ATT_MAX_BYTES - OS_LEAF_FRAGMENT_HEADER_BYTES;

/// Pure-safe [`RadioAdapter`] framing `BleAttFragment` messages over any [`OsProximityLeaf`].
pub struct OsProximityLeafAdapter<L: OsProximityLeaf> {
    leaf: L,
}

impl<L: OsProximityLeaf> OsProximityLeafAdapter<L> {
    /// Wraps an isolated platform [`OsProximityLeaf`].
    pub fn new(leaf: L) -> Self {
        Self { leaf }
    }

    /// Borrows the underlying [`OsProximityLeaf`].
    pub fn inner(&self) -> &L {
        &self.leaf
    }

    /// Returns conservative GATT-only [`L2capPeerCaps`] for Windows WinRT / OS-leaf peers.
    pub const fn l2cap_caps(&self) -> L2capPeerCaps {
        L2capPeerCaps {
            supports_l2cap_coc: false,
            psm: 0,
            mtu: PROXIMITY_MAX_ATT_PAYLOAD_BYTES as u16,
            max_payload_bytes: PROXIMITY_HARD_MAX_BYTES,
        }
    }
}

impl<L: OsProximityLeaf> RadioAdapter for OsProximityLeafAdapter<L> {
    fn send_fragment(&mut self, fragment: BleAttFragment) -> Result<(), CollabError> {
        let max_att = self.leaf.max_att_bytes().min(PROXIMITY_GATT_ATT_MAX_BYTES);
        if max_att <= OS_LEAF_FRAGMENT_HEADER_BYTES {
            return Err(CollabError::Transport(format!(
                "OS leaf max_att_bytes {max_att} cannot hold {OS_LEAF_FRAGMENT_HEADER_BYTES}-byte header"
            )));
        }
        let max_chunk = max_att - OS_LEAF_FRAGMENT_HEADER_BYTES;
        if fragment.payload.is_empty() || fragment.payload.len() > max_chunk {
            return Err(CollabError::Transport(format!(
                "OS leaf fragment payload {} outside 1..={max_chunk}",
                fragment.payload.len()
            )));
        }
        if usize::from(fragment.leaf_index) >= PROXIMITY_MAX_LEAVES {
            return Err(CollabError::Transport(
                "OS leaf fragment leaf_index exceeds PROXIMITY_MAX_LEAVES".to_owned(),
            ));
        }
        if usize::from(fragment.offset).saturating_add(fragment.payload.len())
            > PROXIMITY_MAX_LEAF_BYTES
        {
            return Err(CollabError::Transport(
                "OS leaf fragment offset + payload exceeds PROXIMITY_MAX_LEAF_BYTES".to_owned(),
            ));
        }
        let mut att = Vec::with_capacity(OS_LEAF_FRAGMENT_HEADER_BYTES + fragment.payload.len());
        att.extend_from_slice(&fragment.leaf_index.to_le_bytes());
        att.extend_from_slice(&fragment.offset.to_le_bytes());
        att.extend_from_slice(&fragment.payload);
        self.leaf
            .send_att_frame(&att)
            .map_err(|e| CollabError::Transport(e.to_string()))
    }

    fn recv_fragment(&mut self) -> Result<Option<BleAttFragment>, CollabError> {
        let Some(att) = self
            .leaf
            .recv_att_frame()
            .map_err(|e| CollabError::Transport(e.to_string()))?
        else {
            return Ok(None);
        };
        let max_att = self.leaf.max_att_bytes().min(PROXIMITY_GATT_ATT_MAX_BYTES);
        if max_att <= OS_LEAF_FRAGMENT_HEADER_BYTES {
            return Err(CollabError::Transport(format!(
                "OS leaf max_att_bytes {max_att} cannot hold {OS_LEAF_FRAGMENT_HEADER_BYTES}-byte header"
            )));
        }
        if att.len() <= OS_LEAF_FRAGMENT_HEADER_BYTES || att.len() > max_att {
            return Err(CollabError::Transport(format!(
                "received OS leaf ATT frame length {} outside {}..={max_att}",
                att.len(),
                OS_LEAF_FRAGMENT_HEADER_BYTES + 1
            )));
        }
        let leaf_index = u16::from_le_bytes([att[0], att[1]]);
        let offset = u16::from_le_bytes([att[2], att[3]]);
        let payload = att[OS_LEAF_FRAGMENT_HEADER_BYTES..].to_vec();
        if usize::from(leaf_index) >= PROXIMITY_MAX_LEAVES {
            return Err(CollabError::Transport(
                "received OS leaf leaf_index exceeds PROXIMITY_MAX_LEAVES".to_owned(),
            ));
        }
        if usize::from(offset).saturating_add(payload.len()) > PROXIMITY_MAX_LEAF_BYTES {
            return Err(CollabError::Transport(
                "received OS leaf offset + payload exceeds PROXIMITY_MAX_LEAF_BYTES".to_owned(),
            ));
        }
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
    use srx_sandbox_sys::proximity::{
        MacOsCoreBluetoothConfig, MacOsCoreBluetoothLeaf, ProximityOsAuthorization,
        WindowsWinrtGattConfig, WindowsWinrtGattLeaf,
    };
    use std::io::{Cursor, Read, Write};
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;

    struct MemoryDuplex {
        buf: Cursor<Vec<u8>>,
    }

    impl Read for MemoryDuplex {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.buf.read(out)
        }
    }

    impl Write for MemoryDuplex {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let pos = self.buf.position();
            self.buf.get_mut().extend_from_slice(data);
            self.buf.set_position(pos);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn os_leaf_adapter_roundtrips_and_enforces_bounds_over_macos_leaf() -> Result<(), CollabError> {
        let (tx_s, rx_s) =
            UnixStream::pair().map_err(|e| CollabError::Transport(format!("pair: {e}")))?;
        let tx_leaf = MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
            MacOsCoreBluetoothConfig::default(),
            ProximityOsAuthorization::Allowed,
            tx_s,
        )
        .map_err(|e| CollabError::Transport(e.to_string()))?;
        let rx_leaf = MacOsCoreBluetoothLeaf::from_session_stream_with_auth(
            MacOsCoreBluetoothConfig::default(),
            ProximityOsAuthorization::Allowed,
            rx_s,
        )
        .map_err(|e| CollabError::Transport(e.to_string()))?;

        let mut tx = OsProximityLeafAdapter::new(tx_leaf);
        let mut rx = OsProximityLeafAdapter::new(rx_leaf);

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
                payload: vec![0xAA; OS_LEAF_MAX_CHUNK_BYTES + 1],
            })
            .is_err()
        );
        assert!(
            tx.send_fragment(BleAttFragment {
                leaf_index: PROXIMITY_MAX_LEAVES as u16,
                offset: 0,
                payload: vec![0xAA; 8],
            })
            .is_err()
        );

        let frag = BleAttFragment {
            leaf_index: 3,
            offset: 64,
            payload: vec![0x5Au8; 120],
        };
        tx.send_fragment(frag.clone())?;
        assert_eq!(rx.recv_fragment()?, Some(frag));
        drop(tx);
        assert_eq!(rx.recv_fragment()?, None);
        Ok(())
    }

    #[test]
    fn os_leaf_adapter_roundtrips_over_winrt_gatt_leaf() -> Result<(), CollabError> {
        let leaf = WindowsWinrtGattLeaf::from_transport(
            WindowsWinrtGattConfig::default(),
            Box::new(MemoryDuplex {
                buf: Cursor::new(Vec::new()),
            }),
        )
        .map_err(|e| CollabError::Transport(e.to_string()))?;
        let mut adapter = OsProximityLeafAdapter::new(leaf);
        let frag = BleAttFragment {
            leaf_index: 2,
            offset: 0,
            payload: vec![0x77u8; OS_LEAF_MAX_CHUNK_BYTES],
        };
        adapter.send_fragment(frag.clone())?;
        assert_eq!(adapter.recv_fragment()?, Some(frag));
        assert_eq!(adapter.recv_fragment()?, None);
        Ok(())
    }

    struct SmallMtuLeaf {
        max_att: usize,
        incoming: std::collections::VecDeque<Vec<u8>>,
    }

    impl OsProximityLeaf for SmallMtuLeaf {
        fn max_att_bytes(&self) -> usize {
            self.max_att
        }

        fn send_att_frame(
            &mut self,
            _payload: &[u8],
        ) -> Result<(), srx_sandbox_sys::SandboxSysError> {
            Ok(())
        }

        fn recv_att_frame(&mut self) -> Result<Option<Vec<u8>>, srx_sandbox_sys::SandboxSysError> {
            Ok(self.incoming.pop_front())
        }
    }

    #[test]
    fn os_leaf_recv_enforces_leaf_negotiated_max_att_bytes() -> Result<(), CollabError> {
        let mut oversized = vec![0u8; 40];
        oversized[0..2].copy_from_slice(&0u16.to_le_bytes());
        oversized[2..4].copy_from_slice(&0u16.to_le_bytes());
        let mut valid = vec![0xABu8; 20];
        valid[0..2].copy_from_slice(&1u16.to_le_bytes());
        valid[2..4].copy_from_slice(&8u16.to_le_bytes());

        let leaf = SmallMtuLeaf {
            max_att: 32,
            incoming: std::collections::VecDeque::from([oversized, valid]),
        };
        let mut adapter = OsProximityLeafAdapter::new(leaf);
        assert!(adapter.recv_fragment().is_err());
        let got = adapter.recv_fragment()?;
        assert_eq!(
            got,
            Some(BleAttFragment {
                leaf_index: 1,
                offset: 8,
                payload: vec![0xABu8; 16],
            })
        );
        Ok(())
    }
}
