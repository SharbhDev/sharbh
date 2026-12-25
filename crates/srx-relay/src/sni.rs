//! Blind-TLS TCP/443 SNI parser and static-route ciphertext forwarder (`CLB-05`).

use crate::{MAX_ALLOWED_CLIENT_HELLO_BYTES, RelayConfig, RelayError};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};

/// Checks that an SNI hostname is valid DNS ASCII and leaks zero secret prefixes.
pub fn validate_sni_hostname(host: &str) -> Result<(), RelayError> {
    if host.is_empty() || host.len() > 253 {
        return Err(RelayError::ConfigInvalid {
            detail: "SNI hostname length out of range".to_owned(),
        });
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(RelayError::ConfigInvalid {
            detail: "SNI hostname must not be a literal IPv4 address".to_owned(),
        });
    }
    for prefix in ["AKIA", "ASIA"] {
        if host.contains(prefix) {
            return Err(RelayError::ConfigInvalid {
                detail: "SNI hostname contains forbidden secret pattern".to_owned(),
            });
        }
    }
    let lower = host.to_ascii_lowercase();
    for prefix in [
        "sk-",
        "sk_live_",
        "rk_live_",
        "ghp_",
        "github_pat_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
        "aizasy",
        "whsec_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "glpat-",
        "srx-pqc-",
        "eyj",
        "bearer",
    ] {
        if lower.contains(prefix) {
            return Err(RelayError::ConfigInvalid {
                detail: "SNI hostname contains forbidden secret pattern".to_owned(),
            });
        }
    }
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RelayError::ConfigInvalid {
                detail: "SNI label length out of range".to_owned(),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RelayError::ConfigInvalid {
                detail: "SNI label cannot start or end with hyphen".to_owned(),
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(RelayError::ConfigInvalid {
                detail: "SNI label contains invalid character".to_owned(),
            });
        }
        last_label = label;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit())
        || last_label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(RelayError::ConfigInvalid {
            detail: "SNI hostname must not use a numeric top-level label or IP literal".to_owned(),
        });
    }
    Ok(())
}

enum ClientHelloState {
    Complete(String),
    NeedMoreBytes,
}

/// Parses the SNI `server_name` extension from TLS `0x16` `ClientHello` records without decryption.
pub fn parse_client_hello_sni(buf: &[u8]) -> Result<String, RelayError> {
    match try_parse_client_hello_sni(buf, MAX_ALLOWED_CLIENT_HELLO_BYTES)? {
        ClientHelloState::Complete(sni) => Ok(sni),
        ClientHelloState::NeedMoreBytes => Err(RelayError::ConfigInvalid {
            detail: "truncated TLS ClientHello record".to_owned(),
        }),
    }
}

fn try_parse_client_hello_sni(
    buf: &[u8],
    max_bytes: usize,
) -> Result<ClientHelloState, RelayError> {
    if buf.len() > max_bytes {
        return Err(RelayError::ConfigInvalid {
            detail: "ClientHello exceeds 4096-byte cap".to_owned(),
        });
    }
    let mut offset = 0usize;
    let mut reassembled = Vec::new();
    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return Ok(ClientHelloState::NeedMoreBytes);
        }
        if buf[offset] != 0x16
            || buf[offset + 1] != 0x03
            || !(0x01..=0x03).contains(&buf[offset + 2])
        {
            return Err(RelayError::ConfigInvalid {
                detail: "expected TLS handshake record".to_owned(),
            });
        }
        let record_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if record_len == 0 {
            return Err(RelayError::ConfigInvalid {
                detail: "empty TLS handshake record".to_owned(),
            });
        }
        let record_end = offset.saturating_add(5).saturating_add(record_len);
        if record_end > max_bytes {
            return Err(RelayError::ConfigInvalid {
                detail: "TLS record length exceeds 4096-byte cap".to_owned(),
            });
        }
        if buf.len() < record_end {
            return Ok(ClientHelloState::NeedMoreBytes);
        }
        reassembled.extend_from_slice(&buf[offset + 5..record_end]);
        offset = record_end;

        if reassembled.len() >= 4 {
            if reassembled[0] != 0x01 {
                return Err(RelayError::ConfigInvalid {
                    detail: "expected TLS ClientHello handshake".to_owned(),
                });
            }
            let hs_len = ((reassembled[1] as usize) << 16)
                | ((reassembled[2] as usize) << 8)
                | (reassembled[3] as usize);
            let total_hs = 4usize.saturating_add(hs_len);
            if total_hs > max_bytes {
                return Err(RelayError::ConfigInvalid {
                    detail: "ClientHello body exceeds cap".to_owned(),
                });
            }
            if reassembled.len() >= total_hs {
                let sni = parse_client_hello_body_sni(&reassembled[4..total_hs])?;
                return Ok(ClientHelloState::Complete(sni));
            }
        }
    }
    Ok(ClientHelloState::NeedMoreBytes)
}

fn parse_client_hello_body_sni(body: &[u8]) -> Result<String, RelayError> {
    let mut pos = 0usize;
    // client_version (2) + random (32)
    let ver_major = read_u8(body, &mut pos)?;
    let ver_minor = read_u8(body, &mut pos)?;
    if ver_major != 0x03 || !(0x01..=0x03).contains(&ver_minor) {
        return Err(RelayError::ConfigInvalid {
            detail: "unsupported TLS ClientHello legacy_version".to_owned(),
        });
    }
    pos = advance(body, pos, 32)?;
    // session_id
    let sid_len = read_u8(body, &mut pos)? as usize;
    if sid_len > 32 {
        return Err(RelayError::ConfigInvalid {
            detail: "ClientHello session_id exceeds 32 bytes".to_owned(),
        });
    }
    pos = advance(body, pos, sid_len)?;
    // cipher_suites
    let cs_len = read_u16(body, &mut pos)? as usize;
    if cs_len == 0 || !cs_len.is_multiple_of(2) {
        return Err(RelayError::ConfigInvalid {
            detail: "ClientHello cipher_suites length invalid".to_owned(),
        });
    }
    pos = advance(body, pos, cs_len)?;
    // compression_methods
    let comp_len = read_u8(body, &mut pos)? as usize;
    if comp_len == 0 {
        return Err(RelayError::ConfigInvalid {
            detail: "ClientHello compression_methods is empty".to_owned(),
        });
    }
    pos = advance(body, pos, comp_len)?;
    // extensions
    let ext_total = read_u16(body, &mut pos)? as usize;
    let ext_end = pos
        .checked_add(ext_total)
        .filter(|end| *end == body.len())
        .ok_or_else(|| RelayError::ConfigInvalid {
            detail: "ClientHello extensions length mismatch".to_owned(),
        })?;

    let mut seen_sni_ext = false;
    let mut found_sni: Option<String> = None;
    while pos < ext_end {
        let ext_type = read_u16(body, &mut pos)?;
        let ext_len = read_u16(body, &mut pos)? as usize;
        let data_end = pos
            .checked_add(ext_len)
            .filter(|end| *end <= ext_end)
            .ok_or_else(|| RelayError::ConfigInvalid {
                detail: "TLS extension out of bounds".to_owned(),
            })?;
        if ext_type == 0x0000 {
            if seen_sni_ext {
                return Err(RelayError::ConfigInvalid {
                    detail: "duplicate TLS SNI extension".to_owned(),
                });
            }
            seen_sni_ext = true;
            let mut ep = pos;
            let list_len = read_u16(body, &mut ep)? as usize;
            if list_len == 0 {
                return Err(RelayError::ConfigInvalid {
                    detail: "SNI server_name_list is empty".to_owned(),
                });
            }
            let list_end = ep
                .checked_add(list_len)
                .filter(|end| *end == data_end)
                .ok_or_else(|| RelayError::ConfigInvalid {
                    detail: "SNI list length mismatch".to_owned(),
                })?;
            while ep < list_end {
                let name_type = read_u8(body, &mut ep)?;
                let name_len = read_u16(body, &mut ep)? as usize;
                let name_end = ep
                    .checked_add(name_len)
                    .filter(|end| *end <= list_end)
                    .ok_or_else(|| RelayError::ConfigInvalid {
                        detail: "SNI name out of bounds".to_owned(),
                    })?;
                if name_type != 0x00 {
                    return Err(RelayError::ConfigInvalid {
                        detail: "unsupported SNI name_type".to_owned(),
                    });
                }
                {
                    if found_sni.is_some() {
                        return Err(RelayError::ConfigInvalid {
                            detail: "duplicate SNI host_name entry".to_owned(),
                        });
                    }
                    if name_len == 0 {
                        return Err(RelayError::ConfigInvalid {
                            detail: "SNI name is empty".to_owned(),
                        });
                    }
                    let sni = std::str::from_utf8(&body[ep..name_end]).map_err(|_| {
                        RelayError::ConfigInvalid {
                            detail: "SNI name is not valid UTF-8".to_owned(),
                        }
                    })?;
                    validate_sni_hostname(sni)?;
                    found_sni = Some(sni.to_ascii_lowercase());
                }
                ep = name_end;
            }
        }
        pos = data_end;
    }

    found_sni.ok_or_else(|| RelayError::ConfigInvalid {
        detail: "ClientHello missing SNI extension".to_owned(),
    })
}

/// Builds a minimal synthetic TLS `ClientHello` with `sni` for tests and probes.
pub fn build_test_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut ext = Vec::with_capacity(9 + sni_bytes.len());
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    let ext_len = (5 + sni_bytes.len()) as u16;
    ext.extend_from_slice(&ext_len.to_be_bytes());
    let list_len = (3 + sni_bytes.len()) as u16;
    ext.extend_from_slice(&list_len.to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_bytes);

    let mut body = Vec::with_capacity(64 + ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xAA; 32]); // random
    body.push(0x00); // session_id length
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression len
    body.push(0x00); // null compression
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// Builds a synthetic TLS 1.3 `ClientHello` with an `X25519MLKEM768` (`0x11EC`) `key_share` split across `0x16` records.
pub fn build_test_pqc_client_hello(
    sni: &str,
    key_share_bytes: usize,
    max_record_payload: usize,
) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut ext = Vec::with_capacity(20 + key_share_bytes + sni_bytes.len());

    // Extension 0x0033 (key_share) with named group 0x11EC (X25519MLKEM768).
    let entry_len = 4usize.saturating_add(key_share_bytes);
    let ks_ext_len = 2usize.saturating_add(entry_len);
    ext.extend_from_slice(&0x0033u16.to_be_bytes());
    ext.extend_from_slice(&(ks_ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
    ext.extend_from_slice(&0x11ECu16.to_be_bytes());
    ext.extend_from_slice(&(key_share_bytes as u16).to_be_bytes());
    ext.resize(ext.len().saturating_add(key_share_bytes), 0x5Au8);

    // Extension 0x0000 (server_name).
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    let ext_len = (5 + sni_bytes.len()) as u16;
    ext.extend_from_slice(&ext_len.to_be_bytes());
    let list_len = (3 + sni_bytes.len()) as u16;
    ext.extend_from_slice(&list_len.to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_bytes);

    let mut body = Vec::with_capacity(64 + ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xAA; 32]); // random
    body.push(0x00); // session_id length
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x02]); // TLS_AES_256_GCM_SHA384
    body.push(0x01); // compression len
    body.push(0x00); // null compression
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let chunk_size = max_record_payload.max(1);
    let mut records = Vec::new();
    for chunk in hs.chunks(chunk_size) {
        records.push(0x16);
        records.extend_from_slice(&[0x03, 0x01]);
        records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        records.extend_from_slice(chunk);
    }
    records
}

/// Maximum static SNI routes retained inside [`BlindTlsRelayServer`].
pub const MAX_SNI_ROUTES: usize = 4_096;

/// Blind-TLS SNI forwarder with a static route map (no DNS dials or TLS termination).
#[derive(Clone)]
pub struct BlindTlsRelayServer {
    config: RelayConfig,
    routes: Arc<RwLock<BTreeMap<String, SocketAddr>>>,
    stream_permits: Arc<Semaphore>,
}

impl BlindTlsRelayServer {
    /// Creates a blind-TLS relay server with a validated config and an empty route table.
    pub fn new(config: RelayConfig) -> Result<Self, RelayError> {
        config.validate()?;
        let max_streams = config.max_streams_per_tenant as usize;
        Ok(Self {
            config,
            routes: Arc::new(RwLock::new(BTreeMap::new())),
            stream_permits: Arc::new(Semaphore::new(max_streams)),
        })
    }

    /// Registers one static SNI-to-socket route (zero DNS resolution on accept).
    pub async fn register_route(&self, sni: &str, target: SocketAddr) -> Result<(), RelayError> {
        validate_sni_hostname(sni)?;
        if target.port() == 0 || is_forbidden_route_ip(target.ip()) {
            return Err(RelayError::ConfigInvalid {
                detail: "SNI route target address or port is forbidden".to_owned(),
            });
        }
        let key = sni.to_ascii_lowercase();
        let mut guard = self.routes.write().await;
        if !guard.contains_key(&key) && guard.len() >= MAX_SNI_ROUTES {
            return Err(RelayError::BackpressureExceeded);
        }
        guard.insert(key, target);
        Ok(())
    }

    /// Removes a previously registered SNI route.
    pub async fn remove_route(&self, sni: &str) -> bool {
        let key = sni.to_ascii_lowercase();
        let mut guard = self.routes.write().await;
        guard.remove(&key).is_some()
    }

    /// Returns the number of registered SNI routes.
    pub async fn route_count(&self) -> usize {
        let guard = self.routes.read().await;
        guard.len()
    }

    /// Accepts and forwards one inbound blind-TLS connection.
    pub async fn handle_stream(&self, mut inbound: TcpStream) -> Result<(), RelayError> {
        let _permit = self
            .stream_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| RelayError::BackpressureExceeded)?;
        self.handle_stream_inner(&mut inbound).await
    }

    async fn handle_stream_inner(&self, inbound: &mut TcpStream) -> Result<(), RelayError> {
        let timeout = Duration::from_millis(self.config.handshake_timeout_ms);
        let mut buf = vec![0u8; self.config.max_client_hello_bytes];
        let mut filled = 0usize;

        let target_sni = tokio::time::timeout(timeout, async {
            loop {
                if filled >= self.config.max_client_hello_bytes {
                    return Err(RelayError::ConfigInvalid {
                        detail: "ClientHello exceeds configured cap".to_owned(),
                    });
                }
                let n = inbound
                    .read(&mut buf[filled..])
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
                if n == 0 {
                    return Err(RelayError::ConfigInvalid {
                        detail: if filled < 5 {
                            "EOF before TLS record header".to_owned()
                        } else {
                            "EOF inside TLS ClientHello".to_owned()
                        },
                    });
                }
                filled += n;
                if let ClientHelloState::Complete(sni) =
                    try_parse_client_hello_sni(&buf[..filled], self.config.max_client_hello_bytes)?
                {
                    return Ok(sni);
                }
            }
        })
        .await
        .map_err(|_| RelayError::ConfigInvalid {
            detail: "ClientHello handshake timed out".to_owned(),
        })??;

        let target_addr = {
            let guard = self.routes.read().await;
            guard
                .get(&target_sni)
                .copied()
                .ok_or_else(|| RelayError::ConfigInvalid {
                    detail: format!("unknown SNI route {target_sni}"),
                })?
        };

        // Dial strictly by pre-registered SocketAddr (zero DNS dial).
        let mut outbound = tokio::time::timeout(timeout, TcpStream::connect(target_addr))
            .await
            .map_err(|_| RelayError::Io("backend connect timed out".to_owned()))?
            .map_err(|e| RelayError::Io(e.to_string()))?;
        tokio::time::timeout(timeout, outbound.write_all(&buf[..filled]))
            .await
            .map_err(|_| RelayError::Io("backend write timed out".to_owned()))?
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let _ = tokio::io::copy_bidirectional(inbound, &mut outbound)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        Ok(())
    }

    /// Runs the accept loop on `listener` until the caller cancels it.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), RelayError> {
        loop {
            let (mut stream, _) = listener
                .accept()
                .await
                .map_err(|e| RelayError::Io(e.to_string()))?;
            let Ok(permit) = self.stream_permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.handle_stream_inner(&mut stream).await;
            });
        }
    }
}

fn advance(buf: &[u8], pos: usize, delta: usize) -> Result<usize, RelayError> {
    pos.checked_add(delta)
        .filter(|end| *end <= buf.len())
        .ok_or_else(|| RelayError::ConfigInvalid {
            detail: "ClientHello field out of bounds".to_owned(),
        })
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, RelayError> {
    let val = *buf.get(*pos).ok_or_else(|| RelayError::ConfigInvalid {
        detail: "ClientHello truncated at u8".to_owned(),
    })?;
    *pos += 1;
    Ok(val)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, RelayError> {
    let end = advance(buf, *pos, 2)?;
    let val = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos = end;
    Ok(val)
}

fn is_forbidden_route_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local()
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local();
            }
            let seg0 = v6.segments()[0];
            v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_numeric_ip_shorthand_ssl3_and_unknown_sni_name_type() {
        for bad in ["2130706433", "0x7f000001", "127.1", "foo.123"] {
            assert!(
                validate_sni_hostname(bad).is_err(),
                "expected err for {bad}"
            );
        }
        let mut ssl3_rec = build_test_client_hello("relay.example");
        ssl3_rec[2] = 0x00;
        assert!(parse_client_hello_sni(&ssl3_rec).is_err());

        let mut ssl3_hello = build_test_client_hello("relay.example");
        ssl3_hello[10] = 0x00;
        assert!(parse_client_hello_sni(&ssl3_hello).is_err());

        let mut bad_type = build_test_client_hello("relay.example");
        if let Some(idx) = bad_type.windows(3).position(|w| w == [0x00, 0x00, 0x0d]) {
            bad_type[idx] = 0x01;
        }
        assert!(parse_client_hello_sni(&bad_type).is_err());
    }

    #[test]
    fn route_ip_guard_blocks_unspecified_multicast_and_metadata_link_local() {
        use std::net::IpAddr;
        for bad in [
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "169.254.169.254",
            "::",
        ] {
            if let Ok(ip) = bad.parse::<IpAddr>() {
                assert!(is_forbidden_route_ip(ip), "expected forbidden for {bad}");
            }
        }
        for ok in ["127.0.0.1", "::1", "10.0.0.5"] {
            if let Ok(ip) = ok.parse::<IpAddr>() {
                assert!(!is_forbidden_route_ip(ip), "expected allowed for {ok}");
            }
        }
    }
}
